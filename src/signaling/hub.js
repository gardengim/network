// Signaling over existing RTC sessions (sigrelay.py, PROTOCOL.md 21): the SAME signed OFFER/ANSWER, delivered hop by hop along an explicit path of
// authenticated RTC sessions. Everything is signed by the END that sends it, so a relay can neither change a byte nor speak for an end; a relay checks
// only what it can check without trusting anybody, keeps NO state about a transaction, and forwards the bytes unchanged.
// The browser can be an end (it calls through a relay, or answers a call that came through one) and a relay (only for pairs it was told to carry).
import { S, SIG, SIGNOTICE, MAX_PROOF, MAX_SIG_BODY, MAX_SIG_PATH, MAX_ID, encodeSigFrame, decodeSigFrame, sigSigned, encodeSigNotice, decodeSigNotice, goesForward, WireError } from "../protocol/wire.js";
import { eq, b64decodeValidate, b64encode, concat, u16 } from "../protocol/bytes.js";
import { decodeInvitation, inviteSigned } from "../protocol/wire.js";
import { verify } from "../crypto/ed25519.js";
import { sameBinding } from "../rtc/node.js";

export const CHALLENGE_LEN = 32, N_REFUSED = 1, N_NO_ROUTE = 2;
export class SigError extends Error {}
const TERMINAL = ["established", "cancelled", "refused", "expired", "failed"];
const ENDS = { "refused": ["refused", false], "relay refused": ["refused", false], "path lost": ["failed", false], "cancelled by peer": ["cancelled", false], "busy": ["failed", false], "offer too large": ["failed", false] };
const pair = (a, b) => [a, b].sort().join("\0");

export const frameAuthentic = (f, key) => verify(key, f.sig, sigSigned(f));
export function validPath(path, me = null, end = null) {
  if (path.length < 3 || path.length > MAX_SIG_PATH || new Set(path).size !== path.length || !path.every((p) => typeof p === "string" && p)) throw new SigError("bad path");
  if ((me !== null && path[0] !== me) || (end !== null && path[path.length - 1] !== end)) throw new SigError("path does not join these peers");
  return [...path];
}
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));

export class Call {                                   // one transaction as its INITIATOR sees it (a local observation)
  constructor() { this.txid = this.path = this.peer = this.auth = this.wait = this.fut = this.challenge = this.why = null; this.state = "new"; this.expires = 0; this.sent = false; }
}

export class SignalHub {
  constructor(node, { lifetime = 15, maxIncoming = 8, maxOutgoing = 16, seenCap = 512 } = {}) {
    this.node = node; this.lifetime = lifetime; this.maxIncoming = maxIncoming; this.maxOutgoing = maxOutgoing; this.seenCap = seenCap;
    this.relay = new Set(); this.responder = null; this.screen = null; this.retire = null;
    this.introduced = null;                             // Experiment 19: (src, invitationBytes, proof, path) => void: the application's decision about an INTRODUCE (null: dropped)
    this.carryNeighbours = false;                       // Experiment 19 (default OFF): also carry signaling between two peers that both have an open session with me
    this.tx = new Map(); this.inc = new Map(); this.est = new Map(); this.estIn = new Map(); this.seen = new Map();
    this.count = {}; this.history = [];
    node.listeners.push(() => this._linksChanged());
    node.sig = this;
  }
  _n(k) { this.count[k] = (this.count[k] ?? 0) + 1; }
  allowRelay(x, y) { if (!x || !y || x === y || x === this.node.id || y === this.node.id) throw new Error("a relay pair names two other peers"); this.relay.add(pair(x, y)); }
  denyRelay(x, y) { this.relay.delete(pair(x, y)); }
  diagnostics() { return { relay: [...this.relay].map((p) => p.split("\0")), calling: this.tx.size, called: this.inc.size, establishing: this.est.size + this.estIn.size, count: { ...this.count }, seen: this.seen.size, history: this.history.slice(-32) }; }
  _hist(role, peer, path, outcome) { this.history.push([this.node._clock(), role, peer, path, outcome]); if (this.history.length > 32) this.history.shift(); }

  // ---- sending
  _link(peer) { const l = this.node.links.get(peer); return l && this.node.usable(l) ? l : null; }
  _put(peer, data) { const l = this._link(peer); if (!l) return false; l.channel.send(data); return true; }
  async _frame(stage, txid, src, dst, path, body = new Uint8Array(0)) {
    const f = { stage, txid, src, dst, path, body };
    f.sig = await this.node._identity.sign(sigSigned(f));
    return encodeSigFrame(f);
  }
  _cancelOut(call) {                                   // best effort, never awaited: it can never delay my own cleanup
    if (call.sent && call.path) this._frame(S.CANCEL, call.txid, this.node.id, call.peer, call.path, call.challenge ?? new Uint8Array(0)).then((d) => { if (this._put(call.path[1], d)) this._n("cancel-sent"); }, () => {});
  }
  _cancelBack(src, txid, path, binding) {
    this._frame(S.CANCEL, txid, this.node.id, src, path, binding ?? new Uint8Array(0)).then((d) => { if (this._put(path[path.length - 2], d)) this._n("cancel-sent"); }, () => {});
  }
  async _reply(st, stage, body) { this._put(st.path[st.path.length - 2], await this._frame(stage, st.txid, this.node.id, st.src, st.path, body)); }

  // ---- the initiator
  // offerCb(challenge) -> text of the signed offer (RtcNode.makeOffer). -> the signed answer's bytes. SigError / "timeout" otherwise.
  async request(path, offerCb, timeoutMs = 10000, call = null) {
    const node = this.node, me = node.id;
    path = validPath(path, me); const peer = path[path.length - 1];
    if (!this._link(path[1])) throw new SigError("path lost");
    this._purge();
    if (this.tx.size >= this.maxOutgoing) throw new SigError("busy");
    const tx = call ?? new Call();
    if (tx.state !== "new") throw new SigError("call already used");
    Object.assign(tx, { txid: rnd(16), path, peer, auth: node.binding(peer), state: "pending", startedAt: Date.now() });
    const key = hexOf(tx.txid);
    this.tx.set(key, tx);
    const end = Date.now() + timeoutMs;
    try {
      await this._sendFirst(tx, S.REQUEST, new Uint8Array(0)); tx.sent = true;
      tx.challenge = await this._wait(tx, "challenge", end);
      const offer = b64decodeValidate(await offerCb(tx.challenge));
      this._open(tx); this._same(tx, tx.peer);
      if (offer.length > MAX_SIG_BODY) throw new SigError("offer too large");
      await this._sendFirst(tx, S.OFFER, offer);
      const answer = await this._wait(tx, "answer", end);
      this._open(tx);
      tx.state = "answered"; tx.expires = node._clock() + this.lifetime;
      if (call) this.est.set(key, tx);
      return answer;
    } catch (e) {
      if (e instanceof SigError) this._end(tx, ENDS[e.message]?.[0] ?? "failed", e.message);
      else if (e?.message === "timeout") this._end(tx, "expired", "timeout");
      else this._end(tx, "failed", String(e?.message ?? e));
      throw e;
    } finally { this.tx.delete(key); this._hist("call", peer, path, tx.state); }
  }
  _open(tx) { if (tx.state !== "pending") throw new SigError(tx.why ?? "cancelled"); }
  async _sendFirst(tx, stage, body) { if (!this._put(tx.path[1], await this._frame(stage, tx.txid, this.node.id, tx.peer, tx.path, body))) throw new SigError("path lost"); }
  _wait(tx, stage, endMs) {
    this._open(tx);
    const left = endMs - Date.now();
    if (left <= 0) return Promise.reject(new Error("timeout"));
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => { tx.fut = null; tx.wait = null; reject(new Error("timeout")); }, left);
      tx.fut = { resolve: (v) => { clearTimeout(t); tx.wait = null; tx.fut = null; resolve(v); }, reject: (e) => { clearTimeout(t); tx.wait = null; tx.fut = null; reject(e); } };
      tx.wait = stage;
    });
  }
  _same(subject, who) {
    let same;
    try { same = sameBinding(subject.auth, this.node.binding(who)); } catch { same = false; }
    if (!same) throw new SigError("trust changed during signaling");
  }
  _end(call, state, why) {                              // the ONLY place a call's state is written once pending; terminal states are final
    if (TERMINAL.includes(call.state) || call.state === "new") return false;
    const before = call.state;
    call.state = state; call.why = why;
    this.est.delete(hexOf(call.txid)); this._n(state);
    if (before === "answered") this._hist("call", call.peer, call.path, `${state}: ${why}`);
    if (ENDS[why]?.[1] ?? true) this._cancelOut(call);
    return true;
  }
  _fail(tx, why) { this._end(tx, ENDS[why]?.[0] ?? "failed", why); tx.fut?.reject(new SigError(why)); }
  cancel(call, why = "cancelled") {
    if (call.state !== "pending" && call.state !== "answered") return false;
    this._end(call, "cancelled", why); call.fut?.reject(new SigError(why)); return true;
  }
  established(call) { if (call.state !== "answered") return false; call.state = "established"; this.est.delete(hexOf(call.txid)); this._n("established"); this._hist("call", call.peer, call.path, "established"); return true; }
  release(call) { if (call.txid) { this.tx.delete(hexOf(call.txid)); this.est.delete(hexOf(call.txid)); } }
  abandon(peer, why = "no longer needed") { for (const c of [...this.tx.values(), ...this.est.values()]) if (c.peer === peer) this.cancel(c, why); }

  // ---- frames in
  async onFrame(link, data) {
    const node = this.node;
    if (data[0] === SIGNOTICE) return this._onNotice(link, data);
    if (!node._allow(link.remote, "signal")) return node._drop("sig-limit", link);
    let f;
    try { f = decodeSigFrame(data); } catch (e) { if (e instanceof WireError) return node._drop("sig-malformed", link); throw e; }
    const me = node.id, path = f.path, fwd = goesForward(f);
    const ends = fwd ? [f.src, f.dst] : [f.dst, f.src];
    if (path[0] !== ends[0] || path[path.length - 1] !== ends[1] || new Set(path).size !== path.length || path.filter((p) => p === me).length !== 1 || f.src === f.dst) return node._drop("sig-bad-path", link);
    const i = path.indexOf(me);
    const before = fwd && i > 0 ? path[i - 1] : !fwd && i < path.length - 1 ? path[i + 1] : null;
    if (before !== link.remote) return node._drop("sig-wrong-neighbour", link);
    if (me === f.src || me === f.dst) return this._endpoint(link, f);
    return this._carry(link, f, i, data, fwd);
  }
  _carry(link, f, i, data, fwd) {                       // permission, then the next hop, then the same bytes onward: no signature check, no state
    const node = this.node, path = f.path;
    if (!this.relay.has(pair(path[0], path[path.length - 1])) && !this._neighbours(path)) { node._drop("sig-relay-refused", link); return this._notice(link, N_REFUSED, f); }
    const nxt = fwd ? path[i + 1] : path[i - 1];
    if (!this._put(nxt, data)) { node._drop("sig-no-route", link); return this._notice(link, N_NO_ROUTE, f); }
    this._n("relayed");
  }
  _neighbours(path) { return this.carryNeighbours && path.length === 3 && !!this._link(path[0]) && !!this._link(path[2]); }   // PROTOCOL.md 29.3: still stateless, rate-limited, no trust
  _notice(link, reason, f) { if (f.stage !== S.CANCEL && this.node._allow(link.remote, "notice")) link.channel.send(encodeSigNotice(reason, f.txid, f.src, f.path)); }
  _onNotice(link, data) {
    const node = this.node;
    if (!node._allow(link.remote, "notice")) return node._drop("notice-limit", link);
    let n;
    try { n = decodeSigNotice(data); } catch (e) { if (e instanceof WireError) return node._drop("sig-malformed", link); throw e; }
    const { reason, txid, origin, path } = n, me = node.id;
    const fwd = origin === path[0];
    if ((!fwd && origin !== path[path.length - 1]) || path.filter((p) => p === me).length !== 1 || new Set(path).size !== path.length) return node._drop("sig-bad-path", link);
    const i = path.indexOf(me);
    const after = fwd && i < path.length - 1 ? path[i + 1] : !fwd && i > 0 ? path[i - 1] : null;
    if (after !== link.remote) return node._drop("sig-wrong-neighbour", link);
    if (me === origin) {
      if (fwd) { const tx = this.tx.get(hexOf(txid)); if (tx && eqPath(tx.path, path)) this._fail(tx, reason === N_REFUSED ? "relay refused" : "path lost"); }
      else { const st = this.inc.get(path[0]); if (st && eq(st.txid, txid) && eqPath(st.path, path)) this._endIn(st, "failed"); }
      return;
    }
    const back = fwd ? path[i - 1] : path[i + 1];
    const l2 = this._link(back);
    if (l2 && node._allow(back, "notice")) l2.channel.send(encodeSigNotice(reason, txid, origin, path));
  }

  // ---- INTRODUCE (Experiment 19): "this key exists", from a peer I have not approved. The hook decides; nothing is trusted because of it.
  // path = [me, relay.., peer]; invitation: raw bytes of MY invitation; proof: opaque bytes (<= 256) for the other application. -> true if the first hop took it.
  async introduce(path, invitation, proof = new Uint8Array(0)) {
    const node = this.node;
    validPath(path, node.id);
    if (proof.length > MAX_PROOF || invitation.length > 0xffff) throw new SigError("introduction too large");
    const f = { stage: S.INTRODUCE, txid: rnd(16), src: node.id, dst: path[path.length - 1], path, body: concat(u16(invitation.length), invitation, proof) };
    f.sig = await node._identity.sign(sigSigned(f));
    this._n("introduced");
    return this._put(path[1], encodeSigFrame(f));
  }
  async _onIntroduce(link, f) {
    const node = this.node;
    if (!this.introduced) return node._drop("sig-disabled", link);
    if (f.dst !== node.id || f.path[f.path.length - 2] !== link.remote) return node._drop("sig-bad-path", link);
    this._purge();
    const k = seenKey(f.src, f.txid);
    if (this.seen.has(k)) return node._drop("sig-replay", link);
    let raw, proof, inv;
    try {
      const n = (f.body[0] << 8) | f.body[1];
      raw = f.body.slice(2, 2 + n); proof = f.body.slice(2 + n);
      if (f.body.length < 2 || raw.length !== n || proof.length > MAX_PROOF) throw new WireError("lengths");
      inv = decodeInvitation(raw);
      if (inv.id !== f.src || !(await verify(inv.key, inv.sig, inviteSigned(inv))) || (inv.expires !== 0n && BigInt(Math.floor(Date.now() / 1000)) >= inv.expires)) throw new WireError("invitation");
    } catch (e) { if (e instanceof WireError) return node._drop("sig-malformed", link); throw e; }
    if (!(await frameAuthentic(f, inv.key))) return node._drop("sig-forged", link);
    this.seen.set(k, [node._clock() + 4 * this.lifetime, "introduced"]);
    while (this.seen.size > this.seenCap) this.seen.delete(this.seen.keys().next().value);
    this._n("introductions");
    this.introduced(f.src, raw, proof, f.path);
  }

  async _endpoint(link, f) {
    if (f.stage === S.INTRODUCE) return this._onIntroduce(link, f);
    const node = this.node, key = node.keys.get(f.src);
    if (!key) return node._drop("sig-unknown-peer", link);
    if (f.stage === S.REQUEST) return this._onRequest(link, f, key);
    if (f.stage === S.OFFER) return this._onOffer(link, f, key);
    if (f.stage === S.CANCEL) return this._onCancel(link, f, key);
    const tx = this.tx.get(hexOf(f.txid));
    if (!tx || tx.peer !== f.src || !eqPath(tx.path, f.path)) return node._drop("sig-unknown-transaction", link);
    const want = { [S.CHALLENGE]: "challenge", [S.ANSWER]: "answer", [S.REFUSED]: null }[f.stage];
    if (tx.wait === null || (want !== null && tx.wait !== want)) return node._drop("sig-out-of-order", link);
    if (!(await frameAuthentic(f, key))) return node._drop("sig-forged", link);
    try { this._same(tx, tx.peer); } catch (e) { return this._fail(tx, e.message); }
    if (f.stage === S.REFUSED) return this._fail(tx, "refused");
    if ((f.stage === S.CHALLENGE && f.body.length !== CHALLENGE_LEN) || (f.stage === S.ANSWER && !f.body.length)) return node._drop("sig-malformed", link);
    tx.fut?.resolve(f.body);
  }

  // ---- CANCEL: either end abandons a transaction
  static _bound(body, challenge) { return !body.length || (challenge && eq(body, challenge)); }
  async _onCancel(link, f, key) {
    const node = this.node;
    if (f.body.length !== 0 && f.body.length !== CHALLENGE_LEN) return node._drop("sig-malformed", link);
    if (f.src === f.path[f.path.length - 1]) {            // from the responder to me, the caller
      const call = this.tx.get(hexOf(f.txid)) ?? this.est.get(hexOf(f.txid));
      if (!call || call.peer !== f.src || !eqPath(call.path, f.path)) return node._drop("sig-unknown-transaction", link);
      if (!(await frameAuthentic(f, key))) return node._drop("sig-forged", link);
      if (!SignalHub._bound(f.body, call.challenge)) return node._drop("sig-cancel-mismatch", link);
      this._n("cancelled-by-peer");
      return this._fail(call, "cancelled by peer");
    }
    this._purge();                                        // from the caller to me, the responder
    if (!(await frameAuthentic(f, key))) return node._drop("sig-forged", link);
    const st = this.inc.get(f.src), est = this.estIn.get(f.src);
    if (st && eq(st.txid, f.txid)) {
      if (!eqPath(st.path, f.path) || !SignalHub._bound(f.body, st.challenge)) return node._drop("sig-cancel-mismatch", link);
      this._n("cancelled-by-peer"); return this._endIn(st, "cancelled");
    }
    if (est && eq(est.txid, f.txid)) {
      if (!eqPath(est.path, f.path) || !SignalHub._bound(f.body, est.challenge)) return node._drop("sig-cancel-mismatch", link);
      if (est.link.open) { this._n("cancel-late"); return; }   // committed to a usable session: a late CANCEL cannot touch it
      this._n("cancelled-by-peer"); return this._endEst(est, "cancelled");
    }
    if (this.seen.has(seenKey(f.src, f.txid))) { this._n("cancel-late"); return; }
    this._mark(f.src, f.txid, "cancelled"); this._n("cancel-early");   // it came BEFORE the REQUEST it names: that one must not recreate the transaction
  }

  // ---- the responder
  _mark(src, txid, state) {
    const k = seenKey(src, txid), now = this.node._clock(), old = this.seen.get(k);
    if (old) { if (old[1] !== "done") this.seen.set(k, [old[0], state]); return; }
    this.seen.set(k, [now + 4 * this.lifetime, state]);
    while (this.seen.size > this.seenCap) this.seen.delete(this.seen.keys().next().value);
  }
  _purge() {
    const now = this.node._clock();
    for (const [, s] of [...this.inc]) if (s.expires <= now && s.stage === "challenged") this._endIn(s, "expired");
    for (const [, e] of [...this.estIn]) if (e.expires <= now) this._endEst(e, e.link.open ? "done" : "expired", !e.link.open);
    for (const c of [...this.est.values()]) if (c.expires <= now) this._end(c, "expired", "timeout");
    for (const [k, v] of [...this.seen]) { if (v[0] <= now) this.seen.delete(k); else break; }
  }
  _endIn(st, state, notify = false) {
    if (this.inc.get(st.src) === st) this.inc.delete(st.src);
    st.dead = true;
    this._mark(st.src, st.txid, state); this._n(state);
    if (notify) this._cancelBack(st.src, st.txid, st.path, st.challenge);
  }
  _endEst(est, state, notify = false) {
    if (this.estIn.get(est.src) === est) this.estIn.delete(est.src);
    if (state !== "done") {
      if (!est.link.open && !est.link.closed) (this.retire ?? ((l, w) => this.node.revoke(l, w)))(est.link, "signaling-" + state);
      this._mark(est.src, est.txid, state); this._n(state);
      if (notify) this._cancelBack(est.src, est.txid, est.path, est.challenge);
    } else this._mark(est.src, est.txid, "done");
  }
  async _onRequest(link, f, key) {
    const node = this.node, now = node._clock();
    if (!this.responder) return node._drop("sig-disabled", link);
    if (f.dst !== node.id || f.path[f.path.length - 2] !== link.remote || f.body.length) return node._drop("sig-bad-path", link);
    this._purge();
    const k = seenKey(f.src, f.txid);
    if (this.seen.has(k)) return node._drop("sig-replay", link);
    if (!(await frameAuthentic(f, key))) return node._drop("sig-forged", link);
    this.seen.set(k, [now + 4 * this.lifetime, "requested"]);
    while (this.seen.size > this.seenCap) this.seen.delete(this.seen.keys().next().value);
    const reason = this.screen ? this.screen(f.src) : null;
    if (reason !== null && reason !== undefined) {         // authenticated, and I will not take this call: say no, once
      this._n("refused");
      this._mark(f.src, f.txid, "refused");
      return this._reply({ txid: f.txid, src: f.src, path: f.path }, S.REFUSED, new Uint8Array(0));
    }
    const old = this.inc.get(f.src);
    if (!old && this.inc.size >= this.maxIncoming) return node._drop("sig-busy", link);
    if (old) { if (old.stage !== "challenged") return node._drop("sig-busy", link); this._endIn(old, "replaced"); }   // a NEW call of the same caller replaces its older one
    const prev = this.estIn.get(f.src);
    if (prev) this._endEst(prev, "replaced");
    const st = { txid: f.txid, src: f.src, path: f.path, challenge: rnd(CHALLENGE_LEN), stage: "challenged", dead: false, auth: node.binding(f.src), expires: now + this.lifetime };
    this.inc.set(f.src, st); this._n("requests");
    await this._reply(st, S.CHALLENGE, st.challenge);
  }
  async _onOffer(link, f, key) {
    const node = this.node;
    this._purge();
    const st = this.inc.get(f.src);
    if (!st || !eq(st.txid, f.txid) || !eqPath(st.path, f.path) || st.stage !== "challenged" || f.path[f.path.length - 2] !== link.remote || !f.body.length) return node._drop("sig-out-of-order", link);
    if (!(await frameAuthentic(f, key))) return node._drop("sig-forged", link);
    try { this._same(st, st.src); } catch { return this._endIn(st, "failed"); }
    st.stage = "answering"; st.expires = node._clock() + this.lifetime;
    this._answer(st, f.body);                             // detached: the mailbox must not wait for ICE gathering
  }
  async _answer(st, offer) {
    try {
      const answer = await withTimeout(this.responder(st.src, st.challenge, offer, () => !st.dead), this.lifetime * 1000);
      this._same(st, st.src);
      if (this.inc.get(st.src) === st && !st.dead) {
        this._n("answered");
        await this._reply(st, S.ANSWER, answer);
        this._hist("called", st.src, st.path, "answered");
        this._establishing(st);
      }
    } catch {
      if (this.inc.get(st.src) === st && !st.dead) {
        await this._reply(st, S.REFUSED, new Uint8Array(0)).catch(() => {});
        this._mark(st.src, st.txid, "refused");
        this._hist("called", st.src, st.path, "refused");
      }
    } finally { if (this.inc.get(st.src) === st) this.inc.delete(st.src); }
  }
  _establishing(st) {
    const link = this.node.links.get(st.src);
    if (!link || link.closed || link.open || !this.node.trusts(link) || this.estIn.size >= this.maxIncoming) return this._mark(st.src, st.txid, "done");
    this.estIn.set(st.src, { txid: st.txid, src: st.src, path: st.path, auth: st.auth, challenge: st.challenge, link, expires: this.node._clock() + this.lifetime });
    this._mark(st.src, st.txid, "requested");
  }

  // ---- a session went away, or a key changed
  _linksChanged() {
    for (const tx of [...this.tx.values()]) {
      if (!this._link(tx.path[1])) this._fail(tx, "path lost");
      else { try { this._same(tx, tx.peer); } catch (e) { this._fail(tx, e.message); } }
    }
    for (const call of [...this.est.values()]) { try { this._same(call, call.peer); } catch (e) { this._end(call, "failed", e.message); } }
    for (const st of [...this.inc.values()]) {
      const lost = !this._link(st.path[st.path.length - 2]);
      let changed = false; try { this._same(st, st.src); } catch { changed = true; }
      if (lost || changed) this._endIn(st, "failed", changed);
    }
    for (const est of [...this.estIn.values()]) { if (est.link.open) this._endEst(est, "done"); else if (est.link.closed) this._endEst(est, "failed", true); }
  }
  async close() {
    for (const c of [...this.tx.values(), ...this.est.values()]) this.cancel(c, "closed");
    for (const st of [...this.inc.values()]) this._endIn(st, "failed", true);
    for (const e of [...this.estIn.values()]) this._endEst(e, "failed", true);
    this.inc.clear();
  }
}

const hexOf = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const seenKey = (src, txid) => `${src}\0${hexOf(txid)}`;
const eqPath = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
function withTimeout(p, ms) { return new Promise((ok, no) => { const t = setTimeout(() => no(new Error("timeout")), ms); p.then((v) => { clearTimeout(t); ok(v); }, (e) => { clearTimeout(t); no(e); }); }); }
