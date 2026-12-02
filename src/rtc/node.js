// A topology Peer plus its RTC links (rtc.py RtcNode). Same decisions, same limits, same wire; the browser differences are:
//  * the WebRTC stack is the browser's (RTCPeerConnection), reached through `createPc` so tests can substitute a channel pair;
//  * everything that arrives is processed ONE FRAME AT A TIME (Mailbox), because Ed25519 in Web Crypto is asynchronous;
//  * the offer/answer are non-trickle: local ICE gathering is waited for (bounded) before the signed SDP is made, like aiortc's.
// `keys` maps a remote peer ID -> its approved raw 32-byte public key; `lifetimes` -> the lifetime of that approval (TrustDirectory).
import { MAX_FRAME, MAX_TTL, MAX_PATH, FORWARD, UNDELIVERED, SIG, SIGNOTICE, REFUSED, NO_ROUTE, OFFER, ANSWER, DATA, decodeData, encodeMsg, decodeMsg, encodePolicyFrame, decodePolicyFrame,
  encodeForward, encodeUndelivered, decodeUndelivered, signalSigned, signalBytes, encodeSignal, decodeSignal, WireError } from "../protocol/wire.js";
import { concat, sha256, eq, cmpId } from "../protocol/bytes.js";
import { verify } from "../crypto/ed25519.js";
import { Peer, Mailbox, authentic, LINKED } from "../peer/messaging.js";
import { PolicyAgent, MemoryPolicyStore, policyAuthentic } from "../peer/policy.js";
import { DataPort, dataAuthentic } from "../peer/data.js";

export const MAX_RELAYS = MAX_PATH;
export class SignalingError extends Error {}

export class Log extends Array {                      // bounded: forgets the oldest quarter when full
  constructor(cap = 4096) { super(); this.cap = cap; this.forgotten = 0; }
  add(item) { this.push(item); if (this.length > this.cap) { const n = Math.max(1, this.cap >> 2); this.splice(0, n); this.forgotten += n; } }
}

export const DEFAULT_LIMITS = Object.freeze({ control_burst: 32, control_rate: 8, relay_burst: 128, relay_rate: 64, notice_burst: 16, notice_rate: 4,
  discovery_burst: 16, discovery_rate: 2, signal_burst: 16, signal_rate: 4, data_burst: 64, data_rate: 32 });

class Bucket {
  constructor(burst, rate, clock) { this.burst = burst; this.rate = rate; this.clock = clock; this.tokens = burst; this.t = clock(); }
  take() {
    const now = this.clock();
    this.tokens = Math.min(this.burst, this.tokens + (now - this.t) * this.rate); this.t = now;
    if (this.tokens >= 1) { this.tokens -= 1; return true; }
    return false;
  }
}

const COMPLETE_WAIT_MS = 10000;

export class Link {
  constructor(remote, pc, auth) {
    this.remote = remote; this.pc = pc; this.channel = null; this.auth = auth;          // auth: [raw key, lifetime] it was authenticated under
    this.offerId = null; this.closed = false; this.why = null; this.closing = null; this.marks = { created: Date.now() };
  }
  get open() { return !this.closed && this.channel !== null && this.channel.readyState === "open"; }
  close() { if (!this.closing) { try { this.pc.close(); } catch { /* already closed */ } this.closing = true; } }
}

const sameKey = (a, b) => (a === b ? a != null : a != null && b != null && eq(a, b));
export const sameBinding = (a, b) => a[1] === b[1] && sameKey(a[0], b[0]);

export class RtcNode {
  static LABEL = "topology";

  constructor({ id, identity, keys = new Map(), lifetimes = new Map(), inc, routes = {}, forward = [], store = new MemoryPolicyStore(), limits = {}, carryControl = true,
    clock = () => performance.now() / 1000, ice = { iceServers: [] }, createPc = (c) => new RTCPeerConnection(c), helloEvery = 1 }) {
    this.id = id; this._identity = identity; this.keys = keys; this.lifetimes = lifetimes; this.ice = ice; this._createPc = createPc;
    this.limits = { ...DEFAULT_LIMITS, ...limits }; this._clock = clock; this._buckets = new Map();
    this.routes = { ...routes }; this.forward = new Set(forward.map(([a, b]) => `${a}\0${b}`));
    this.relayed = new Log(); this.forwarded = { data: 0, control: 0 }; this.limited = new Map(); this.decisions = []; this.complaints = new Map(); this.unreachableTtl = 5;
    this.arrivals = new Log(); this.links = new Map(); this.events = new Log(); this.trace = new Log(); this.rejected = new Map(); this.undelivered = 0; this.drops = [];
    this.listeners = []; this.trustGate = null; this.discovery = null; this.sig = null;
    this.data = new DataPort(this);                    // Experiment 19: generic application data (peer/data.js); inert until an application registers a handler
    this.mailbox = new Mailbox((e) => this._fault(e));
    this.faults = [];
    this.peer = new Peer(id, (m) => this._send(m), inc, identity, keys, helloEvery);
    this.policy = new PolicyAgent({ id, peer: this.peer, identity, keys, send: (r) => this._sendRecord(r), store, lifetime: (r) => this.lifetimes.get(r) ?? 0 });
    this.policy.carryControl = carryControl;
    this._ticker = null;
  }

  async open() { await this.policy.open(); return this; }
  _fault(e) { this.faults.push(String(e?.stack ?? e)); if (this.faults.length > 64) this.faults.shift(); this._drop("internal-error"); }

  // ---- limits and diagnostics
  _allow(remote, kind) {
    const k = `${remote}\0${kind}`;
    let b = this._buckets.get(k);
    if (!b) { b = new Bucket(this.limits[kind + "_burst"], this.limits[kind + "_rate"], this._clock); this._buckets.set(k, b); }
    return b.take();
  }
  _drop(reason, link = null, msg = null) {
    this.rejected.set(reason, (this.rejected.get(reason) ?? 0) + 1);
    if (reason.endsWith("-limit") && link) this.limited.set(link.remote, (this.limited.get(link.remote) ?? 0) + 1);
    this.decisions.push([Math.round(this._clock() * 1000) / 1000, reason, link?.remote ?? null, msg?.kind ?? null, msg?.src ?? null, msg?.dst ?? null]);
    if (this.decisions.length > 128) this.decisions.shift();
  }

  // ---- who a session is authenticated with
  _gate() { if (this.trustGate && !this.trustGate()) throw new SignalingError("trust state unverified"); }
  binding(remote) {
    const key = this.keys.get(remote);
    if (!key) throw new SignalingError("no approved key for that peer");
    return [key, this.lifetimes.get(remote) ?? 0];
  }
  trusts(link) {
    if (!link.auth || link.closed) return false;
    return sameBinding(link.auth, [this.keys.get(link.remote), this.lifetimes.get(link.remote) ?? 0]);
  }
  usable(link) { return link.open && this.trusts(link); }
  _still(link) { if (!this.trusts(link)) throw new SignalingError("trust changed during the handshake"); }
  revoke(link, why = "trust-changed") { this._onClosed(link, why); link.close(); }

  // ---- bootstrap signaling (non-trickle)
  async _signed(type, remote, ref, sdp) {
    const s = { type, src: this.id, dst: remote, nonce: crypto.getRandomValues(new Uint8Array(16)), ref, sdp };
    s.sig = await this._identity.sign(signalSigned(s));
    return s;
  }
  async _gathered(pc) {
    if (pc.iceGatheringState !== "complete") {
      await new Promise((resolve, reject) => {
        const t = setTimeout(() => { pc.removeEventListener("icegatheringstatechange", on); reject(new SignalingError("ice-gathering timeout")); }, COMPLETE_WAIT_MS);
        const on = () => { if (pc.iceGatheringState === "complete") { clearTimeout(t); pc.removeEventListener("icegatheringstatechange", on); resolve(); } };
        pc.addEventListener("icegatheringstatechange", on);
      });
    }
    return pc.localDescription.sdp;
  }
  async makeOffer(remote, ref = new Uint8Array(32)) {
    if (!this.keys.has(remote)) throw new SignalingError("unknown peer");
    this._gate();
    const auth = this.binding(remote);
    this._free(remote);
    const link = this._newLink(remote, auth);
    link.channel = link.pc.createDataChannel(RtcNode.LABEL);
    this._wire(link);
    await link.pc.setLocalDescription(await link.pc.createOffer());
    const sdp = await this._gathered(link.pc);
    this._still(link);
    const offer = await this._signed(OFFER, remote, ref, sdp);
    link.offerId = await sha256(signalBytes(offer));
    link.marks["offer-ready"] = Date.now();
    return encodeSignal(offer);
  }
  async _verified(text, kind) {
    this._gate();
    const s = decodeSignal(text);
    const key = this.keys.get(s.src);
    if (s.type !== kind || s.dst !== this.id || s.src === this.id || !key || !(await verify(key, s.sig, signalSigned(s)))) throw new SignalingError("signaling message rejected");
    if (!s.sdp.includes("a=fingerprint:")) throw new SignalingError("SDP carries no DTLS fingerprint");
    return s;
  }
  async acceptOffer(text, ref = null) {
    const s = await this._verified(text, OFFER);
    if (ref !== null && !eq(s.ref, ref)) throw new SignalingError("offer does not answer my challenge");
    const auth = this.binding(s.src);
    this._free(s.src);
    if (!sameBinding(auth, this.binding(s.src))) throw new SignalingError("trust changed while the offer was being handled");
    const link = this._newLink(s.src, auth);
    link.pc.addEventListener("datachannel", (ev) => this._adopt(link, ev.channel));
    await link.pc.setRemoteDescription({ type: "offer", sdp: s.sdp });
    this._still(link);
    await link.pc.setLocalDescription(await link.pc.createAnswer());
    const sdp = await this._gathered(link.pc);
    this._still(link);
    const answer = await this._signed(ANSWER, s.src, await sha256(signalBytes(s)), sdp);
    link.marks["offer-ready"] = Date.now();
    return encodeSignal(answer);
  }
  async finish(text) {
    const s = await this._verified(text, ANSWER);
    const link = this.links.get(s.src);
    if (!link || !link.offerId || !eq(s.ref, link.offerId)) throw new SignalingError("answer does not belong to an offer of mine");
    if (!this.trusts(link)) throw new SignalingError("the answer is signed with a key other than the one this session was offered to");
    this._still(link);
    link.offerId = null;
    link.marks["answer-applied"] = Date.now();
    await link.pc.setRemoteDescription({ type: "answer", sdp: s.sdp });
    this._still(link);
  }

  _free(remote) {                                    // an established link is protected; a half-made one must not block a fresh authenticated attempt
    const old = this.links.get(remote);
    if (!old || old.closed) return;
    if (old.open) throw new SignalingError("already have an RTC link to this peer");
    old.close(); this._onClosed(old, "replaced");
  }
  _newLink(remote, auth) {
    const pc = this._createPc(this.ice);
    const link = new Link(remote, pc, auth);
    this.links.set(remote, link);
    for (const k of [...this.complaints.keys()]) if (k.endsWith("\0" + remote)) this.complaints.delete(k);
    pc.addEventListener("connectionstatechange", () => { if (pc.connectionState === "closed" || pc.connectionState === "failed") this._onClosed(link, pc.connectionState); });
    return link;
  }
  _adopt(link, ch) { if (ch.label === RtcNode.LABEL && link.channel === null) { link.channel = ch; this._wire(link); } }
  _wire(link) {
    const ch = link.channel;
    ch.binaryType = "arraybuffer";
    ch.addEventListener("message", (ev) => this._receive(link, ev.data));
    ch.addEventListener("close", () => this._onClosed(link, "channel-closed"));
    const opened = () => {
      if (!this.trusts(link)) { this.revoke(link, "trust-changed"); return; }
      this.events.add(["open", link.remote]); link.marks.open = Date.now();
      this.mailbox.post(async () => { this.policy.touch(link.remote); this._changed(); }, true);
    };
    if (ch.readyState === "open") opened(); else ch.addEventListener("open", opened);
  }
  _onClosed(link, why = "closed") {
    if (link.closed) return;
    link.closed = true; link.why = why;
    this.events.add(["closed", link.remote]);
    link.close();
    this._changed();
  }
  _changed() { for (const f of [...this.listeners]) f(); }

  // ---- sending
  _transmit(dst, data, what = "?", control = false) {
    const link = this.links.get(dst);
    if (link && this.usable(link)) { link.channel.send(data); return true; }
    const hop = this.route(dst, control) ?? this._openHops(dst, control)[0] ?? null;
    if (hop === null) {
      this.undelivered++;
      this.drops.push([what, dst, !link ? "no-link" : link.closed ? "channel-closed" : "channel-not-open", this.events.length, Date.now()]);
      if (this.drops.length > 64) this.drops.shift();
      return false;
    }
    this.links.get(hop).channel.send(encodeForward(this._ttl(dst, hop, control), data));
    return true;
  }
  async _send(msg) { if (this._transmit(msg.dst, encodeMsg(msg), msg.kind)) this.trace.add(["tx", msg.kind, msg.dst, msg.epoch]); }
  async _sendRecord(rec) { if (this._transmit(rec.dst, encodePolicyFrame(rec), rec.kind, true)) this.trace.add(["tx", rec.kind, rec.dst, rec.n ?? rec.epoch]); }

  // ---- receiving: frames are queued and handled one at a time
  _receive(link, data) {
    if (!(data instanceof ArrayBuffer) && !ArrayBuffer.isView(data)) { this._drop("text", link); return; }
    const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    if (this.mailbox.pending > 4096) { this._drop("backlog", link); return; }        // a flood is shed, not queued without bound
    this.mailbox.post(() => this._onFrame(link, bytes), true);
  }
  async _onFrame(link, data) {
    if (!this.trusts(link)) {
      this._drop(!link.closed ? "revoked" : this.links.get(link.remote) !== link ? "stale" : "closed-link", link);
      if (!link.closed) this.revoke(link, "trust-changed");
      return;
    }
    const b0 = data[0];
    if (b0 === SIG || b0 === SIGNOTICE) { if (this.sig) await this.sig.onFrame(link, data); else this._drop("sig-disabled", link); return; }
    if (data.length > MAX_FRAME) return this._drop("oversize", link);
    if (b0 === DATA) return this._onData(link, data);
    if (b0 === FORWARD) return this._onForward(link, data);
    if (b0 === UNDELIVERED) return this._onUndelivered(link, data);
    if (b0 === 0x10 || b0 === 0x11 || b0 === 0x12) { if (this.discovery) await this.discovery.onFrame(link, data); else this._drop("discovery-off", link); return; }
    if (b0 === 2 || b0 === 3) {
      let rec;
      try { rec = decodePolicyFrame(data); } catch (e) { if (e instanceof WireError) return this._drop("malformed", link); throw e; }
      if (rec.src !== link.remote) return this._drop("wrong-channel", link, rec);
      if (!this._allow(link.remote, "control")) return this._drop("control-limit", link, rec);
      await this._deliverRecord(rec, link.remote);
      return;
    }
    let msg;
    try { msg = decodeMsg(data); } catch (e) { if (e instanceof WireError) return this._drop("malformed", link); throw e; }
    if (msg.src !== link.remote) return this._drop("wrong-channel", link, msg);
    await this._deliver(msg, link.remote);
  }
  async _onData(link, data) {
    let m;
    try { m = decodeData(data); } catch (e) { if (e instanceof WireError) return this._drop("malformed", link); throw e; }
    if (m.src !== link.remote || m.dst !== this.id) return this._drop("wrong-channel", link, m);
    if (!this._allow(link.remote, "data")) return this._drop("data-limit", link, m);
    if (await this.data.receive(m, true)) this.arrivals.add([m.kind, m.src, link.remote, m.epoch]);
  }
  async _deliver(msg, via) {
    const bad = this.peer.unauthenticated;
    await this.peer.receive(msg);
    if (this.peer.unauthenticated !== bad) { this._drop("unauthenticated", null, msg); return false; }
    this.trace.add(["rx", msg.kind, msg.src, msg.epoch]); this.arrivals.add([msg.kind, msg.src, via, msg.epoch]);
    return true;
  }
  async _deliverForwardedData(m, via) {
    const ok = await this.data.receive(m, false);
    if (ok) this.arrivals.add([m.kind, m.src, via, m.epoch]);
    return ok;
  }
  async _deliverRecord(rec, via) {
    const r = await this.policy.receive(rec);
    if (r === "unauthenticated") { this._drop("unauthenticated", null, rec); return false; }
    this.trace.add(["rx", rec.kind, rec.src, rec.epoch ?? rec.n]); this.arrivals.add([rec.kind, rec.src, via, rec.epoch ?? rec.n]);
    return true;
  }

  async _onForward(link, data) {
    let ttl, msg;
    try {
      if (data.length < 3) throw new WireError("short");
      ttl = data[1];
      const inner = data.subarray(2);
      msg = inner[0] === 2 || inner[0] === 3 ? decodePolicyFrame(inner) : inner[0] === DATA ? decodeData(inner) : decodeMsg(inner);
    } catch (e) { if (e instanceof WireError) return this._drop("malformed", link); throw e; }
    if (ttl > MAX_RELAYS) return this._drop("malformed", link, msg);
    const control = msg.type !== undefined;
    const named = msg.dst === this.id ? control && this.policy.handsOver(msg, link.remote) : this.policy.forwards(msg, link.remote).named.length > 0;
    if (!this._hops(msg.src, [msg.src]).includes(link.remote) && !named) return this._drop("wrong-path", link, msg);
    if (!this._allow(link.remote, control ? "control" : "relay")) return this._drop(control ? "control-limit" : "relay-limit", link, msg);
    if (msg.dst === this.id) {
      if (await (control ? this._deliverRecord(msg, link.remote) : msg.kind === "DATA" ? this._deliverForwardedData(msg, link.remote) : this._deliver(msg, link.remote))) {
        const k = `${msg.src}\0${link.remote}`;
        if (this.complaints.get(k)?.[0] === NO_ROUTE) this.complaints.delete(k);
      }
      return;
    }
    if (ttl === 0) return this._drop("ttl", link, msg);
    const { allowed } = this.policy.forwards(msg, link.remote);
    const configured = this.forward.has(`${msg.src}\0${msg.dst}`);
    if (!allowed.length && !configured) {
      this._drop(control && !this.policy.carryControl ? "control-refused" : "relay-refused", link, msg);
      return this._undelivered(link, msg.dst, REFUSED, msg.src);
    }
    const key = this.keys.get(msg.src);
    if (!key || !(await (control ? policyAuthentic(msg, key) : msg.kind === "DATA" ? dataAuthentic(msg, key) : authentic(msg, key)))) return this._drop("relay-invalid", link, msg);
    const hops = [...new Set(allowed.map((l) => l.next))];
    if (configured) for (const h of this._hops(msg.dst, [msg.dst])) if (!hops.includes(h)) hops.push(h);
    const ahead = hops.filter((h) => h !== link.remote);
    const nxt = ahead.map((h) => this.links.get(h)).find((l) => l && this.usable(l)) ?? null;
    if (!ahead.length) this._drop("u-turn", link, msg);
    else if (!nxt) { this._drop("no-route", link, msg); this._undelivered(link, msg.dst, NO_ROUTE, msg.src); }
    else {
      nxt.channel.send(encodeForward(ttl - 1, data.subarray(2)));
      this.relayed.add([msg.kind, msg.src, msg.dst, msg.epoch ?? msg.n, ttl - 1]);
      this.forwarded[control ? "control" : "data"]++;
      this.decisions.push([Math.round(this._clock() * 1000) / 1000, "forwarded", link.remote, msg.kind, msg.src, msg.dst]);
    }
  }

  _undelivered(link, dst, reason, origin = null) {
    if (!this._allow(link.remote, "notice")) return this._drop("notice-limit", link);
    link.channel.send(encodeUndelivered(reason, dst, origin === null || origin === link.remote ? null : origin));
  }
  _onUndelivered(link, data) {
    let u;
    try { u = decodeUndelivered(data); } catch (e) { if (e instanceof WireError) return this._drop("malformed", link); throw e; }
    if (!this._allow(link.remote, "notice")) return this._drop("notice-limit", link);
    const origin = u.origin ?? this.id;
    if (origin === this.id) {
      if (!this._hops(u.dst).includes(link.remote)) this._drop("wrong-path", link);
      else if (this.links.get(link.remote) !== link) this._drop("stale", link);
      else this.complaints.set(`${u.dst}\0${link.remote}`, [u.reason, this._clock()]);
    } else if (this.links.get(link.remote) !== link) this._drop("stale", link);
    else {
      const before = this.policy.upstream(origin, u.dst, link.remote);
      if (!before.length) this._drop("wrong-path", link);
      for (const prev of before) { const back = this.links.get(prev); if (back && this.usable(back)) this._undelivered(back, u.dst, u.reason, origin); }
    }
  }

  // ---- edge / transport relationship
  status(y) {
    const [epoch, logical] = this.peer.view(y);
    const link = this.links.get(y);
    return { logical, epoch, rtc: !link ? "none" : this.usable(link) ? "open" : "closed" };
  }
  _static(dst) { const r = this.routes[dst]; return r === undefined ? [] : typeof r === "string" ? [r] : [...r]; }
  _hops(dst, dflt = [], control = false) {
    const st = this._static(dst);
    const derived = [...new Set(this.policy.reach(dst, control).map(([h]) => h))];
    const all = [...st, ...derived.filter((h) => !st.includes(h))];
    return all.length ? all : [...dflt];
  }
  _ttl(dst, hop, control = false) {
    const ttls = this._static(dst).includes(hop) ? [MAX_TTL] : [];
    for (const [h, t] of this.policy.reach(dst, control)) if (h === hop) ttls.push(t);
    return ttls.length ? Math.max(...ttls) : MAX_TTL;
  }
  _openHops(dst, control = false) { return this._hops(dst, [], control).filter((h) => this.links.has(h) && this.usable(this.links.get(h))); }
  _believed(dst, hop) { const c = this.complaints.get(`${dst}\0${hop}`); return !!c && this._clock() - c[1] <= this.unreachableTtl; }
  route(y, control = false) {
    const l = this.links.get(y);
    if (l && this.usable(l)) return y;
    return this._openHops(y, control).find((h) => !this._believed(y, h)) ?? null;
  }
  path(y) { const hop = this.route(y); return hop === null ? "none" : hop === y ? "direct" : "multihop"; }
  edgeUsable(y) { return this.peer.view(y)[1] === LINKED && this.path(y) !== "none"; }
  describe(y) {
    const [epoch, logical] = this.peer.view(y);
    return { logical, epoch, directRtc: this.status(y).rtc === "open", path: this.path(y), usable: this.edgeUsable(y) };
  }
  quiet = (y) => { const l = this.links.get(y); return !!l && this.usable(l); };

  // ---- lifecycle
  start(intervalMs = 500) {
    this._ticker = setInterval(() => this.mailbox.post(async () => { await this.peer.tick(this.quiet); await this.policy.tick(); }, true), intervalMs);
  }
  async close() {
    if (this._ticker) clearInterval(this._ticker);
    await this.mailbox.idle();
    for (const l of this.links.values()) { this._onClosed(l, "closed-locally"); l.close(); }
  }
}
