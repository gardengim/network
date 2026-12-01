// The policy agent of PROTOCOL.md sections 13-15 and 26 (policy.py): consent as signed stances, synchronization summaries, reclamation of
// working state, and the derivation of relay permissions and routes. Local state only; `send(frame)` hands a signed record or summary to a
// transport. Every durable change goes to the store BEFORE it is applied in memory or announced (write-before-send): if the store throws, the
// decision did not happen and nothing was sent.
import { MAX_FRAME, CONSENT, encodeRecord, recordSigned, syncSigned, policySigned } from "../protocol/wire.js";
import { ident, cmpId } from "../protocol/bytes.js";
import { verify } from "../crypto/ed25519.js";
import { IDLE, INCOMING, LINKED, OUTGOING } from "./messaging.js";

export const PROPOSE = "POLICY_PROPOSE", ACCEPT = "POLICY_ACCEPT", WITHDRAW = "POLICY_WITHDRAW";
export const MAX_POLICIES = 64, MAX_HISTORY = 4096, RETRY_CAP = 16;
const LIMIT63 = 1n << 63n;

export class CapacityError extends Error {
  constructor(kind, limit) {
    super(kind === "active" ? `too many policies (${limit})` : `policy history full (${limit})`);
    this.kind = kind; this.limit = limit;
  }
}

const ids = new WeakMap();
export async function policyId(p) {                                  // cached: hashing is asynchronous in Web Crypto
  let v = ids.get(p);
  if (v === undefined) { v = await p.id(); ids.set(p, v); }
  return v;
}

const cmpIN = (a, b) => (a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : a[1] !== b[1] ? (a[1] < b[1] ? -1 : 1) : 0);
const ZERO = [0n, 0n];
const asc = (a, b) => (a < b ? -1 : a > b ? 1 : 0);                   // for the hex policy ids (ASCII)

export async function signRecord(r, identity) { return { ...r, type: "record", epoch: r.n, sig: await identity.sign(recordSigned(r)) }; }
export async function signSync(s, identity) { return { ...s, type: "sync", kind: "POLICY_SYNC", epoch: 0n, sig: await identity.sign(syncSigned(s)) }; }
export const policyAuthentic = (x, publicRaw) => verify(publicRaw, x.sig, policySigned(x));

// Durable policy state, in memory. The IndexedDB store extends this: every mutator writes its transaction first and updates memory after.
export class MemoryPolicyStore {
  constructor() { this.pol = new Map(); this.stances = new Map(); this.arch = new Set(); this.cred = new Map(); }
  async load() { return [...this.pol.keys()].filter((p) => !this.arch.has(p)).sort(asc).map((pid) => this._one(pid)); }
  _one(pid) { return [this.pol.get(pid), new Map(this.stances.get(pid))]; }
  async save(policy, peer, inc, n, kind, active = true) {
    const pid = await policyId(policy);
    this.pol.set(pid, this.pol.get(pid) ?? policy);
    const m = this.stances.get(pid) ?? new Map();
    const old = m.get(peer);
    if (!old || cmpIN([inc, n], [old[0], old[1]]) > 0) m.set(peer, [inc, n, kind]);   // only a strictly newer (inc, n) replaces a row
    this.stances.set(pid, m);
    if (active) this.arch.delete(pid);
  }
  async archive(pid) { this.arch.add(pid); }
  async archived(pid) { return this.arch.has(pid) ? this._one(pid) : null; }
  async historyCount() { return this.pol.size; }
  async forget(pid) {
    if (!this.arch.has(pid)) return false;
    this.stances.delete(pid); this.arch.delete(pid); this.pol.delete(pid);
    return true;
  }
  async credentials() { return new Map(this.cred); }
  async setCredential(peer, gen) { this.cred.set(peer, gen); }
  async forgetPeer(peer, gen = null) {
    for (const m of this.stances.values()) m.delete(peer);
    if (gen === null) this.cred.delete(peer); else this.cred.set(peer, gen);
  }
}

class Entry {
  constructor(policy, pid) { this.policy = policy; this.pid = pid; this.stance = new Map(); this.acked = new Map(); }
}

export class PolicyAgent {
  constructor({ id, peer, identity, keys, send, store = new MemoryPolicyStore(), lifetime = () => 0, maxActive = MAX_POLICIES, maxHistory = MAX_HISTORY }) {
    this.id = id; this.peer = peer; this._identity = identity; this._keys = keys; this._send = send; this.store = store; this.lifetime = lifetime;
    this._cred = new Map(); this.state = new Map(); this.wait = new Map(); this.realized = new Set();
    this.unauthenticated = 0; this.ignored = 0; this.stale = 0; this.full = 0; this.noted = 0;
    this.maxActive = maxActive; this.maxHistory = maxHistory;
    this._owed = new Map();
    this.refused = { active: 0, history: 0 };
    this.carryControl = true;
  }

  // Load the durable state. Separate from the constructor because it is asynchronous.
  async open() {
    this._cred = await this.store.credentials();
    for (const [policy, stances] of await this.store.load()) {
      const e = new Entry(policy, await policyId(policy));
      for (const [p, s] of stances) e.stance.set(p, s);
      this.state.set(e.pid, e);
    }
    return this;
  }

  // ---- my decisions (explicit; nothing here is triggered by receiving a proposal)
  async propose(policy) {
    if (!policy.parties.includes(this.id)) throw new Error("only a party can propose a policy");
    const pid = await policyId(policy);
    const arch = this.state.has(pid) ? null : await this._lookup(pid);
    if (!this.state.has(pid)) {
      if (this.state.size >= this.maxActive) throw new CapacityError("active", this.maxActive);
      if (arch === null && (await this._history()) >= this.maxHistory) throw new CapacityError("history", this.maxHistory);
    }
    const probe = { type: "record", kind: PROPOSE, src: this.id, dst: "", inc: 1n << 62n, n: 1n << 62n, policy, sig: new Uint8Array(64) };
    for (const t of policy.members) if (t !== this.id && encodeRecord({ ...probe, dst: t }).length > MAX_FRAME) throw new Error(`policy too large to send (${MAX_FRAME} bytes at most)`);
    const isNew = !this.state.has(pid);
    const e = this.state.get(pid) ?? this._load(policy, pid, arch);
    try { await this._decide(e, PROPOSE); } catch (err) { if (isNew) this.state.delete(pid); throw err; }
    return pid;
  }

  async accept(pid) {
    let e = this.state.get(pid), borrowed = false;
    if (!e) {                                                           // an archived policy: accepting it is the explicit decision to take part again
      const arch = await this._lookup(pid);
      if (!arch || !arch[0].members.includes(this.id)) return false;
      if (this.state.size >= this.maxActive) throw new CapacityError("active", this.maxActive);
      e = this._load(arch[0], pid, arch); borrowed = true;
    }
    try {
      if (!e.policy.members.includes(this.id) || this._consents(e, this.id)) return false;
      if (!e.policy.parties.some((x) => x !== this.id && this._consents(e, x))) return false;
      await this._decide(e, ACCEPT);
      borrowed = false;
      return true;
    } finally { if (borrowed) this.state.delete(pid); }                 // refused (or failed): it stays archived as it was
  }

  async withdraw(pid) {
    const e = this.state.get(pid);
    if (!e || !e.policy.members.includes(this.id) || this._stance(e, this.id) === WITHDRAW) return false;
    await this._decide(e, WITHDRAW);
    return true;
  }

  async _decide(e, kind) {
    const [oldInc, oldN] = e.stance.get(this.id) ?? [0n, 0n, null];
    const inc = this.peer.inc > oldInc ? this.peer.inc : oldInc;        // never below what I already announced, even if my clock went back
    const n = inc === oldInc ? oldN + 1n : 1n;
    await this._set(e, this.id, inc, n, kind);                          // durable BEFORE anything is sent
    for (const t of this._others(e)) { this.wait.delete(t); await this._push(e, t); }
    await this.sync();
  }

  async _set(e, who, inc, n, kind) {
    await this.store.save(e.policy, who, inc, n, kind);                 // also un-archives: this policy is held now
    e.stance.set(who, [inc, n, kind]);
  }

  _peersOf(p) {
    const mine = p.parties.includes(this.id) ? p.members : p.members.includes(this.id) ? p.parties : [];
    return mine.filter((t) => t !== this.id);
  }
  _others(e) { return this._peersOf(e.policy); }
  async _push(e, t) { await this._sendStance(e.policy, e.stance.get(this.id), t); }
  async _sendStance(policy, stance, t) {
    const [inc, n, kind] = stance;
    await this._send(await signRecord({ kind, src: this.id, dst: t, inc, n, policy }, this._identity));
  }

  // ---- the archive
  async _lookup(pid) { return this.store.archived(pid); }
  async _history() { return this.store.historyCount(); }
  _load(policy, pid, arch) {
    const e = new Entry(policy, pid);
    this.state.set(pid, e);
    if (arch) for (const [p, s] of arch[1]) e.stance.set(p, s);
    return e;
  }
  async _note(policy, peer, inc, n, kind) { await this.store.save(policy, peer, inc, n, kind, false); }

  async history(pid) { const a = await this._lookup(pid); return a ? { policy: a[0].toDict(), stances: new Map(a[1]) } : null; }
  async capacity() {
    const hist = await this._history();
    return { active: this.state.size, maxActive: this.maxActive, history: hist, maxHistory: this.maxHistory, archived: hist - this.state.size, refused: { ...this.refused }, noted: this.noted };
  }

  // null if the active working state of `pid` may be released now, else why not (PROTOCOL.md 26.2). Conservative: only after MY explicit withdrawal.
  reclaimable(pid, force = false) {
    const e = this.state.get(pid);
    if (!e) return "not active";
    if (this._stance(e, this.id) !== WITHDRAW) return "no withdrawal of mine";
    if (!force) {
      const mine = e.stance.get(this.id).slice(0, 2);
      const parties = e.policy.parties;
      for (const [y] of this.peer.closing.values()) if (parties.some((x) => x !== this.id && x === y && this._stance(e, x) !== WITHDRAW)) return "a disconnect is unfinished";
      if (this._others(e).some((t) => cmpIN(e.acked.get(t) ?? ZERO, mine) < 0 && this._stance(e, t) !== WITHDRAW)) return "my withdrawal is not acknowledged";
    }
    return null;
  }

  async reclaim(pid = null, force = false) {
    const out = [];
    for (const q of pid !== null ? [pid] : [...this.state.keys()].sort(asc)) {
      if (this.reclaimable(q, force) !== null) continue;
      const e = this.state.get(q);
      const mine = e.stance.get(this.id).slice(0, 2);
      const owed = new Map(this._others(e).filter((t) => cmpIN(e.acked.get(t) ?? ZERO, mine) < 0).map((t) => [t, mine]));
      await this.store.archive(q);                                     // one durable write; if it throws the policy is still active
      this.state.delete(q);
      if (owed.size) this._owed.set(q, owed);
      out.push(q);
    }
    if (out.length) await this.sync();
    return out;
  }

  // EXPLICIT forgetting (PROTOCOL.md 26.8): ends replay protection for this policy HERE. Only a local decision calls it.
  async forget(pid) {
    if (this.state.has(pid)) throw new Error("an active policy cannot be forgotten: withdraw it and reclaim it first");
    this._owed.delete(pid);
    return this.store.forget(pid);
  }

  // ---- what arrives: "ok" | "stale" | "ignored" | "unauthenticated". Never treats a proposal as consent of mine.
  async receive(r) {
    const key = this._keys.get(r.src);
    if (r.dst !== this.id || r.src === this.id) { this.ignored++; return "ignored"; }
    if (!key || !(await policyAuthentic(r, key))) { this.unauthenticated++; return "unauthenticated"; }
    if (r.type === "sync") return this._onSummary(r);
    if ((r.inc > r.n ? r.inc : r.n) >= LIMIT63) { this.ignored++; return "ignored"; }    // the durable store keeps signed 64-bit integers
    const p = r.policy;
    if (!p.members.includes(this.id) || !p.members.includes(r.src) || (r.kind === PROPOSE && !p.parties.includes(r.src))) { this.ignored++; return "ignored"; }
    const pid = await policyId(p);
    let e = this.state.get(pid);
    if (!e) {
      const arch = await this._lookup(pid);
      if (arch) return this._onArchived(r, pid, arch);
      const kind = this.state.size >= this.maxActive ? "active" : (await this._history()) >= this.maxHistory ? "history" : null;
      if (kind) { this.refused[kind]++; this.full++; this.ignored++; return "ignored"; }   // a held policy is never displaced to make room
      e = new Entry(p, pid);
    }
    const old = e.stance.get(r.src);
    if (old && cmpIN([r.inc, r.n], [old[0], old[1]]) <= 0) { this.stale++; return "stale"; }    // a duplicate, or older than what I have
    await this._credit(r.src);                                           // which approval this peer's statements are authenticated under, stored with them
    await this._set(e, r.src, r.inc, r.n, r.kind);                       // stored before it is acted on or acknowledged
    this.state.set(pid, e);
    await this.sync();
    await this._send(await this._summary(r.src, true));                  // acknowledges it: "heard" now covers this record
    return "ok";
  }

  async _onArchived(r, pid, [policy, stances]) {
    const old = stances.get(r.src);
    if (old && cmpIN([r.inc, r.n], [old[0], old[1]]) <= 0) { this.stale++; return "stale"; }
    await this._credit(r.src);
    await this._note(policy, r.src, r.inc, r.n, r.kind);
    this.noted++;
    await this._send(await this._summary(r.src, true, [pid]));
    const mine = stances.get(this.id);
    if (mine && this._peersOf(policy).includes(r.src)) await this._sendStance(policy, mine, r.src);
    return "ok";
  }

  async _credit(peer) {                  // a statement of `peer` is about to be kept: it was just authenticated, so under the approval it holds now
    const gen = this.lifetime(peer);
    if (this._cred.get(peer) !== gen) { await this.store.setCredential(peer, gen); this._cred.set(peer, gen); }
  }

  // The key that authenticated `peer` is gone: what it said under that key is no longer authenticated, so it is dropped, durably.
  // MY OWN stances and the policies stay. The next statements of the peer are accepted from zero.
  async forgetRemote(peer, gen = null) {
    if (peer === this.id) return;
    await this.store.forgetPeer(peer, gen);
    for (const e of this.state.values()) { e.stance.delete(peer); e.acked.delete(peer); }
    this.wait.delete(peer); this.realized.delete(peer);
    if (gen === null) this._cred.delete(peer); else this._cred.set(peer, gen);
    await this.sync();
  }

  // At startup, with the trust directory's lifetimes: stances stored under an approval that is no longer the one are dropped.
  async rebind(lifetimes) {
    const peers = new Set([...this.state.values()].flatMap((e) => [...e.stance.keys()]).filter((p) => p !== this.id));
    for (const peer of [...new Set([...peers, ...this._cred.keys()])].sort(cmpId)) {
      const gen = lifetimes.get(peer);
      if (gen === undefined) { if (peers.has(peer) || this._cred.has(peer)) await this.forgetRemote(peer); }
      else if (!this._cred.has(peer)) { await this.store.setCredential(peer, gen); this._cred.set(peer, gen); }
      else if (this._cred.get(peer) !== gen) await this.forgetRemote(peer, gen);
    }
  }

  async _summary(dst, reply, extra = []) {
    const rows = [];
    for (const pid of [...this.state.keys()].sort(asc)) {
      const e = this.state.get(pid);
      if (this._others(e).includes(dst)) rows.push([pid, ...(e.stance.get(this.id) ?? ZERO).slice(0, 2), ...(e.stance.get(dst) ?? ZERO).slice(0, 2)]);
    }
    let room = Math.floor((MAX_FRAME - 2 - ident(this.id).length - ident(dst).length - 2 - 64) / 40) - rows.length;
    for (const pid of [...new Set(extra)].sort(asc)) {
      if (room <= 0) break;
      const arch = this.state.has(pid) ? null : await this._lookup(pid);
      if (arch && this._peersOf(arch[0]).includes(dst)) { rows.push([pid, ...(arch[1].get(this.id) ?? ZERO).slice(0, 2), ...(arch[1].get(dst) ?? ZERO).slice(0, 2)]); room--; }
    }
    rows.sort((a, b) => asc(a[0], b[0]));
    return signSync({ src: this.id, dst, reply, entries: rows }, this._identity);
  }

  // src tells me which of MY stances it holds (acknowledgment) and, implicitly, which it lacks (resend).
  async _onSummary(s) {
    const heard = new Map(s.entries.map((row) => [row[0], row.slice(3, 5)]));
    for (const [pid, e] of [...this.state].sort((a, b) => asc(a[0], b[0]))) {
      const mine = e.stance.get(this.id);
      if (!mine || !this._others(e).includes(s.src)) continue;
      const h = heard.get(pid) ?? ZERO;
      const cur = e.acked.get(s.src) ?? ZERO;
      e.acked.set(s.src, cmpIN(h, cur) > 0 ? h : cur);
      if (cmpIN(h, mine.slice(0, 2)) < 0) await this._push(e, s.src);
    }
    for (const row of s.entries) {            // a policy I released: its withdrawal is still mine to deliver when the peer says it lacks it
      if (this.state.has(row[0])) continue;
      const owed = this._owed.get(row[0]);
      if (owed && owed.has(s.src) && cmpIN(row.slice(3, 5), owed.get(s.src)) >= 0) { owed.delete(s.src); if (!owed.size) this._owed.delete(row[0]); }
      const arch = await this._lookup(row[0]);
      const mine = arch ? arch[1].get(this.id) : null;
      if (mine && this._peersOf(arch[0]).includes(s.src) && cmpIN(row.slice(3, 5), mine.slice(0, 2)) < 0) await this._sendStance(arch[0], mine, s.src);
    }
    if (!s.reply) await this._send(await this._summary(s.src, true, s.entries.map((r) => r[0])));   // a request is always answered; an answer never is
    return "ok";
  }

  // A transport to peer just came up (or came back): forget what it acknowledged and ask again.
  touch(peer) {
    for (const e of this.state.values()) {
      for (const t of this._others(e)) {
        if (t === peer || e.policy.legs(this.id, this.id, t).some((l) => l.next === peer && l.n >= 2)) { e.acked.delete(t); this.wait.delete(t); }
      }
    }
    this.wait.delete(peer);
  }

  unacked() {
    const out = new Set();
    for (const e of this.state.values()) {
      const mine = e.stance.get(this.id);
      if (!mine) continue;
      for (const t of this._others(e)) if (cmpIN(e.acked.get(t) ?? ZERO, mine.slice(0, 2)) < 0) out.add(t);
    }
    return out;
  }

  // Retry only what is unacknowledged, backing off up to RETRY_CAP ticks; acknowledged state is silent.
  async tick() {
    const todo = new Set([...this.unacked(), ...[...this._owed.values()].flatMap((d) => [...d.keys()])]);
    for (const t of [...this.wait.keys()]) if (!todo.has(t)) this.wait.delete(t);
    for (const t of [...todo].sort(cmpId)) {
      let w = this.wait.get(t);
      if (!w) { w = [1, 1]; this.wait.set(t, w); }
      w[0] -= 1;
      if (w[0] <= 0) {
        await this._send(await this._summary(t, false, [...this._owed].filter(([, d]) => d.has(t)).map(([pid]) => pid)));
        for (const e of this.state.values()) {      // a relay on a long path cannot judge a summary about a policy it was never shown: show it
          if (e.stance.has(this.id) && this._others(e).includes(t) && !e.acked.has(t) && e.policy.legs(this.id, this.id, t).some((l) => l.n >= 2)) await this._push(e, t);
        }
        w[1] = Math.min(w[1] * 2, RETRY_CAP);
        w[0] = w[1];
      }
    }
    await this.sync();
  }

  // ---- derivation
  _stance(e, peer) { return (e.stance.get(peer) ?? [0n, 0n, null])[2]; }
  _consents(e, peer) { return CONSENT.includes(this._stance(e, peer)); }
  agreed(pid) { const e = this.state.get(pid); return !!e && e.policy.parties.includes(this.id) && e.policy.parties.every((x) => this._consents(e, x)); }
  _live(e) { return e.policy.parties.some((x) => this._consents(e, x)); }

  // [[first hop, ttl]] toward dst in preference order (PROTOCOL.md 13.5, 15.3). `control`: a record or summary, which may also use paths
  // of two or more relays whether or not they have consented.
  reach(dst, control = false) {
    const out = [];
    for (const pid of [...this.state.keys()].sort(asc)) {
      const e = this.state.get(pid), p = e.policy;
      if (!p.members.includes(this.id) || !p.members.includes(dst)) continue;
      if (control && !p.parties.includes(this.id) && !p.parties.includes(dst)) continue;
      const both = p.parties.includes(this.id) && p.parties.includes(dst);
      const standing = both && (this._live(e) || !p.parties.every((x) => e.stance.has(x)));
      for (const leg of p.legs(this.id, this.id, dst)) {
        const ok = (control && leg.n >= 2) || ((standing || (control && leg.between.length === 0)) && leg.between.every((r) => this._consents(e, r)));
        if (ok && !out.some(([h, n]) => h === leg.next && n === leg.between.length)) out.push([leg.next, leg.between.length]);
      }
    }
    return out;
  }
  hops(dst) { return [...new Set(this.reach(dst).map(([h]) => h))]; }

  _about(m) {
    if (m.type === "record") return [this._byPolicy(m.policy) ?? new Entry(m.policy, null)];
    if (m.type === "sync") return m.entries.filter((row) => this.state.has(row[0])).map((row) => this.state.get(row[0]));
    return [...this.state.values()];
  }
  _byPolicy(policy) { for (const e of this.state.values()) if (samePolicy(e.policy, policy)) return e; return null; }

  // I am neither end of m (src -> dst) and `via` just handed it to me -> {named, allowed} legs (section 15).
  forwards(m, via) {
    const data = m.type === undefined;                 // a link message (Msg) has no `type`
    const named = [], allowed = [];
    for (const e of this._about(m)) {
      const p = e.policy;
      if (p.parties.includes(this.id) || !p.members.includes(this.id)) continue;
      if (data && !(p.parties.length === 2 && p.parties.includes(m.src) && p.parties.includes(m.dst))) continue;
      if (!data && !(p.members.includes(m.src) && p.members.includes(m.dst) && (p.parties.includes(m.src) || p.parties.includes(m.dst)))) continue;
      for (const leg of p.legs(this.id, m.src, m.dst)) {
        if (leg.prev === via && leg.next !== null) {
          named.push(leg);
          if ((!data && leg.n >= 2 && this.carryControl) || (this._consents(e, this.id) && this._live(e))) allowed.push(leg);
        }
      }
    }
    return { named, allowed };
  }

  upstream(origin, dst, nxt) {
    const out = new Set();
    for (const e of this.state.values()) {
      if (!e.policy.members.includes(this.id) || e.policy.parties.includes(this.id)) continue;
      for (const l of e.policy.legs(this.id, origin, dst)) if (l.next === nxt && l.prev !== null) out.add(l.prev);
    }
    return [...out];
  }

  handsOver(m, via) {
    for (const e of this._about(m)) {
      const p = e.policy;
      if (p.members.includes(this.id) && p.members.includes(m.src) && (p.parties.includes(m.src) || p.parties.includes(this.id))) {
        if (p.legs(this.id, m.src, this.id).some((l) => l.prev === via)) return true;
      }
    }
    return false;
  }

  permits() {                                          // (src, dst) pairs I agreed to relay: I consented as a relay, and a party still stands behind it
    const out = [];
    for (const e of this.state.values()) {
      if (e.policy.members.includes(this.id) && !e.policy.parties.includes(this.id) && this._consents(e, this.id) && this._live(e)) {
        const [x, y] = e.policy.parties;
        out.push([x, y], [y, x]);
      }
    }
    return out;
  }

  wanted() {
    const out = new Set();
    for (const e of this.state.values()) {
      if (e.policy.parties.includes(this.id) && this.agreed(e.pid)) for (const x of e.policy.parties) if (x !== this.id) out.add(x);
    }
    return out;
  }

  // Make the link layer match the agreements, using only the ordinary link operations. Links that exist for other reasons are never touched.
  async sync() {
    const wanted = this.wanted();
    for (const y of [...wanted].sort(cmpId)) {
      const st = this.peer.view(y)[1];
      if ((st === IDLE || st === INCOMING) && (await this.peer.propose(y))) this.realized.add(y);
    }
    for (const y of [...this.realized].filter((x) => !wanted.has(x)).sort(cmpId)) {
      const st = this.peer.view(y)[1];
      if (st === LINKED) await this.peer.disconnect(y);
      else if (st === OUTGOING) await this.peer.cancel(y);
      this.realized.delete(y);
    }
  }

  describe(pid) {
    const e = this.state.get(pid);
    if (!e) return null;
    return { policy: e.policy.toDict(), stances: Object.fromEntries([...e.stance.keys()].sort(cmpId).map((x) => [x, this._stance(e, x)])), agreed: this.agreed(pid) };
  }
}

const samePolicy = (a, b) => a === b || (a.parties.join("\0") === b.parties.join("\0") && a.relays.join("\0") === b.relays.join("\0") && JSON.stringify(a.paths) === JSON.stringify(b.paths));
