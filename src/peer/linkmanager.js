// Policy-driven RTC connection establishment (autolink.py, Experiment 08/08.1/12/15). Consent, desired adjacency, authorization and RTC state stay
// separate: transport permission is not consent to carry traffic. A connection is opened by the neighbour with the SMALLER ID (no glare, no
// negotiation); a browser that is the larger ID can only wait to be called, and says so (`status().rtc`, `failure`) instead of breaking the rule.
// Signaling carriers (how a signed offer reaches the answerer): an explicit RTC path (SignalHub), or a `carrier` registered under a name and named
// by a contact locator (the WSS adapter of 18.2, manual exchange). No TCP listener exists in a browser, so nothing here listens.
import { cmpId, b64encode, b64decodeValidate } from "../protocol/bytes.js";
import { decodeSignal, OFFER } from "../protocol/wire.js";
import { CONSENT } from "../protocol/wire.js";
import { policyId } from "./policy.js";
import { validPath, Call, SigError } from "../signaling/hub.js";
import { SignalingError } from "../rtc/node.js";

const WITHDRAW = "POLICY_WITHDRAW";
export const Retry = (o = {}) => ({ attempts: 8, base: 0.25, cap: 2, stable: 2, rest: 30, spread: 0, ...o });
export const retryDelay = (r, failures) => Math.min(r.cap, r.base * 2 ** Math.max(0, failures - 1));

// ---- pure derivation
export function failureClass(e, stage, link) {
  const text = String(e?.message ?? e);
  if (text === "no contact address") return "no-contact";
  if (text === "relay refused") return "relay-refused";
  if (text === "path lost" || text === "no signaling path") return "path-lost";
  if (text === "cancelled by peer") return "cancelled-by-peer";
  if (text.includes("no longer authorized") || text.includes("trust")) return "authorization";
  if (["cancelled", "abandoned by the operator", "no longer needed", "closed"].includes(text)) return "abandoned";
  const timedOut = text === "timeout" || /timeout/i.test(text);
  if (stage === "contact" || stage === "signaling") {
    if (text === "ice-gathering timeout") return "ice-gathering";
    if (link && !link.marks?.["offer-ready"] && timedOut) return "ice-gathering";
    if (timedOut) return "signaling-timeout";
    if (text === "refused") return "signaling-refused";
    if (text.startsWith("signaling failed:")) return "signaling-unreachable";
    return "signaling-rejected";
  }
  return timedOut ? "connect-timeout" : "connect-failed";
}
export function adjacent(policy, me) {
  const out = [];
  for (const route of policy.routes.length ? policy.routes : [[]]) {
    const chain = [policy.parties[0], ...route, policy.parties[1]], i = chain.indexOf(me);
    if (i < 0) continue;
    if (i) out.push(chain[i - 1]);
    if (i + 1 < chain.length) out.push(chain[i + 1]);
  }
  return [...new Set(out)];
}
export function authorizes(me, policy, stances, declared) {
  const mine = stances.get(me);
  if (mine === WITHDRAW || policy.parties.every((p) => stances.get(p) === WITHDRAW)) return false;
  return !!(declared || CONSENT.includes(mine));
}
export function neighbours(me, entries) {
  const desired = new Map(), allowed = new Map();
  const add = (m, n, id) => { if (!m.has(n)) m.set(n, new Set()); m.get(n).add(id); };
  for (const [policy, stances, declared, id] of entries) for (const n of adjacent(policy, me)) {
    add(desired, n, id);
    if (authorizes(me, policy, stances, declared)) add(allowed, n, id);
  }
  const fin = (m) => new Map([...m].map(([k, v]) => [k, [...v].sort()]));
  return [fin(desired), fin(allowed)];
}
export const initiator = (a, b) => cmpId(a, b) < 0;            // the smaller ID sends the offer

class Refused extends Error { constructor(reason) { super(reason); this.reason = reason; } }
class Nb { constructor() { Object.assign(this, { failures: 0, next: 0, up: null, error: null, dials: 0, armed: false, failure: null, gone: null, seekFailures: 0, seekNext: 0, refresh: false, contact: null, turn: 0, via: null }); } }

const until = (fn, ms) => new Promise((ok, no) => { const end = Date.now() + ms; const t = () => { if (fn()) return ok(); if (Date.now() > end) return no(new Error("timeout")); setTimeout(t, 20); }; t(); });

export class LinkManager {
  // contacts: peer -> locator ({carrier, ...}) for neighbours I may have to call; carriers: name -> async (locator, offerCb, timeoutMs) => answer bytes
  constructor(node, { contacts = {}, retry = {}, tickMs = 100, timeout = 10, maxPending = 8, linger = null, discovery = null, signalPaths = null, carriers = {}, jitter = null } = {}) {
    this.node = node; this.contacts = new Map(Object.entries(contacts)); this.retry = Retry(retry); this.tickMs = tickMs; this.timeout = timeout; this.maxPending = maxPending;
    this.linger = linger; this.discovery = discovery ?? node.discovery; this.jitter = jitter; this.carriers = { ...carriers };
    this.signalPaths = new Map(); for (const p of signalPaths ?? []) this.addPath(p);
    this.sig = node.sig ?? null;
    if (this.sig) { this.sig.responder = (src, ch, offer, alive) => this._sigRespond(src, ch, offer, alive); this.sig.screen = (src) => this._sigScreen(src); this.sig.retire = (l, w) => this.retire(l, w); }
    this.declared = new Map(); this.refused = {}; this.n = new Map(); this.dialing = new Map(); this._half = new Map(); this.removed = {}; this._answering = new Set(); this._hist = new Map();
    this._timer = null; this._wake = () => { this._pending = true; };
    this._busy = 0;
  }
  _count(o, k) { o[k] = (o[k] ?? 0) + 1; }
  // ---- explicit RTC signaling paths (local configuration only: nothing is searched for, announced or learned)
  addPath(path) {
    path = validPath(path, this.node.id); const k = path[path.length - 1];
    const known = this.signalPaths.get(k) ?? []; if (!known.some((p) => p.join("\0") === path.join("\0"))) known.push(path); this.signalPaths.set(k, known); return path;
  }
  removePath(path) {
    const k = path[path.length - 1], known = (this.signalPaths.get(k) ?? []).filter((p) => p.join("\0") !== path.join("\0"));
    if (known.length) this.signalPaths.set(k, known); else this.signalPaths.delete(k);
  }
  _paths(peer) { return (this.signalPaths.get(peer) ?? []).filter((p) => { const l = this.node.links.get(p[1]); return l && this.node.usable(l); }); }
  contact(peer) {                                        // -> [locator, source, revision] | null; an unexpired withdrawal means: do not call
    const d = this.discovery, st = this.n.get(peer);
    if (d) {
      if (d.cache.withdrawn(peer)) return null;
      const rec = d.cache.live(peer), eps = rec ? rec.endpoints.filter((e) => this.carriers[e.carrier ?? "tcp"]) : [];
      if (eps.length) return [eps[(st?.dials ?? 0) % eps.length], "discovered", rec.revision];
    }
    if (!this.contacts.has(peer)) return null;
    const cfg = this.contacts.get(peer), list = Array.isArray(cfg) ? cfg : [cfg];       // several explicit locators for one peer: each failed attempt tries the next
    return [list[(st?.turn ?? 0) % list.length], "configured", null];
  }
  _locators(peer) { const c = this.contacts.get(peer); return Array.isArray(c) ? Math.max(1, c.length) : 1; }
  _choose(peer, st) {
    const c = this.contact(peer), out = [];
    if (c && this.carriers[c[0].carrier]) out.push(["carrier", c]);
    for (const p of this._paths(peer)) out.push(["rtc", p]);
    return out.length ? out[Math.floor(st.turn / this._locators(peer)) % out.length] : null;
  }
  // ---- what I decided
  async declare(policy) { const id = await policyId(policy); this.declared.set(id, policy); return id; }
  undeclare(pid) { this.declared.delete(pid); }
  entries() {
    const held = this.node.policy.state, out = [];
    for (const [pid, e] of held) out.push([e.policy, new Map([...e.stance].map(([p, s]) => [p, s[2]])), this.declared.has(pid), pid]);
    for (const [pid, p] of this.declared) if (!held.has(pid)) out.push([p, this._hist.get(pid) ?? new Map(), true, pid]);   // a released policy keeps its stances: history alone never authorizes
    return out;
  }
  desired() { return neighbours(this.node.id, this.entries())[0]; }
  authorized() { return neighbours(this.node.id, this.entries())[1]; }
  unneeded() { const need = this.authorized(); return [...this.node.links].filter(([p, l]) => l.open && !need.has(p)).map(([p]) => p).sort(); }
  async prune() { for (const p of this.unneeded()) this.retire(this.node.links.get(p), "pruned"); }
  retire(link, why) { this._count(this.removed, why); this.node.revoke(link, why); }   // out of service NOW; the session is closed as far as everyone else is concerned
  report() { return { neighbours: Object.fromEntries([...new Set([...this.n.keys(), ...this.node.links.keys()])].map((p) => [p, this.status(p)])), removed: { ...this.removed }, refused: { ...this.refused }, dialing: [...this.dialing.keys()].sort() }; }
  status(peer) {
    const link = this.node.links.get(peer), st = this.n.get(peer) ?? new Nb();
    const rtc = link?.open ? "established" : this.dialing.has(peer) || (link && !link.closed) ? "connecting" : st.failures >= this.retry.attempts ? "unavailable" : "idle";
    const callsMe = !initiator(this.node.id, peer);
    return { desired: this.desired().get(peer) ?? [], authorized: this.authorized().get(peer) ?? [], rtc, failures: st.failures, error: st.error, dials: st.dials, unneededSince: st.gone, contact: st.contact,
      failure: st.failure, signaledVia: st.via, linkClosedBecause: link?.why ?? null,
      // the caller rule: a larger ID never calls; say so rather than look broken
      waitingToBeCalled: callsMe && !link?.open && (this.authorized().get(peer) ?? []).length > 0 };
  }
  _wait(kind, nominal) {
    if (this.jitter) return this.jitter(kind, nominal);
    if (this.retry.spread && (kind === "retry" || kind === "regain")) return nominal * (1 - this.retry.spread + 2 * this.retry.spread * Math.random());
    return nominal;
  }
  kick(peer) { const st = this._nb(peer); st.failures = 0; st.next = 0; }
  _nb(peer) { let s = this.n.get(peer); if (!s) this.n.set(peer, s = new Nb()); return s; }
  // ---- lifecycle
  start() {
    this.node.listeners.push(this._wake);
    this._timer = setInterval(() => this.tick().catch(() => {}), this.tickMs);
    return this;
  }
  async tick() { await this._refreshHistory(); this.step(); }
  async _refreshHistory() {
    for (const pid of this.declared.keys()) if (!this.node.policy.state.has(pid) && !this._hist.has(pid)) {
      const h = await this.node.policy.history(pid);
      if (h) this._hist.set(pid, new Map([...h.stances].map(([p, s]) => [p, s[2]])));
    }
    for (const pid of [...this._hist.keys()]) if (!this.declared.has(pid) || this.node.policy.state.has(pid)) this._hist.delete(pid);
  }
  async close() {
    clearInterval(this._timer);
    const tasks = [...this.dialing.values()];
    for (const peer of [...this.dialing.keys()]) this.sig?.abandon(peer, "closed");
    await Promise.allSettled(tasks);
    if (this.sig && this.sig.screen) this.sig.responder = this.sig.screen = this.sig.retire = null;
    const i = this.node.listeners.indexOf(this._wake); if (i >= 0) this.node.listeners.splice(i, 1);
  }
  // ---- one reconciliation pass over what is authorized and what exists; idempotent
  step() {
    const node = this.node, me = node.id, now = node._clock(), auth = this.authorized();
    if (this.sig) for (const p of [...this.dialing.keys()]) if (!auth.has(p)) this.sig.abandon(p, "no longer authorized");
    for (const [peer, link] of [...node.links]) {
      const busy = this.dialing.has(peer) || this._answering.has(peer);
      if (link.open || link.closed) this._half.delete(peer);
      else if (this._half.get(peer)?.[0] !== link) this._half.set(peer, [link, now]);
      else if (now - this._half.get(peer)[1] > this.timeout && !busy) { this._half.delete(peer); this.retire(link, "stuck"); }
      if (auth.has(peer) || this.linger === null || busy || link.closed) continue;
      if (!link.open) { this.retire(link, "unauthorized"); continue; }
      const st = this._nb(peer); st.gone ??= now;
      if (now - st.gone >= this.linger) { st.up = null; this.retire(link, "unneeded"); }
    }
    for (const [peer, st] of this.n) {
      const link = node.links.get(peer);
      if (!auth.has(peer) && !this.dialing.has(peer) && (!link || link.closed)) Object.assign(st, { failures: 0, next: 0, up: null, gone: null, armed: false });
    }
    for (const peer of auth.keys()) {
      const st = this._nb(peer), link = node.links.get(peer);
      st.gone = null;
      if (link?.open) { st.up ??= now; if (now - st.up >= this.retry.stable) st.failures = 0; continue; }
      if (st.up !== null) {
        if (now - st.up >= this.retry.stable) { st.failures = 0; st.next = now + this._wait("regain", retryDelay(this.retry, 0)); } else this._failed(st, now);
        st.up = null;
      }
      if (!(initiator(me, peer) && (!link || link.closed))) continue;       // the caller rule: only the smaller ID dials
      if (!st.armed) { st.armed = true; st.next = Math.max(st.next, now + this._wait("start", 0)); }
      if (!node.keys.has(peer)) { st.error = "untrusted: no approved key"; continue; }
      if (node.trustGate && !node.trustGate()) { st.error = "untrusted: trust store unverified"; continue; }
      const can = this.contact(peer) !== null && this.carriers[this.contact(peer)[0].carrier] || this._paths(peer).length > 0;
      if (!can && this.discovery && !this.dialing.has(peer)) { /* lookup is the discovery module's business */ this.discovery.lookup?.(peer)?.catch?.(() => {}); }
      if (can && !this.dialing.has(peer) && now >= st.next) this.dialing.set(peer, this._dial(peer));
    }
  }
  _failed(st, now) {
    st.failures = Math.min(st.failures + 1, this.retry.attempts);
    st.next = now + (st.failures >= this.retry.attempts ? this._wait("probe", this.retry.rest) : this._wait("retry", retryDelay(this.retry, st.failures)));
  }
  // ---- calling a neighbour
  async _dial(peer) {
    const st = this.n.get(peer), node = this.node, mine = [], tmo = this.timeout * 1000;
    st.dials++;
    let stage = "contact"; const call = new Call(), before = node.links.get(peer);
    const offer = async (challenge) => {
      try { const text = await node.makeOffer(peer, challenge); mine.push(node.links.get(peer)); return text; }
      catch (e) { const now = node.links.get(peer); if (now && now !== before) mine.push(now); throw e; }
    };
    try {
      const choice = this._choose(peer, st);
      if (!choice) throw new SignalingError(this.signalPaths.get(peer)?.length ? "no signaling path" : "no contact address");
      const [kind, where] = choice; stage = "signaling";
      let answer;
      if (kind === "carrier") {
        const [locator, source, revision] = where; st.contact = [source, revision]; st.via = locator.carrier;
        answer = await this.carriers[locator.carrier](locator, offer, tmo);
      } else {
        st.contact = ["rtc-path", null]; st.via = where;
        answer = await this.sig.request(where, offer, tmo, call);
      }
      const text = typeof answer === "string" ? answer : b64encode(answer);
      stage = "connect";
      const link = mine[0];
      if (node.links.get(peer) !== link || link.closed) throw new SignalingError("session replaced or closed while signaling");
      if (!node.trusts(link)) throw new SignalingError("trust changed while signaling");
      if (!this.authorized().has(peer)) throw new SignalingError("no longer authorized");
      if (!["new", "answered"].includes(call.state)) throw new SignalingError(call.why ?? "cancelled");
      await node.finish(text);
      await until(() => link.open || link.closed || !["new", "answered"].includes(call.state), tmo);
      if (!["new", "answered"].includes(call.state)) throw new SignalingError(call.why ?? "cancelled");
      if (link.closed) throw new SignalingError("connection failed");
      if (!node.trusts(link)) throw new SignalingError("trust changed during the connection");
      if (!this.authorized().has(peer)) throw new SignalingError("no longer authorized");
      this.sig?.established(call);
      st.error = st.failure = null; st.turn = 0;
    } catch (e) {
      const msg = String(e?.message ?? e);
      this.sig?.cancel(call, msg.includes("no longer authorized") ? "no longer authorized" : "attempt failed");
      st.failure = failureClass(e, stage, mine[0] ?? null);
      if (!msg.includes("no contact") && !msg.includes("no signaling")) st.turn++;
      if (mine[0] && !mine[0].closed) this.retire(mine[0], "failed-attempt");
      if (msg.includes("no longer authorized") || msg.includes("trust")) st.next = node._clock();
      else { this._failed(st, node._clock()); st.refresh = !!this.discovery && st.failures >= 2; }
      st.error = `${e?.constructor?.name ?? "Error"}: ${msg}`;
    } finally {
      this.sig?.release(call); this.dialing.delete(peer); this._pending = true;
    }
  }
  // ---- being called (over RTC-carried signaling or any carrier that brings a signed offer): the same decisions whatever carries them
  _trustOk() { const g = this.node.trustGate; return !g || g(); }
  _refusal(src, stale = false) {
    const node = this.node;
    if (src === node.id || !node.keys.has(src)) return "unknown-peer";
    if (!this._trustOk()) return "trust-unverified";
    if (stale) return "stale";
    if (!initiator(src, node.id)) return "wrong-role";                        // I am the one who calls them
    if (!this.authorized().has(src)) return "unauthorized";
    const link = node.links.get(src);
    if ((link && link.open) || this._answering.has(src)) return "duplicate";
    return null;
  }
  // raw: the signed offer's bytes (or text); alive(): is the call still wanted? -> the answer's bytes, or throws Refused
  async accept(raw, challenge, alive = () => true) {
    const node = this.node;
    let s;
    try { s = decodeSignal(typeof raw === "string" ? raw : b64encode(raw)); } catch { throw new Refused("malformed"); }
    if (s.type !== OFFER || s.dst !== node.id) throw new Refused("misaddressed");
    const stale = !(s.ref.length === challenge.length && s.ref.every((b, i) => b === challenge[i]));
    const why = this._refusal(s.src, stale); if (why) throw new Refused(why);
    this._answering.add(s.src);
    const before = node.links.get(s.src);
    try {
      let answer;
      try { answer = await node.acceptOffer(typeof raw === "string" ? raw : b64encode(raw), challenge); }
      catch { const l = node.links.get(s.src); if (l && !l.open && !l.closed) this.retire(l, "invalid"); throw new Refused("invalid"); }
      const link = node.links.get(s.src);
      if (!alive()) { if (link && link !== before && !link.open && !link.closed) this.retire(link, "call-cancelled"); throw new Refused("cancelled"); }
      if (!link || !node.trusts(link)) { if (link && !link.closed) this.retire(link, "trust-changed"); throw new Refused("trust-changed"); }
      if (!this.authorized().has(s.src)) { this.retire(node.links.get(s.src), "withdrawn"); throw new Refused("withdrawn"); }
      return b64decodeValidate(answer);
    } finally { this._answering.delete(s.src); }
  }
  _sigScreen(src) { const why = this._refusal(src); if (why) this._count(this.refused, "rtc-" + why); return why; }
  async _sigRespond(src, challenge, offer, alive) {
    try { return await this.accept(offer, challenge, alive); }
    catch (e) { if (e instanceof Refused) this._count(this.refused, "rtc-" + e.reason); throw e; }
  }
}
export { Refused, SigError };
