// Peer contact discovery (discovery.py, PROTOCOL.md 18): learn where a peer can currently be reached, from an ordinary neighbour. A Contact Record is
// owner-signed, verified against a key I already approved, ranked by revision, and a CANDIDATE address only: it authorizes no connection and says
// nothing about any policy. A browser has no inbound listener, so it publishes NO endpoint (never a fake one); it may WITHDRAW (zero endpoints), consumes
// and verifies records of others, and answers lookups. Frames travel on an authenticated session and are never forwarded.
import { concat, u8, u64, eq, utf8, fromUtf8, Reader, WireError, cmpId } from "../protocol/bytes.js";
import { contactSigned, encodeContact, decodeContact, QUERY, REPLY, ADVERT, MAX_ENDPOINTS, MAX_SCOPE } from "../protocol/wire.js";
import { endpointAllowed } from "../protocol/endpoint.js";
import { verify } from "../crypto/ed25519.js";

const VERSION = 1, MAX_VALIDITY = 7 * 86400, SKEW = 300, REVISION_LIMIT = 1n << 63n;
export const contactState = (c, now) => {
  const exp = Number(c.expires);
  if (now >= exp) return "expired";
  if (exp > now + MAX_VALIDITY + SKEW) return "too-far";
  return c.endpoints.length ? "live" : "withdrawn";
};
export const contactAuthentic = (c, key) => verify(key, c.sig, contactSigned(c));
const canon = (c) => ({ ...c, endpoints: [...new Set(c.endpoints)].sort(cmpId), scope: [...new Set(c.scope)].sort(cmpId) });
export async function makeContact(identity, owner, revision, expires, endpoints = [], scope = []) {
  if (endpoints.length > MAX_ENDPOINTS || scope.length > MAX_SCOPE) throw new WireError("record out of bounds");
  const c = canon({ owner, revision, expires, endpoints, scope, sig: new Uint8Array(64) });
  c.sig = await identity.sign(contactSigned(c));
  return c;
}
const qEncode = (qid, target, min = 0n) => { const t = utf8(target); return concat(u8(QUERY), u8(VERSION), qid, u64(min), u8(t.length), t); };
export function decodeQuery(data) {
  if (data[0] !== QUERY || data[1] !== VERSION) throw new WireError("bad version");
  const r = new Reader(data, 2), qid = Uint8Array.from(r.take(8)), min = r.u64(), n = r.u8(), target = fromUtf8(r.take(n));
  if (r.left !== 0 || !n || !target) throw new WireError("bad length");
  return { qid, target, min };
}
const rEncode = (qid, c = null) => concat(u8(REPLY), u8(VERSION), qid, c ? concat(u8(1), encodeContact(c)) : u8(0));
export function decodeReply(data) {
  if (data[0] !== REPLY || data[1] !== VERSION || data.length < 11 || (data[10] !== 0 && data[10] !== 1)) throw new WireError("bad header");
  const qid = Uint8Array.from(data.subarray(2, 10));
  if (data[10] === 0) { if (data.length !== 11) throw new WireError("trailing bytes"); return { qid, c: null }; }
  return { qid, c: decodeContact(data.subarray(11)) };
}
const aEncode = (c) => concat(u8(ADVERT), u8(VERSION), encodeContact(c));
export function decodeAdvert(data) { if (data[0] !== ADVERT || data[1] !== VERSION) throw new WireError("bad header"); return decodeContact(data.subarray(2)); }
const hexOf = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

// Issues my own records. revision = max(last + 1, now in ms), so revisions only grow; `state` (optional {load, save}) makes last/horizon durable BEFORE a record is returned.
export class Issuer {
  constructor(owner, identity, { clock = () => Date.now() / 1000, state = null } = {}) { this.owner = owner; this.identity = identity; this.clock = clock; this.state = state; this.last = 0n; this.horizon = 0n; }
  async load() { if (this.state) { const s = await this.state.load(); if (s) { this.last = BigInt(s.last); this.horizon = BigInt(s.horizon); } } return this; }
  _base() { const now = this.clock(), base = Math.max(now, Number(this.last) / 1000); if (base - now > MAX_VALIDITY) throw new Error("the clock is behind the last record issued"); return [now, base]; }
  async _issue(endpoints, scope, expires, now) {
    const last = BigInt(Math.max(Number(this.last) + 1, Math.floor(now * 1000))), horizon = expires > this.horizon ? expires : this.horizon;
    if (last >= REVISION_LIMIT || horizon >= REVISION_LIMIT) throw new Error("revision or expiry out of range");
    const rec = await makeContact(this.identity, this.owner, last, expires, endpoints, scope);
    if (this.state) await this.state.save({ last: last.toString(), horizon: horizon.toString() });     // durable first: a failure issues nothing
    this.last = last; this.horizon = horizon;
    return rec;
  }
  async issue(endpoints, scope = [], validity = 3600) { const [now, base] = this._base(); return this._issue(endpoints, scope, BigInt(Math.floor(base) + Math.min(validity, MAX_VALIDITY)), now); }
  async withdraw(scope = []) { const [now, base] = this._base(); const t = BigInt(Math.floor(base) + 3600); return this._issue([], scope, t > this.horizon ? t : this.horizon, now); }
}

// The highest-revision verified record per owner (never evicted: it IS the revision history) and which of them are usable. An equal revision is never an update.
export class ContactCache {
  constructor(keys, { maxOwners = 64, maxUsable = null, clock = () => Date.now() / 1000, store = null } = {}) {
    this.keys = keys; this.maxOwners = maxOwners; this.maxUsable = maxUsable ?? maxOwners; this.clock = clock; this.store = store;
    this.tracked = new Map(); this.usable = new Set(); this.count = {}; this.decisions = [];
  }
  async load() {
    if (!this.store) return this;
    for (const c of await this.store.load(this.keys, this.maxOwners)) this.tracked.set(c.owner, c);
    this.usable = new Set(this.tracked.keys()); this.count.loaded = this.tracked.size; this._trim();
    return this;
  }
  _trim(keep = null) {
    while (this.usable.size > this.maxUsable) {
      const victim = [...this.usable].filter((o) => o !== keep).sort((a, b) => Number(this.tracked.get(a).expires - this.tracked.get(b).expires))[0];
      this.usable.delete(victim); this.count.evicted = (this.count.evicted ?? 0) + 1;
    }
  }
  async offer(c, source = null) {
    const why = await this._admit(c);
    this.count[why] = (this.count[why] ?? 0) + 1;
    this.decisions.push([c.owner, c.revision.toString(), why, source]); if (this.decisions.length > 200) this.decisions.shift();
    return why;
  }
  async _admit(c) {
    const key = this.keys.get(c.owner);
    if (!key) return "unknown-owner";
    if (!(await contactAuthentic(c, key))) return "bad-signature";
    if (c.revision >= REVISION_LIMIT || c.expires >= REVISION_LIMIT) return "out-of-range";
    const old = this.tracked.get(c.owner), state = contactState(c, this.clock());
    if (old && c.revision <= old.revision) {
      if (c.revision < old.revision) return "stale";
      if (!eq(encodeContact(c), encodeContact(old))) return "conflict";
      if ((state === "live" || state === "withdrawn") && !this.usable.has(c.owner)) { this.usable.add(c.owner); this._trim(c.owner); return "restored"; }
      return "duplicate";
    }
    if (state === "expired" || state === "too-far") return state;
    if (!old && this.tracked.size >= this.maxOwners) return "full";
    if (this.store) { try { await this.store.save(c); } catch (e) { this.lastError = String(e?.message ?? e); return "store-failed"; } }   // committed first
    this.tracked.set(c.owner, c); this.usable.add(c.owner); this._trim(c.owner);
    return "stored";
  }
  get(owner) { return this.usable.has(owner) ? this.tracked.get(owner) : null; }
  revision(owner) { return this.tracked.get(owner)?.revision ?? 0n; }
  state(owner) { const c = this.tracked.get(owner); return c ? contactState(c, this.clock()) : null; }
  live(owner) { return this.state(owner) === "live" ? this.get(owner) : null; }
  withdrawn(owner) { return this.state(owner) === "withdrawn"; }
  evict(owner) { this.usable.delete(owner); }
  async forget(owner) { if (!this.tracked.has(owner)) return false; if (this.store) await this.store.forget(owner); this.tracked.delete(owner); this.usable.delete(owner); return true; }
  diagnostics() { return { owners: Object.fromEntries([...this.tracked].map(([o, c]) => [o, { revision: c.revision.toString(), state: contactState(c, this.clock()), usable: this.usable.has(o), endpoints: c.endpoints.length }])), count: { ...this.count } }; }
}

export class Discovery {
  constructor(node, { serve = true, acceptAdverts = true, learn = true, advertiseTo = [], cache = null, issuer = null, clock = () => Date.now() / 1000, fanout = 3, maxPending = 4, timeoutMs = 3000, minInterval = 1 } = {}) {
    this.node = node; this.serve = serve; this.acceptAdverts = acceptAdverts; this.learn = learn; this.advertiseTo = new Set(advertiseTo);
    this.fanout = fanout; this.maxPending = maxPending; this.timeoutMs = timeoutMs; this.minInterval = minInterval; this.clock = clock;
    this.cache = cache ?? new ContactCache(node.keys, { clock });
    this.issuer = issuer ?? new Issuer(node.id, node._identity, { clock });
    this.own = null; this._sent = new Map(); this.pending = new Map(); this.inflight = new Map(); this._last = new Map(); this.refused = {}; this.queries = {};
    node.discovery = this; node.listeners.push(() => this._changed());
  }
  _ref(why) { this.refused[why] = (this.refused[why] ?? 0) + 1; }
  diagnostics() { return { cache: this.cache.diagnostics(), refused: { ...this.refused }, queries: { ...this.queries }, ownRevision: this.own?.revision.toString() ?? null }; }
  // ---- owner: a browser publishes endpoints only if it truly has some to publish (it normally has none); it can always withdraw
  async publish(endpoints, scope = [], validity = 3600) {
    for (const e of endpoints) if (!endpointAllowed(e, true)) throw new Error("not an address anybody can be told to call");
    this.own = await this.issuer.issue(endpoints, scope, validity); this._advertise(); return this.own;
  }
  async withdraw(scope = []) { this.own = await this.issuer.withdraw(scope); this._advertise(); return this.own; }
  _advertise() {
    if (!this.own) return;
    for (const peer of this.advertiseTo) {
      const link = this.node.links.get(peer), sent = this._sent.get(peer);
      if (link && this.node.usable(link) && !(sent && sent[0] === link && sent[1] === this.own.revision)) { this._sent.set(peer, [link, this.own.revision]); link.channel.send(aEncode(this.own)); }
    }
  }
  _changed() {
    this._advertise();
    for (const q of this.pending.values()) { const l = this.node.links.get(q.remote); if (!l || !this.node.usable(l)) q.finish(); }
  }
  // ---- asking: one lookup per target at a time, not more often than minInterval
  lookup(target) {
    if (this.inflight.has(target)) return this.inflight.get(target);
    if (!this.learn || target === this.node.id || !this.node.keys.has(target)) return Promise.resolve(false);
    const now = this.clock();
    if (now - (this._last.get(target) ?? -1e18) < this.minInterval) return Promise.resolve(false);
    this._last.set(target, now);
    const p = this._lookup(target).finally(() => this.inflight.delete(target));
    this.inflight.set(target, p);
    return p;
  }
  async _lookup(target) {
    this.queries[target] = (this.queries[target] ?? 0) + 1;
    const floor = this.cache.revision(target), asked = [];
    for (const [remote, link] of this.node.links) {
      if (asked.length >= this.fanout) break;
      if (remote === target || !this.node.usable(link) || [...this.pending.values()].filter((q) => q.remote === remote).length >= this.maxPending) continue;
      const qid = crypto.getRandomValues(new Uint8Array(8)), key = hexOf(qid);
      let finish; const done = new Promise((r) => { finish = r; });
      const q = { remote, target, done, finish, stored: false }; this.pending.set(key, q);
      link.channel.send(qEncode(qid, target, floor)); asked.push([key, q]);
    }
    if (asked.length) await Promise.race([Promise.all(asked.map(([, q]) => q.done)), new Promise((r) => setTimeout(r, this.timeoutMs))]);
    for (const [k] of asked) this.pending.delete(k);
    return asked.some(([, q]) => q.stored);
  }
  // ---- inbound
  async onFrame(link, data) {
    const node = this.node;
    if (!node._allow(link.remote, "discovery")) return node._drop("discovery-limit", link);
    try {
      if (data[0] === QUERY) this._onQuery(link, data);
      else if (data[0] === REPLY) await this._onReply(link, data);
      else await this._onAdvert(link, data);
    } catch (e) { if (e instanceof WireError || e instanceof RangeError) { this._ref("malformed"); node._drop("discovery-malformed", link); } else throw e; }
  }
  _allowed(rule, who) { return typeof rule === "boolean" ? rule : rule.has?.(who) ?? rule.includes(who); }
  _onQuery(link, data) {
    const { qid, target, min } = decodeQuery(data);
    let c = this.cache.get(target);
    if (!this._allowed(this.serve, link.remote)) { this._ref("not-serving"); c = null; }
    else if (c && (c.revision <= min || !["live", "withdrawn"].includes(this.cache.state(target)) || (c.scope.length && !c.scope.includes(link.remote)))) {
      this._ref(c.revision > min ? "no-usable-record" : "nothing-newer"); c = null;
    }
    link.channel.send(rEncode(qid, c));
  }
  async _onReply(link, data) {
    const { qid, c } = decodeReply(data), q = this.pending.get(hexOf(qid));
    if (!q || q.remote !== link.remote || q.settled) return this._ref("unsolicited");
    q.settled = true;
    if (c) {
      if (c.owner !== q.target) this._ref("wrong-owner");
      else { const why = await this.cache.offer(c, link.remote); if (!["stored", "restored"].includes(why)) this._ref(why); q.stored = why === "stored" || why === "restored"; }
    }
    q.finish();
  }
  async _onAdvert(link, data) {
    const c = decodeAdvert(data);
    if (c.owner !== link.remote) return this._ref("not-the-owner");                  // only owners hand over their own record on a session
    if (!this._allowed(this.acceptAdverts, c.owner)) return this._ref("declined");
    const why = await this.cache.offer(c, c.owner);
    if (!["stored", "restored"].includes(why)) this._ref(why);
  }
}

// Durable contact records (IndexedDB "contacts"): the bytes the owner signed, verified again on load; a damaged record is reported, not skipped.
export class IdbContactStore {
  constructor(db) { this.db = db; }
  async load(keys, maxOwners) {
    const out = [];
    for (const [owner, bytes] of await this.db.all("contacts")) {
      if (owner.startsWith("\0")) continue;                                          // reserved for the issuer state
      const c = decodeContact(bytes), key = keys.get(c.owner);
      if (c.owner !== owner || !key || !(await contactAuthentic(c, key))) throw new Error(`damaged contact record for ${owner}`);
      out.push(c);
    }
    if (out.length > maxOwners) throw new Error("more contact records than the cache allows");
    return out;
  }
  save(c) { return this.db.write([["contacts", "put", c.owner, encodeContact(c)]]); }
  forget(owner) { return this.db.write([["contacts", "delete", owner]]); }
}
export const idbIssuerState = (db) => ({ load: () => db.get("contacts", "\0issuer"), save: (s) => db.write([["contacts", "put", "\0issuer", s]]) });
