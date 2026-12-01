// Explicit trust enrollment (trust.py, PROTOCOL.md 19): learning a public key is not trusting it.
// An invitation only ever creates a CANDIDATE. A binding exists only after `approve`/`replace`, which names the Peer ID AND the fingerprint the
// person verified out of band, and only after the store made it durable. No trust on first use, nothing learned from signaling, discovery or RTC.
import { decodeInvitation, encodeInvitation, inviteFromText, inviteToText, inviteSigned, inviteBody, fingerprint, normalizeFingerprint, showFingerprint, MAX_ENDPOINTS, WireError } from "../protocol/wire.js";
import { canonicalEndpoint } from "../protocol/endpoint.js";
import { verify } from "../crypto/ed25519.js";
import { eq, hex, cmpId, utf8 } from "../protocol/bytes.js";

export const MAX_TRUSTED = 256;
export class InvitationError extends Error { constructor(reason, detail = "") { super(detail ? `${reason}: ${detail}` : reason); this.reason = reason; } }
export class TrustError extends Error { constructor(reason, detail = "") { super(detail ? `${reason}: ${detail}` : reason); this.reason = reason; } }
export class Conflict extends Error {}

// text -> a checked invitation (well formed, unexpired, signed by the key it names); still only a claim.  now: Unix seconds
export async function parseInvitation(text, now = Date.now() / 1000) {
  let inv;
  try { inv = inviteFromText(text); } catch (e) { if (e instanceof WireError) throw new InvitationError(/oversize/.test(e.message) ? "oversize" : /non-canonical/.test(e.message) ? "non-canonical" : "malformed", e.message); throw e; }
  if (!(await verify(inv.key, inv.sig, inviteSigned(inv)))) throw new InvitationError("bad-signature");
  if (inv.expires !== 0n && BigInt(Math.floor(now)) >= inv.expires) throw new InvitationError("expired");
  return inv;
}

// An invitation of MY identity, signed by it: 0 to 4 endpoints (Experiment 18.3: identity and reachability are independent). A peer that cannot be called
// (a browser) passes none; no address is ever invented or borrowed. Endpoint-less invitations are not understood by implementations older than 18.3.
export async function makeInvitation(id, identity, endpoints, expires = 0n) {
  const eps = [...new Set(endpoints.map(canonicalEndpoint))].sort(cmpId);
  if (eps.length > MAX_ENDPOINTS) throw new InvitationError("bounds", "at most 4 endpoints");
  const inv = { id, key: identity.publicKey, expires: BigInt(expires), endpoints: eps, sig: new Uint8Array(64) };
  inv.sig = await identity.sign(inviteSigned(inv));
  return inv;
}

// ---- stores: a binding is [key, invitation bytes, gen]. gen = the binding's LIFETIME, from one counter, never reused, never lowered.
export class MemoryTrustStore {
  constructor() { this.rows = new Map(); this.counter = 0; }
  async load() { return new Map(this.rows); }
  async enroll(peer, key, inv) {
    const row = this.rows.get(peer);
    if (row) { if (eq(row[0], key)) return [false, row[2]]; throw new Conflict(`${peer} already holds another key`); }
    for (const [p, r] of this.rows) if (eq(r[0], key)) throw new Conflict(`this key already belongs to ${p}`);
    if (this.rows.size >= MAX_TRUSTED) throw new Error(`trust store: already ${MAX_TRUSTED} bindings`);
    const gen = ++this.counter; this.rows.set(peer, [key, inv, gen]); return [true, gen];
  }
  async replace(peer, oldKey, newKey, inv) {
    for (const [p, r] of this.rows) if (p !== peer && eq(r[0], newKey)) throw new Conflict(`this key already belongs to ${p}`);
    const row = this.rows.get(peer);
    if (!row || !eq(row[0], oldKey)) throw new Conflict(`${peer} no longer holds the key that was being replaced`);
    const gen = ++this.counter; this.rows.set(peer, [newKey, inv, gen]); return gen;
  }
  async remove(peer, key) { const row = this.rows.get(peer); if (row && eq(row[0], key)) { this.rows.delete(peer); return true; } return false; }
}

export class IdbTrustStore extends MemoryTrustStore {
  constructor(db) { super(); this.db = db; }
  static async open(db, verifyRow = verifyInvitationRow) {
    const s = new IdbTrustStore(db);
    s.counter = Number((await db.get("meta", "trustGen")) ?? 0);
    const rows = await db.all("trust");
    if (rows.length > MAX_TRUSTED) throw new Error(`trust store: ${rows.length} bindings, more than ${MAX_TRUSTED}`);
    const keys = new Set();
    for (const [peer, r] of rows) {
      if (typeof peer !== "string" || !peer || !(r?.key instanceof Uint8Array) || r.key.length !== 32 || !(r.invitation instanceof Uint8Array) || !Number.isInteger(r.gen) || r.gen < 1) throw new Error(`trust store: bad row for ${JSON.stringify(peer)}`);
      await verifyRow(peer, r);                                                  // the invitation decodes, verifies, and names the same Peer ID and key
      if (keys.has(hex(r.key))) throw new Error("trust store: one key bound to two Peer IDs");
      keys.add(hex(r.key));
      s.rows.set(peer, [r.key, r.invitation, r.gen]);
      s.counter = Math.max(s.counter, r.gen);
    }
    return s;
  }
  async enroll(peer, key, inv) {
    const row = this.rows.get(peer);
    if (row && eq(row[0], key)) return [false, row[2]];
    await MemoryTrustStore.prototype.enroll.call({ rows: new Map(this.rows), counter: this.counter }, peer, key, inv);   // the same conflict rules, on a scratch copy
    const gen = this.counter + 1;
    await this.db.write([["trust", "put", peer, { key, invitation: inv, gen }], ["meta", "put", "trustGen", gen]]);
    this.counter = gen; this.rows.set(peer, [key, inv, gen]);
    return [true, gen];
  }
  async replace(peer, oldKey, newKey, inv) {
    const scratch = { rows: new Map(this.rows), counter: this.counter };
    await MemoryTrustStore.prototype.replace.call(scratch, peer, oldKey, newKey, inv);
    const gen = scratch.counter;
    await this.db.write([["trust", "put", peer, { key: newKey, invitation: inv, gen }], ["meta", "put", "trustGen", gen]]);
    this.counter = gen; this.rows.set(peer, [newKey, inv, gen]);
    return gen;
  }
  async remove(peer, key) {
    const row = this.rows.get(peer);
    if (!row || !eq(row[0], key)) return false;
    await this.db.write([["trust", "delete", peer]]);
    this.rows.delete(peer);
    return true;
  }
}
async function verifyInvitationRow(peer, r) {
  let inv;
  try { inv = decodeInvitation(r.invitation); } catch (e) { throw new Error(`trust store: bad invitation for ${JSON.stringify(peer)}: ${e.message}`); }
  if (inv.id !== peer || !eq(inv.key, r.key) || !(await verify(inv.key, inv.sig, inviteSigned(inv)))) throw new Error(`trust store: row and invitation of ${JSON.stringify(peer)} disagree`);
}

export class TrustDirectory {
  // keys / lifetimes are the live Maps handed to RtcNode: raw 32-byte keys, and the lifetime of each approval
  constructor(store, ownId, { now = () => Date.now() / 1000, maxPending = 16 } = {}) {
    this.store = store; this.own = ownId; this.now = now; this.maxPending = maxPending;
    this.keys = new Map(); this.bindings = new Map(); this.lifetimes = new Map(); this.pending = new Map(); this.listeners = [];
    this.count = {}; this.generation = 0; this.verified = true; this.events = [];
  }
  static async open(store, ownId, opts) {
    const d = new TrustDirectory(store, ownId, opts);
    for (const [peer, [key, inv, gen]] of await store.load()) {
      if (peer === ownId) throw new Error("trust store: a binding for myself");
      d.keys.set(peer, key); d.bindings.set(peer, [key, inv, gen]); d.lifetimes.set(peer, gen);
    }
    return d;
  }
  _n(k) { this.count[k] = (this.count[k] ?? 0) + 1; }
  get usable() { return this.verified; }

  // an invitation from anywhere -> {status, candidate}. Never touches `keys`.
  async receive(text, via = null) {
    let inv;
    try { inv = await parseInvitation(text, this.now()); } catch (e) { if (e instanceof InvitationError) this._n("rejected-" + e.reason); throw e; }
    if (inv.id === this.own) { this._n("rejected-self"); throw new TrustError("self", "that is my own Peer ID"); }
    const fp = await fingerprint(inv.id, inv.key);
    const c = { id: inv.id, key: inv.key, fingerprint: fp, endpoints: inv.endpoints, expires: inv.expires, via, raw: encodeInvitation(inv) };
    const bound = this.bindings.get(inv.id);
    if (bound && eq(bound[0], inv.key)) { this._n("known"); return { status: "known", candidate: c }; }
    const taken = [...this.bindings].find(([, b]) => eq(b[0], inv.key));
    const status = bound ? "conflict" : taken ? "key-in-use" : "new";
    const k = `${c.id}\0${fp}`;
    this.pending.delete(k); this.pending.set(k, c);
    while (this.pending.size > this.maxPending) this.pending.delete(this.pending.keys().next().value);
    this._n(status);
    return { status, candidate: c };
  }
  static describe(c) {
    return `Peer ID      ${c.id}\nfingerprint  ${showFingerprint(c.fingerprint)}\n${c.endpoints.length ? "can be called at " + c.endpoints.join(", ") : "gave no address (it cannot be called; it can only call, or be reached by manual or relayed signaling)"}\nhanded over by ${c.via ?? "unknown (not verified)"}\n` +
      "Approve only after comparing this fingerprint with one you got over a channel you already trust. It shows which key this is; it does not show who holds it.";
  }
  _candidate(peer, fpText) {
    let fp;
    try { fp = normalizeFingerprint(fpText); } catch (e) { throw new TrustError("bad-fingerprint", e.message); }
    const k = `${peer}\0${fp}`, c = this.pending.get(k);
    if (!c) { this._n("refused-no-candidate"); throw new TrustError("no-candidate", "no invitation for this Peer ID has that fingerprint"); }
    if (c.expires !== 0n && BigInt(Math.floor(this.now())) >= c.expires) { this.pending.delete(k); throw new TrustError("expired", "the invitation has expired"); }
    return c;
  }
  _persistFail(e) { if (e instanceof Conflict) { this._n("refused-conflict"); return new TrustError("conflict", e.message); } this._n("refused-not-persisted"); return new TrustError("not-persisted", `${e.name}: ${e.message}`); }

  async approve(peer, fingerprintVerified) {
    const c = this._candidate(peer, fingerprintVerified), bound = this.bindings.get(peer);
    if (bound) { if (eq(bound[0], c.key)) { this.pending.delete(`${c.id}\0${c.fingerprint}`); return c; } this._n("refused-conflict"); throw new TrustError("conflict", `${peer} already has an approved key; replacing it needs replace()`); }
    let gen;
    try { [, gen] = await this.store.enroll(c.id, c.key, c.raw); } catch (e) { throw this._persistFail(e); }
    this._install(c, gen); this.pending.delete(`${c.id}\0${c.fingerprint}`); this._n("approved"); this._notify("enrolled", c.id);
    return c;
  }
  async replace(peer, fingerprintVerified) {
    const c = this._candidate(peer, fingerprintVerified), bound = this.bindings.get(peer);
    if (!bound) throw new TrustError("not-bound", `${peer} has no approved key: use approve()`);
    if (eq(bound[0], c.key)) throw new TrustError("same-key", "that is the key already approved");
    let gen;
    try { gen = await this.store.replace(peer, bound[0], c.key, c.raw); } catch (e) { throw this._persistFail(e); }
    this._install(c, gen); this.pending.delete(`${c.id}\0${c.fingerprint}`); this._n("replaced"); this._notify("replaced", peer);
    return c;
  }
  async remove(peer) {
    const bound = this.bindings.get(peer);
    if (!bound) throw new TrustError("not-bound", `${peer} has no approved key`);
    try { await this.store.remove(peer, bound[0]); } catch (e) { throw this._persistFail(e); }
    this.keys.delete(peer); this.bindings.delete(peer); this.lifetimes.delete(peer);
    this.generation++; this.events.push([this.now(), "local-remove", peer, this.generation]);
    this._n("removed"); this._notify("removed", peer);
  }
  _install(c, gen) {
    this.keys.set(c.id, c.key); this.bindings.set(c.id, [c.key, c.raw, gen]); this.lifetimes.set(c.id, gen);
    this.generation++; this.events.push([this.now(), "local-install", c.id, this.generation, c.fingerprint]);
  }
  _notify(event, peer) { for (const l of [...this.listeners]) l(event, peer); }
  async fingerprintOf(peer) { return fingerprint(peer, this.bindings.get(peer)[0]); }
  hints(peer) { return this.bindings.has(peer) ? decodeInvitation(this.bindings.get(peer)[1]).endpoints : []; }
  introduction(peer) { if (!this.bindings.has(peer)) throw new TrustError("not-bound", `${peer} has no approved key`); return inviteToText(decodeInvitation(this.bindings.get(peer)[1])); }
}

// Make a node follow the directory: a removed or replaced peer loses its sessions NOW and everything its old approval authenticated is forgotten
// (relationship, incarnation, stances), so it must say them again under the key now approved (PROTOCOL.md 19.9).
export function bindNode(directory, node) {
  const closeSessions = (peer, why) => { const l = node.links.get(peer); if (l && !l.closed) node.revoke(l, why); node._changed(); };
  const forgetRemote = (peer) => node.mailbox.post(async () => { node.peer.forget(peer); await node.policy.forgetRemote(peer, directory.lifetimes.get(peer) ?? null); });
  const react = (event, peer) => {
    if (event === "replaced") { closeSessions(peer, "trust-replaced"); forgetRemote(peer); }
    else if (event === "renewed") { closeSessions(peer, "trust-renewed"); forgetRemote(peer); }
    else if (event === "removed") { closeSessions(peer, "trust-removed"); forgetRemote(peer); }
  };
  node.keys = directory.keys; node.lifetimes = directory.lifetimes;
  node.peer._keys = directory.keys; node.policy._keys = directory.keys;
  node.trustGate = () => directory.usable;
  directory.listeners.push(react);
  return node.mailbox.post(() => node.policy.rebind(directory.lifetimes)).then(() => react);
}
