// Durable state in IndexedDB. Rules (PROTOCOL.md 19, 26 as in the Python stores):
//  * a change is committed in ONE transaction and awaited BEFORE it is applied in memory or announced (write-before-send);
//  * u64 values are stored as decimal strings (BigInt in structured clone is not available everywhere);
//  * a damaged or unreadable store is REPORTED (StorageError), never repaired and never replaced by a fresh identity;
//  * the private key is a non-extractable CryptoKey stored by structured clone: no code here can read its bytes.
import { MemoryPolicyStore, policyId, CapacityError } from "../peer/policy.js";
import { Policy } from "../protocol/wire.js";
import { Identity } from "../crypto/ed25519.js";

export const DB_VERSION = 1;
export class StorageError extends Error { constructor(kind, detail) { super(`${kind}: ${detail}`); this.kind = kind; } }

const STORES = ["meta", "identity", "trust", "policies", "stances", "archive", "creds", "contacts", "settings"];

const req = (r) => new Promise((ok, no) => { r.onsuccess = () => ok(r.result); r.onerror = () => no(new StorageError("io", r.error?.message ?? "request failed")); });
const done = (tx) => new Promise((ok, no) => {
  tx.oncomplete = () => ok();
  tx.onerror = () => no(new StorageError("io", tx.error?.message ?? "transaction failed"));
  tx.onabort = () => no(new StorageError("aborted", tx.error?.message ?? "transaction aborted"));
});

export class Db {
  constructor(db, name) { this.db = db; this.name = name; db.onversionchange = () => { db.close(); this.closedByOther = true; }; this.closedByOther = false; }

  // -> Db. Throws StorageError("unavailable") where IndexedDB cannot be used (some private modes), "blocked" while another tab holds an older version.
  static open(name = "p2p-topology") {
    return new Promise((ok, no) => {
      if (typeof indexedDB === "undefined") return no(new StorageError("unavailable", "IndexedDB is not available in this context"));
      let r;
      try { r = indexedDB.open(name, DB_VERSION); } catch (e) { return no(new StorageError("unavailable", e.message)); }
      r.onupgradeneeded = () => { for (const s of STORES) if (!r.result.objectStoreNames.contains(s)) r.result.createObjectStore(s); };
      r.onblocked = () => no(new StorageError("blocked", "another tab holds an older version of the database open"));
      r.onerror = () => no(new StorageError("unavailable", r.error?.message ?? "open failed"));
      r.onsuccess = () => ok(new Db(r.result, name));
    });
  }
  tx(stores, mode = "readonly", options) { if (this.closedByOther) throw new StorageError("closed", "the database was closed for a version change"); return this.db.transaction(stores, mode, options); }
  async get(store, key) { const t = this.tx([store]); const v = await req(t.objectStore(store).get(key)); return v; }
  async all(store) {
    const t = this.tx([store]); const os = t.objectStore(store);
    const [keys, vals] = await Promise.all([req(os.getAllKeys()), req(os.getAll())]);
    return keys.map((k, i) => [k, vals[i]]);
  }
  // writes: ops = [[store, "put"|"delete", key, value?]], ONE transaction, resolves after it is durable
  async write(ops) {
    const t = this.tx([...new Set(ops.map((o) => o[0]))], "readwrite", { durability: "strict" });
    for (const [store, op, key, val] of ops) { const os = t.objectStore(store); if (op === "put") os.put(val, key); else os.delete(key); }
    await done(t);                                               // resolves on COMMIT, not on the last request
  }
  async estimate() { try { return await navigator.storage.estimate(); } catch { return null; } }
  async persist() { try { return await navigator.storage.persist(); } catch { return false; } }
  close() { this.db.close(); }
  static async destroy(name) { await new Promise((ok) => { const r = indexedDB.deleteDatabase(name); r.onsuccess = r.onerror = r.onblocked = () => ok(); }); }
}

// ---- identity: created once; never silently replaced
export class IdentityStore {
  constructor(db) { this.db = db; }
  // -> {identity, id, created, fresh}. A stored record that cannot be used is an error, not an invitation to make a new one.
  async load() {
    const rec = await this.db.get("identity", "self");
    if (rec === undefined) return null;
    if (!rec || typeof rec.id !== "string" || !rec.id || !(rec.publicKey instanceof Uint8Array) || rec.publicKey.length !== 32 || !rec.privateKey || rec.privateKey.type !== "private")
      throw new StorageError("damaged", "the stored identity record is not usable; it was NOT replaced");
    return { identity: Identity.fromStored(rec.privateKey, rec.publicKey), id: rec.id, created: rec.created, fresh: false };
  }
  // id: the Peer ID, or (Experiment 19) a function publicKey => id (e.g. a self-certifying ID), called once the key exists and before anything is stored
  async create(id) {
    if (await this.db.get("identity", "self") !== undefined) throw new StorageError("exists", "an identity already exists here; reset it explicitly first");
    const identity = await Identity.generate();
    if (typeof id === "function") id = await id(identity.publicKey);
    await this.db.write([["identity", "put", "self", { id, publicKey: identity.publicKey, privateKey: identity.privateKey, created: Date.now() }]]);
    return { identity, id, created: Date.now(), fresh: true };
  }
}
// The explicit, destructive reset of THIS profile (the UI asks for confirmation first): identity, trust, policies, everything.
export async function wipe(db) {
  const t = db.tx(STORES, "readwrite");
  for (const s of STORES) t.objectStore(s).clear();
  await done(t);
}

// ---- incarnation: strictly increasing across restarts of this profile, durable BEFORE it is used
export async function nextIncarnation(db, now = Date.now()) {
  const last = BigInt((await db.get("meta", "incarnation")) ?? "0");
  const inc = BigInt(now) > last ? BigInt(now) : last + 1n;
  await db.write([["meta", "put", "incarnation", inc.toString()]]);
  return inc;
}

// ---- policies: the same contract as policy_store.PolicyStore, through the same MemoryPolicyStore logic, written through to IndexedDB first
export class IdbPolicyStore extends MemoryPolicyStore {
  constructor(db) { super(); this.db = db; }
  static async open(db) {
    const s = new IdbPolicyStore(db);
    for (const [pid, d] of await db.all("policies")) {
      try { s.pol.set(pid, Policy.fromDict(d)); } catch (e) { throw new StorageError("damaged", `policy ${pid}: ${e.message}`); }
      const p = s.pol.get(pid);
      if ((await policyId(p)) !== pid) throw new StorageError("damaged", `policy ${pid} does not match its identifier`);
    }
    for (const [k, v] of await db.all("stances")) {
      const [pid, peer] = JSON.parse(k);
      if (!s.pol.has(pid)) throw new StorageError("damaged", `stance of ${peer} for an unknown policy`);
      const m = s.stances.get(pid) ?? new Map(); m.set(peer, [BigInt(v[0]), BigInt(v[1]), v[2]]); s.stances.set(pid, m);
    }
    for (const [pid] of await db.all("archive")) s.arch.add(pid);
    for (const [peer, g] of await db.all("creds")) s.cred.set(peer, g);
    return s;
  }
  async save(policy, peer, inc, n, kind, active = true) {
    const pid = await policyId(policy);
    const m = this.stances.get(pid);
    const old = m?.get(peer);
    const newer = !old || inc > old[0] || (inc === old[0] && n > old[1]);
    const ops = [["policies", "put", pid, policy.toDict()]];
    if (newer) ops.push(["stances", "put", JSON.stringify([pid, peer]), [inc.toString(), n.toString(), kind]]);
    if (active && this.arch.has(pid)) ops.push(["archive", "delete", pid]);
    await this.db.write(ops);                                    // durable first
    return super.save(policy, peer, inc, n, kind, active);
  }
  async archive(pid) { await this.db.write([["archive", "put", pid, 1]]); return super.archive(pid); }
  async forget(pid) {
    if (!this.arch.has(pid)) return false;
    const ops = [["policies", "delete", pid], ["archive", "delete", pid]];
    for (const peer of (this.stances.get(pid) ?? new Map()).keys()) ops.push(["stances", "delete", JSON.stringify([pid, peer])]);
    await this.db.write(ops);
    return super.forget(pid);
  }
  async setCredential(peer, gen) { await this.db.write([["creds", "put", peer, gen]]); return super.setCredential(peer, gen); }
  async forgetPeer(peer, gen = null) {
    const ops = [];
    for (const [pid, m] of this.stances) if (m.has(peer)) ops.push(["stances", "delete", JSON.stringify([pid, peer])]);
    ops.push(gen === null ? ["creds", "delete", peer] : ["creds", "put", peer, gen]);
    await this.db.write(ops);
    return super.forgetPeer(peer, gen);
  }
}
export { CapacityError };

// Single active instance per profile: one tab at a time may use an identity (two live copies of one Peer ID would fight over incarnations,
// stances and sessions). The lock is held for the life of the page; a second tab is told so and must stay read-only or ask the user.
// -> {held: true} | {held: false, reason}. Where Web Locks do not exist this says so instead of pretending to protect anything.
export async function acquireProfile(name = "p2p-topology") {
  if (!navigator.locks) return { held: false, reason: "Web Locks API unavailable: concurrent tabs cannot be excluded", unprotected: true };
  return new Promise((resolve) => {
    navigator.locks.request(`p2p-profile:${name}`, { ifAvailable: true }, (lock) => {
      if (!lock) { resolve({ held: false, reason: "another tab or window is using this profile" }); return undefined; }
      resolve({ held: true });
      return new Promise(() => {});                              // never released: the page's lifetime is the lease
    });
  });
}
