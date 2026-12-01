// The browser peer as a product: one controller that owns the profile (IndexedDB), the node, the trust directory, signaling and the link manager,
// and exposes plain data (`view()`) and plain actions. No DOM here: ui/main.js draws it, tests drive it. Nothing is decided by the UI.
import { RtcNode } from "./rtc/node.js";
import { Db, IdentityStore, IdbPolicyStore, nextIncarnation, acquireProfile, StorageError } from "./storage/idb.js";
import { TrustDirectory, IdbTrustStore, bindNode, makeInvitation } from "./peer/trust.js";
import { SignalHub } from "./signaling/hub.js";
import { wssCarrier } from "./signaling/wss.js";
import { ManualSignaling, CHALLENGE_PREFIX } from "./signaling/manual.js";
import { LinkManager, initiator } from "./peer/linkmanager.js";
import { Discovery, ContactCache, Issuer, IdbContactStore, idbIssuerState } from "./peer/discovery.js";
import { Policy, fingerprint, showFingerprint, inviteToText, decodeSignal, OFFER, INVITE_PREFIX } from "./protocol/wire.js";
import { policyId } from "./peer/policy.js";
import { hex, utf8 } from "./protocol/bytes.js";

export const RELEASE = { name: "p2p-topology-web", note: "browser peer; see release.json for the hashes of this exact build" };
const MAX_LOG = 200;

// A Peer ID is 1..255 bytes of UTF-8 without control characters or surrounding space: the same bounds every codec enforces.
export function checkPeerId(id) {
  if (typeof id !== "string") return "a Peer ID is text";
  const n = utf8(id).length;
  if (n < 1 || n > 255) return "a Peer ID is 1 to 255 bytes";
  if (id !== id.trim() || /[\u0000-\u001f\u007f]/.test(id)) return "no spaces around it and no control characters";
  return null;
}
// WSS locators only: a ws:// locator is for localhost testing, never for a real bootstrap.
export function checkLocator(url) {
  let u; try { u = new URL(url); } catch { return "not a URL"; }
  if (u.protocol === "wss:") return null;
  if (u.protocol === "ws:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) return null;
  return "use wss:// (ws:// only for localhost)";
}

export class App {
  constructor() { this.state = "new"; this.log = []; this.listeners = new Set(); this.counts = {}; }
  // -> App. state: "locked" (another tab holds the profile) | "unavailable" (no durable storage: refuse, do not run with a throwaway identity) | "needs-identity" | "running"
  static async start({ dbName = "p2p-topology", ice = null, now = () => Date.now() / 1000 } = {}) {
    const a = new App(); a.dbName = dbName; a.ice = ice; a.now = now;
    if (!globalThis.crypto?.subtle || !globalThis.RTCPeerConnection || !globalThis.indexedDB) {
      a.state = "unavailable"; a.why = "this browser or context lacks " + [!globalThis.crypto?.subtle && "Web Crypto (needs a secure context: https or localhost)", !globalThis.RTCPeerConnection && "WebRTC", !globalThis.indexedDB && "IndexedDB"].filter(Boolean).join(", ");
      return a;
    }
    const lease = await acquireProfile(dbName);
    if (!lease.held) { a.state = "locked"; a.why = lease.reason; return a; }
    try { a.db = await Db.open(dbName); } catch (e) { a.state = "unavailable"; a.why = e instanceof StorageError ? e.message : String(e); return a; }
    try { a.rec = await new IdentityStore(a.db).load(); } catch (e) { a.state = "damaged"; a.why = String(e.message ?? e); return a; }
    if (!a.rec) { a.state = "needs-identity"; return a; }
    await a._run();
    return a;
  }
  async createIdentity(id) {
    const bad = checkPeerId(id); if (bad) throw new Error(bad);
    if (this.state !== "needs-identity") throw new Error("this profile already has an identity");
    this.rec = await new IdentityStore(this.db).create(id);
    await this._run();
  }
  async _run() {
    const { identity, id } = this.rec;
    this.id = id; this.identity = identity;
    this.fingerprint = await fingerprint(id, identity.publicKey);
    this.store = await IdbPolicyStore.open(this.db);
    this.directory = await TrustDirectory.open(await IdbTrustStore.open(this.db), id);
    const inc = await nextIncarnation(this.db);
    this.settings = (await this.db.get("settings", "app")) ?? { locators: {}, paths: [], carry: [] };
    this.node = new RtcNode({ id, identity, inc, store: this.store, ice: this.ice ?? { iceServers: this.settings.ice ?? [] }, keys: this.directory.keys, lifetimes: this.directory.lifetimes });
    await this.node.open();
    await bindNode(this.directory, this.node);
    this.hub = new SignalHub(this.node);
    const cache = await new ContactCache(this.directory.keys, { store: new IdbContactStore(this.db) }).load();
    this.discovery = new Discovery(this.node, { cache, issuer: await new Issuer(id, identity, { state: idbIssuerState(this.db) }).load() });
    this.lm = new LinkManager(this.node, { contacts: this.settings.locators, carriers: { wss: wssCarrier() }, signalPaths: this.settings.paths, retry: { base: 0.5, cap: 4, stable: 3, rest: 30 }, timeout: 20 });
    for (const [x, y] of this.settings.carry) this.hub.allowRelay(x, y);
    this.manual = new ManualSignaling(this.lm);
    this.node.start(500); this.lm.start();
    this.node.listeners.push(() => this._emit());
    this.state = "running"; this.inc = inc;
    this._note("started", `incarnation ${inc}`);
    this._timer = setInterval(() => this._emit(), 1000);
  }
  // ---- change notification and a bounded, redacted diagnostics log: events carry classes and counts, never keys, SDP, signatures or addresses
  subscribe(f) { this.listeners.add(f); return () => this.listeners.delete(f); }
  _emit() { for (const f of this.listeners) { try { f(); } catch { /* a broken view must not stop the peer */ } } }
  _note(kind, text = "") { this.log.push([Math.round(this.now()), kind, String(text).slice(0, 120)]); if (this.log.length > MAX_LOG) this.log.shift(); this._emit(); }
  async _save() { await this.db.write([["settings", "put", "app", this.settings]]); }
  async _guard(kind, fn) { try { const r = await fn(); this._note(kind); return r; } catch (e) { this._note(kind + "-refused", e.reason ?? e.code ?? e.message); throw e; } }

  // my own Invitation: identity only (no endpoint: a browser has none, and none is invented or borrowed). It trusts nothing by itself; give it together with the fingerprint, by another channel.
  async myInvitation() { return inviteToText(await makeInvitation(this.id, this.identity, [], 0n)); }
  // ---- trust: invitation -> candidate -> approval with a fingerprint the person compared elsewhere
  receiveInvitation(text) { return this._guard("invitation", async () => { const r = await this.directory.receive(text.trim(), "pasted by you"); return { status: r.status, id: r.candidate.id, fingerprint: showFingerprint(r.candidate.fingerprint), endpoints: r.candidate.endpoints }; }); }
  approve(peer, fp) { return this._guard("approve", () => this.directory.approve(peer, fp)); }
  replace(peer, fp) { return this._guard("replace", () => this.directory.replace(peer, fp)); }
  remove(peer) { return this._guard("remove", () => this.directory.remove(peer)); }
  // ---- pairing: ONE entry for whatever text the other device sent. It only picks which existing step the text belongs to; every check, approval and consent stays in that step
  // (a pasted invitation is a candidate that trusts nothing; an offer is answered only if it answers one of MY challenges; an answer is verified by RtcNode.finish).
  pair(text) {
    return this._guard("pair", async () => {
      const t = String(text).trim();
      if (t.startsWith(INVITE_PREFIX)) return { kind: "invitation", ...(await this.receiveInvitation(t)) };
      if (t.startsWith(CHALLENGE_PREFIX)) {                                        // I am the caller: the approved peers I am allowed to call and have a policy with
        const ok = [...this.directory.bindings.keys()].filter((p) => initiator(this.id, p) && this.lm.authorized().has(p));
        if (ok.length !== 1) throw new Error(ok.length ? "several peers could be called: use Connections > Manual signaling and name the peer" : "no approved peer with a larger Peer ID and a policy of yours: approve it and allow direct communication first");
        return { kind: "challenge", peer: ok[0], reply: await this.manual.makeOffer(ok[0], t) };
      }
      let sig; try { sig = decodeSignal(t); } catch { throw new Error("this text is not an invitation, challenge, offer or answer"); }
      if (sig.type === OFFER) return { kind: "offer", peer: sig.src, reply: await this.manual.answer(t) };
      await this.manual.finish(t); return { kind: "answer", peer: sig.src };
    });
  }
  // ---- signaling configuration: explicit and local; nothing is announced, learned or searched
  async setLocators(peer, urls) {
    for (const u of urls) { const bad = checkLocator(u); if (bad) throw new Error(`${u}: ${bad}`); }
    if (urls.length) this.settings.locators[peer] = urls.map((url) => ({ carrier: "wss", url })); else delete this.settings.locators[peer];
    this.lm.contacts = new Map(Object.entries(this.settings.locators)); await this._save(); this._note("locators", peer);
  }
  // ICE servers (STUN/TURN) are the person's own choice, empty by default (no third party is contacted unless they say so). Takes effect when the page is reloaded.
  async setIce(text) {
    const list = text.trim() ? JSON.parse(text) : [];
    if (!Array.isArray(list) || list.length > 4 || !list.every((s) => s && typeof s === "object" && [].concat(s.urls).every((u) => /^(stun|stuns|turn|turns):[^\s]+$/.test(u)) && ["username", "credential"].every((k) => s[k] === undefined || typeof s[k] === "string")))
      throw new Error('expected at most 4 entries like {"urls":"stun:host:3478"} (turn: may add "username" and "credential")');
    this.settings.ice = list; await this._save(); this._note("ice", `${list.length} server(s); reload to apply`);
  }
  async addPath(path) { const p = this.lm.addPath(path); this.settings.paths.push(p); await this._save(); this._note("path", p.join(">")); return p; }
  async removePath(path) { this.lm.removePath(path); this.settings.paths = this.settings.paths.filter((p) => p.join("\0") !== path.join("\0")); await this._save(); }
  async carrySignaling(x, y, on = true) { if (on) { this.hub.allowRelay(x, y); this.settings.carry.push([x, y]); } else { this.hub.denyRelay(x, y); this.settings.carry = this.settings.carry.filter(([a, b]) => !(a === x && b === y)); } await this._save(); }
  // ---- policies: the same agent, the same stances; the UI only builds the request
  async propose({ parties, relays = [], paths = [] }) {
    const p = Policy.make(parties, relays, paths);
    if (!p.members.includes(this.id)) throw new Error("this browser is neither a party nor a relay of that policy");
    await this.lm.declare(p);
    const pid = await policyId(p);
    await this.node.mailbox.post(() => this.node.policy.propose(p)); this._note("propose", pid); return pid;
  }
  accept(pid) { return this.node.mailbox.post(() => this.node.policy.accept(pid)).then((r) => { this._note("accept", pid); return r; }); }
  withdraw(pid) { return this.node.mailbox.post(() => this.node.policy.withdraw(pid)).then((r) => { this._note("withdraw", pid); return r; }); }
  reclaim(pid) { return this.node.mailbox.post(() => this.node.policy.reclaim(pid)); }

  // ---- everything the UI shows, as data
  view() {
    const n = this.node, me = this.id;
    const peers = new Set([...this.directory.bindings.keys(), ...n.links.keys(), ...n.peer.rel.keys()]);
    const connections = [...peers].sort().map((p) => {
      const l = n.links.get(p), s = this.lm.status(p);
      return { peer: p, trusted: this.directory.bindings.has(p), link: l ? (n.usable(l) ? "open" : l.closed ? `closed (${l.why})` : "connecting") : "none", rtc: s.rtc, failure: s.failure, via: s.signaledVia ? (Array.isArray(s.signaledVia) ? "rtc " + s.signaledVia.join(">") : s.signaledVia) : null,
        role: initiator(me, p) ? "I call" : "waits for their call", waitingToBeCalled: s.waitingToBeCalled, relationship: n.peer.rel.get(p)?.[1] ?? null, path: n.peer.rel.has(p) ? n.path(p) : null };
    });
    const policies = [...n.policy.state].map(([pid, e]) => ({ pid, parties: e.policy.parties, relays: e.policy.relays, paths: e.policy.paths, agreed: n.policy.agreed(pid), stances: Object.fromEntries([...e.stance].map(([x, s]) => [x, s[2].replace("POLICY_", "")])) }));
    return {
      state: this.state, id: me, fingerprint: showFingerprint(this.fingerprint), incarnation: String(this.inc), publicKey: hex(this.identity.publicKey),
      trust: [...this.directory.bindings.keys()].sort(), pending: [...this.directory.pending.values()].map((c) => ({ id: c.id, fingerprint: showFingerprint(c.fingerprint), endpoints: c.endpoints })),
      connections, policies, ice: this.settings.ice ?? [], locators: this.settings.locators, paths: this.settings.paths, carry: this.settings.carry,
      topology: { nodes: [me, ...peers], connectionEdges: connections.filter((c) => c.link === "open").map((c) => [me, c.peer]), topologyEdges: [...this.lm.desired().keys()].map((x) => [me, x]),
        multihop: connections.filter((c) => c.path === "multihop").map((c) => [me, c.peer]) },
      diagnostics: this.diagnostics(),
    };
  }
  // bounded and redacted: counts, classes and states; no keys, signatures, SDP, candidates or addresses
  diagnostics() {
    const n = this.node;
    return { rejected: Object.fromEntries(n.rejected), faults: n.faults.length, undelivered: n.undelivered, forwarded: { ...n.forwarded }, limited: Object.fromEntries(n.limited), signaling: this.hub.diagnostics().count, refused: this.lm.refused,
      removed: this.lm.removed, trust: { ...this.directory.count }, log: this.log.slice(-50) };
  }
  async close() { clearInterval(this._timer); this.lm?.close(); await this.node?.close(); this.db?.close(); }
}
