// The chat engine: conversations, links, delivery. NO DOM here. It drives the generic peer toolkit (src/app.js) and nothing else in the network: it creates no RTCPeerConnection,
// approves a key only after it validated a ticket proof, and sends only through the network's generic DATA interface. The network (src/) never imports anything from chat/.
import { App } from "../src/app.js";
import { Policy } from "../src/protocol/wire.js";
import { policyId } from "../src/peer/policy.js";
import { hex, fromHex, utf8 } from "../src/protocol/bytes.js";
import { isSelfCertifying } from "../src/crypto/idcert.js";
import { decodeInvitation } from "../src/protocol/wire.js";
import { makeLink, parseLink, joinProof, proofMatches, ticketId, safetyCode, TICKET_BYTES, LinkError } from "./link.js";
import { encode, decode, newId, textBytes, MAX_TEXT_BYTES, ProtoError } from "./proto.js";
import { ChatStore, bounded, APP_DB, NET_DB } from "./store.js";
import { wipe } from "../src/storage/idb.js";

const DAY = 86400e3, MAX_OPEN_TICKETS = 16, TICKET_LIFE = DAY, RESEND_MS = 3000, TICK_MS = 500;
const CONNECTING_MS = 45e3, RECONNECTING_MS = 20e3;
export const MAX_PENDING = 50;                                   // undelivered outgoing messages kept per conversation: the outbox is bounded, and a person is told when it is full
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));

export class ChatEngine {
  // config: { bootstraps: [{id, invitation, locators}], ice: [...] }  (the site's configuration: no secrets, replaceable)
  static async start({ config, base, now = () => Date.now(), netDb = NET_DB, appDb = APP_DB, ice = undefined } = {}) {
    const e = new ChatEngine(); e.config = config ?? { bootstraps: [] }; e.base = base; e.now = now; e.netDb = netDb; e.appDb = appDb;
    e.state = "starting"; e.counts = {}; e.related = new Set(); e._relating = new Set(); e.convs = new Map(); e.tickets = new Map(); e.listeners = new Set(); e.queue = Promise.resolve(); e.lostAt = new Map(); e.introAt = new Map();
    e.settings = {};
    try { e.store = await ChatStore.open(appDb); } catch (err) { e.state = "unavailable"; e.why = "this browser cannot keep chat data on this device (" + (err.message ?? err) + ")"; return e; }
    e.settings = (await e.store.get("settings", "app")) ?? {};
    const iceServers = ice ?? (e.settings.useStun === false ? [] : (e.config.ice ?? []));
    e.app = await App.start({ dbName: netDb, autoIdentity: true, ice: { iceServers } });
    if (e.app.state !== "running") { e.state = e.app.state; e.why = e.app.why; return e; }
    for (const c of await e.store.all("conversations")) e.convs.set(c.cid, c);
    for (const t of await e.store.all("tickets")) e.tickets.set(t.id, t);
    e.app.node.data.onData((src, payload, via) => e._onData(src, payload, via));
    e.app.onIntroduction((src, raw, proof) => e._enqueue(() => e._onIntroduction(src, raw, proof)));
    e.boots = [];
    for (const b of e.config.bootstraps ?? []) {
      try { await e.app.useBootstrap(b); e.boots.push(b.id); } catch (err) { e._n("bootstrap-rejected"); }
    }
    for (const c of e.convs.values()) if (c.peer && c.state === "open") await e._restore(c);
    e.state = e.boots.length ? "ready" : "no-bootstrap";
    e._timer = setInterval(() => e._tick(), TICK_MS);
    e.app.subscribe(() => e._emit());
    globalThis.addEventListener?.("online", () => e.nudge());
    globalThis.document?.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") e.nudge(); });
    return e;
  }
  _n(k) { this.counts[k] = (this.counts[k] ?? 0) + 1; }
  subscribe(f) { this.listeners.add(f); return () => this.listeners.delete(f); }
  _emit() { for (const f of this.listeners) { try { f(); } catch { /* a broken view must not stop the chat */ } } }
  _enqueue(fn) { this.queue = this.queue.then(fn).catch(() => this._n("handler-failed")).finally(() => this._emit()); return this.queue; }
  get me() { return this.app?.id; }
  async _save(c) { await this.store.put("conversations", c.cid, bounded(c)); }
  convByPeer(peer) { for (const c of this.convs.values()) if (c.peer === peer) return c; return null; }
  async _restore(c) { if (!c.related) return; await this.app.lm.declare(Policy.make([this.me, c.peer])); this.related.add(c.peer); }
  nudge() { if (!this.app?.lm) return; for (const p of [...this.boots, ...[...this.convs.values()].map((c) => c.peer).filter(Boolean)]) this.app.lm.kick(p); }

  // ---- creating and joining
  // -> { cid, link }. One-to-one: the link is bound to the first identity that proves it.
  async createConversation() {
    const open = [...this.tickets.values()].filter((t) => !t.boundPeer && t.expires > this.now()).sort((a, b) => a.created - b.created);
    while (open.length >= MAX_OPEN_TICKETS) { const old = open.shift(); await this._dropTicket(old); }
    const ticket = rnd(TICKET_BYTES), id = await ticketId(ticket);
    const t = { id, t: hex(ticket), created: this.now(), expires: this.now() + TICKET_LIFE, boundPeer: null, cid: id };
    const conv = { cid: id, role: "creator", peer: null, ticket: id, created: this.now(), last: this.now(), state: "open", closedBy: null, msgs: [], seen: [], everConnected: false, unread: 0, key: null };
    this.tickets.set(id, t); this.convs.set(id, conv);
    await this.store.put("tickets", id, t); await this._save(conv);
    const link = makeLink(this.base, await this.app.myInvitationBytes(), ticket, this.boots);
    this._emit();
    return { cid: id, link };
  }
  linkFor(cid) {                                                   // the link of a conversation that has not been joined yet (to show it again)
    const t = this.tickets.get(cid); if (!t || t.boundPeer) return null;
    return this.app.myInvitationBytes().then((inv) => makeLink(this.base, inv, fromHex(t.t), this.boots));
  }
  // text: a whole link or its "j=..." part -> the conversation (existing or new). Throws LinkError / Error with a message fit for a person.
  async join(text) {
    const l = parseLink(text), creator = l.inv.id;
    if (creator === this.me) throw new LinkError("this is your own link: send it to someone else");
    if (!(await isSelfCertifying(creator, l.inv.key))) throw new LinkError("this link is not valid");
    const existing = this.convByPeer(creator);
    if (existing && existing.state === "open") return existing;
    await this.app.admitPeer(l.invitation, "conversation link");              // possession of the link is the authority for the creator's key
    const cid = await ticketId(l.ticket);
    const conv = { cid, role: "joiner", peer: creator, ticket: cid, secret: hex(l.ticket), created: this.now(), joinedAt: this.now(), last: this.now(), state: "open", closedBy: null, msgs: [], seen: [], everConnected: false, unread: 0, key: hex(l.inv.key), boots: l.bootstraps };
    this.convs.set(cid, conv); await this._save(conv);
    this.introAt.delete(cid);                                                   // I relate to the creator only AFTER my first introduction went out: a call it cannot yet authenticate is silently dropped this._emit();
    return conv;
  }

  // ---- an INTRODUCE reached me (creator side): the only way a stranger's key can become trusted here
  async _onIntroduction(src, raw, proof) {
    const inv = decodeInvitation(raw);
    if (!(await isSelfCertifying(src, inv.key))) return this._n("intro-id-not-self-certifying");
    const now = this.now();
    let hit = null;
    for (const t of this.tickets.values()) {
      if (t.expires <= now && !t.boundPeer) continue;
      if (await proofMatches(fromHex(t.t), proof, src, this.me)) { hit = t; break; }
    }
    if (!hit) return this._n("intro-no-ticket");
    if (hit.boundPeer && hit.boundPeer !== src) return this._n("intro-ticket-used");        // one-to-one: a second identity is refused, however it got the link
    const prev = this.convByPeer(src);
    if (prev?.state === "closed" && hit.boundPeer) return this._n("intro-closed");             // an ended conversation is not reopened by its old link; a fresh link starts a new one
    if (!hit.boundPeer) { hit.boundPeer = src; await this.store.put("tickets", hit.id, hit); }
    try { await this.app.admitPeer(raw, "ticket proof"); } catch { return this._n("intro-not-admitted"); }
    let conv = this.convByPeer(src);
    const placeholder = this.convs.get(hit.cid);
    if (!conv) { conv = placeholder; conv.peer = src; conv.key = hex(inv.key); }
    else if (placeholder && placeholder !== conv) { this.convs.delete(placeholder.cid); await this.store.del("conversations", placeholder.cid); }
    if (conv.state === "closed") { conv.state = "open"; conv.closedBy = null; conv.everConnected = false; }
    conv.joinedAt = this.now(); conv.last = this.now(); await this._save(conv);
    if (this.related.has(src)) { this.app.retryPeer(src); return this._n("introductions-repeated"); }      // already related: it only needs another chance to connect
    await this.app.relate(src, { via: this.boots }); this.related.add(src); conv.related = true; await this._save(conv);
    this._n("introductions-accepted");
  }

  // ---- sending, receiving, delivery
  async send(cid, text) {
    const c = this.convs.get(cid);
    if (!c || c.state !== "open" || !c.peer) throw new Error("this conversation is not open");
    text = String(text);
    if (!text.trim()) throw new Error("empty message");
    if (textBytes(text) > MAX_TEXT_BYTES) throw new Error("that message is too long");
    if (this.pending(c) >= MAX_PENDING) throw new Error("too many messages are waiting to be delivered; wait until the other participant is reachable");
    const m = { i: newId(), x: text, ts: this.now(), dir: "out", st: "pending", at: this.now() };
    c.msgs.push(m); c.last = m.at; await this._save(c); this._emit();
    this._flush(c);
    return m.i;
  }
  async _flush(c) {
    if (!c.peer || c.state !== "open" || !this._connected(c.peer)) return;
    for (const m of c.msgs) {
      if (m.dir !== "out" || m.st === "delivered") continue;
      if (m.sentAt && this.now() - m.sentAt < RESEND_MS) continue;
      try {
        await this.app.node.data.send(c.peer, encode({ t: "m", i: m.i, x: m.x, ts: m.ts }), { direct: true });
        m.sentAt = this.now(); if (m.st === "pending") m.st = "sent"; this._n("data-sent");
      } catch { this._n("data-send-refused"); break; }
    }
    await this._save(c); this._emit();
  }
  async _sendRaw(peer, obj) { try { await this.app.node.data.send(peer, encode(obj), { direct: true }); } catch { this._n("data-send-refused"); } }
  _onData(src, payload) {
    const c = this.convByPeer(src);
    if (!c || c.state !== "open") return this._n("data-no-conversation");
    this._enqueue(async () => {
      let m;
      try { m = decode(payload); } catch (e) { if (e instanceof ProtoError) return this._n("data-malformed"); throw e; }
      if (m.t === "a") {
        const o = c.msgs.find((x) => x.dir === "out" && x.i === m.i);
        if (o && o.st !== "delivered") { o.st = "delivered"; await this._save(c); }
      } else if (m.t === "m") {
        if (!c.seen.includes(m.i)) {
          c.seen.push(m.i); c.msgs.push({ i: m.i, x: m.x, ts: m.ts, dir: "in", at: this.now() }); c.last = this.now(); c.unread = (c.unread ?? 0) + 1;
          await this._save(c);                                        // durable BEFORE the ack: an ack means "I have it"
        } else this._n("duplicate-suppressed");
        await this._sendRaw(src, { t: "a", i: m.i });
      } else if (m.t === "c") {
        c.state = "closed"; c.closedBy = "them"; await this._save(c);
        await this._sever(src);
      }
    });
  }
  async markRead(cid) { const c = this.convs.get(cid); if (c && c.unread) { c.unread = 0; await this._save(c); this._emit(); } }

  // ---- ending and deleting (local; the other side is told on a best-effort basis, never relied on)
  async end(cid) {
    const c = this.convs.get(cid); if (!c || c.state === "closed") return;
    if (c.peer && this._connected(c.peer)) { await this._sendRaw(c.peer, { t: "c" }); await new Promise((r) => setTimeout(r, 600)); }
    c.state = "closed"; c.closedBy = "me"; await this._save(c);
    if (c.peer) await this._sever(c.peer);
    this._emit();
  }
  // stop being related to a peer: my consent is withdrawn, its key is no longer trusted, its sessions are closed (the existing mechanisms, in that order)
  async _sever(peer) {
    this.related.delete(peer);
    const p = Policy.make([this.me, peer]), pid = await policyId(p);
    await this.app.withdraw(pid).catch(() => {}); this.app.lm.undeclare(pid);
    await this.app.remove(peer).catch(() => {});
  }
  async deleteConversation(cid) {
    const c = this.convs.get(cid); if (!c) return;
    if (c.state === "open") await this.end(cid);
    const t = this.tickets.get(c.ticket); if (t) await this._dropTicket(t);
    this.convs.delete(cid); await this.store.del("conversations", cid); this._emit();
  }
  async _dropTicket(t) { this.tickets.delete(t.id); await this.store.del("tickets", t.id); const c = this.convs.get(t.cid); if (c && !c.peer) { this.convs.delete(c.cid); await this.store.del("conversations", c.cid); } }
  // Erase EVERYTHING this device holds for the chat: identity, trust, conversations. Explicit and irreversible (the UI asks first).
  async resetEverything() {
    clearInterval(this._timer);
    try { await wipe(this.app.db); } catch { /* the databases are deleted below anyway */ }
    await this.store.clear(); await this.app.close(); this.store.close();
    for (const n of [this.netDb, this.appDb]) await new Promise((ok) => { const r = indexedDB.deleteDatabase(n); r.onsuccess = r.onerror = r.onblocked = () => ok(); });
  }
  async setStun(on) { this.settings.useStun = !!on; await this.store.put("settings", "app", this.settings); }

  // ---- what the UI shows
  _connected(peer) { const n = this.app?.node; return !!n && n.edgeUsable(peer) && n.path(peer) === "direct"; }
  service() {                                                      // the connection service (a bootstrap): none configured | up | down. Only needed to START a conversation or reconnect.
    if (!this.boots?.length) return "none";
    const n = this.app.node;
    return this.boots.some((b) => { const l = n.links.get(b); return l && n.usable(l); }) ? "up" : "down";
  }
  status(c) {
    if (c.state === "closed") return { kind: "closed", text: c.closedBy === "them" ? "The other participant ended this conversation" : "You ended this conversation" };
    if (!c.peer) return { kind: "waiting", text: "Waiting for someone to open the link" };
    if (this._connected(c.peer)) return { kind: "connected", text: "Connected" };
    if (!this.boots?.length) return { kind: "unavailable", text: "No connection service is configured on this site, so this conversation cannot connect" };
    const lost = this.lostAt.get(c.cid), age = this.now() - (c.everConnected ? (lost ?? c.last) : (c.joinedAt ?? c.created));
    if (c.everConnected) return age < RECONNECTING_MS ? { kind: "reconnecting", text: "Connection lost. Reconnecting…" } : { kind: "unavailable", text: "The other participant is not reachable right now. Trying again in the background" };
    if (age < CONNECTING_MS) return { kind: "connecting", text: "Connecting…" };
    return { kind: "unavailable", text: c.role === "joiner" ? "Waiting for the other participant to come online" : "The other participant is not reachable right now" };
  }
  list() { return [...this.convs.values()].sort((a, b) => b.last - a.last); }
  async safety(c) { return c.key ? safetyCode(this.app.identity.publicKey, fromHex(c.key)) : null; }
  pending(c) { return c.msgs.filter((m) => m.dir === "out" && m.st !== "delivered").length; }

  async _tick() {
    if (!this.app || this.state === "starting") return;
    const t = this.now();
    for (const c of this.convs.values()) {
      if (!c.peer || c.state !== "open") continue;
      const on = this._connected(c.peer);
      if (on) { this.lostAt.delete(c.cid); if (!c.everConnected) { c.everConnected = true; await this._save(c); } this._flush(c); }
      else if (c.everConnected && !this.lostAt.has(c.cid)) this.lostAt.set(c.cid, t);
      if (!on && c.role === "joiner") await this._introduce(c, t);
    }
    for (const x of [...this.tickets.values()]) if (!x.boundPeer && x.expires <= t) await this._dropTicket(x);
    this._emit();
  }
  _relateLater(c) {                                                              // joiner: one second after the first introduction, consent and signaling path for the relationship
    this._relating.add(c.cid);
    setTimeout(() => this._enqueue(async () => { if (c.related || c.state !== "open") return; await this.app.relate(c.peer, { via: this.boots }); this.related.add(c.peer); c.related = true; await this._save(c); }).finally(() => this._relating.delete(c.cid)), 1000);
  }
  // Joiner: until the conversation is connected, tell the creator (through a connection service we both reach) that my key exists, with the proof from the link.
  async _introduce(c, t) {
    const last = this.introAt.get(c.cid) ?? 0, young = t - (c.joinedAt ?? c.created) < 60e3;
    if (t - last < (young ? 2000 : 10000)) return;
    const n = this.app.node, open = (this.boots ?? []).filter((b) => { const l = n.links.get(b); return l && n.usable(l); });
    const via = open.find((b) => c.boots?.includes(b)) ?? open[0];
    if (!via) return;
    this.introAt.set(c.cid, t);
    try { await this.app.introduce([this.me, via, c.peer], await joinProof(fromHex(c.secret), this.me, c.peer)); this._n("introduced"); this.app.retryPeer(c.peer); if (!c.related && !this._relating.has(c.cid)) this._relateLater(c); } catch { this._n("introduce-failed"); }
  }
}
