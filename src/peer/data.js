// Generic application data (appdata.py, PROTOCOL.md 28). The network carries opaque signed bytes between two Peers that have an agreed relationship; it does not
// know what they mean. Delivery needs: the signature verifies under the key I approved for `src`, my relationship with `src` is LINKED, `inc` is the incarnation
// of `src` I know, and (src, inc, id) was not delivered recently. Nothing here acknowledges, retries or orders: an application that needs that builds it.
import { encodeData, dataSigned, MAX_DATA_PAYLOAD } from "../protocol/wire.js";
import { verify } from "../crypto/ed25519.js";
import { LINKED } from "./messaging.js";

export const SEEN_CAP = 256;
export class DataError extends Error { constructor(reason) { super(reason); this.reason = reason; } }   // no-relationship | no-route | not-direct | too-large | closed

export const dataAuthentic = (m, publicRaw) => verify(publicRaw, m.sig, dataSigned(m));

export class DataPort {
  constructor(node) { this.node = node; this.handlers = []; this.seen = new Map(); this.sent = 0; this.delivered = 0; }
  // fn(src, payload, via): via is "direct" or "multihop" (how it reached me, not who signed it)
  onData(fn) { this.handlers.push(fn); return () => { this.handlers = this.handlers.filter((f) => f !== fn); }; }
  usable(dst) { return this.node.edgeUsable(dst); }
  // -> "direct" | "multihop" (a frame was handed to a channel: NOT delivery). DataError otherwise. { direct: true } refuses a relayed route.
  async send(dst, payload, { direct = false } = {}) {
    const n = this.node;
    if (!(payload instanceof Uint8Array) || payload.length > MAX_DATA_PAYLOAD) throw new DataError("too-large");
    if (n.peer.view(dst)[1] !== LINKED) throw new DataError("no-relationship");
    const path = n.path(dst);
    if (path === "none") throw new DataError("no-route");
    if (direct && path !== "direct") throw new DataError("not-direct");
    const m = { kind: "DATA", src: n.id, dst, inc: n.peer.inc, id: BigInt("0x" + [...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, "0")).join("")), payload };
    m.sig = await n._identity.sign(dataSigned(m));
    if (!n._transmit(dst, encodeData(m), "DATA")) throw new DataError("no-route");
    this.sent++; n.trace.add(["tx", "DATA", dst, m.id]);
    return path;
  }
  // m.dst is me. direct: it came over my session with m.src (else a relay handed it to me). -> true if delivered
  async receive(m, direct) {
    const n = this.node, key = n.keys.get(m.src);
    if (!key || !(await dataAuthentic(m, key))) { n._drop("data-unauthenticated", null, m); return false; }
    if (n.peer.view(m.src)[1] !== LINKED) { n._drop("data-no-relationship", null, m); return false; }
    if (m.inc !== n.peer.rinc.get(m.src)) { n._drop("data-stale", null, m); return false; }
    let ring = this.seen.get(m.src); if (!ring) this.seen.set(m.src, ring = new Map());
    const k = `${m.inc}:${m.id}`;
    if (ring.has(k)) { n._drop("data-duplicate", null, m); return false; }
    ring.set(k, true);
    while (ring.size > SEEN_CAP) ring.delete(ring.keys().next().value);
    if (!this.handlers.length) { n._drop("data-unhandled", null, m); return false; }
    this.delivered++; n.trace.add(["rx", "DATA", m.src, m.id]);
    for (const f of [...this.handlers]) { try { f(m.src, m.payload, direct ? "direct" : "multihop"); } catch (e) { n._fault(e); } }
    return true;
  }
}
