// The chat's own message protocol, carried as opaque bytes by the network's generic DATA frame (PROTOCOL.md 28). Nothing in src/ knows any of this.
//   {t:"m", i:<id>, x:<text>, ts:<sender ms>}    a message; the receiver stores it and answers with an ack
//   {t:"a", i:<id>}                               the receiver has stored message i (this, and only this, is "delivered")
//   {t:"c"}                                       the sender ended the conversation
// UTF-8 JSON, at most MAX_BYTES (the DATA payload bound is 2048).
export const MAX_TEXT_BYTES = 1500, MAX_BYTES = 2000;
const enc = new TextEncoder(), dec = new TextDecoder("utf-8", { fatal: true });
export class ProtoError extends Error {}
export const newId = () => [...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, "0")).join("");
export const textBytes = (s) => enc.encode(s).length;
export function encode(m) {
  const b = enc.encode(JSON.stringify(m));
  if (b.length > MAX_BYTES) throw new ProtoError("message too long");
  return b;
}
export function decode(bytes) {
  let m;
  try { m = JSON.parse(dec.decode(bytes)); } catch { throw new ProtoError("not a chat message"); }
  if (!m || typeof m !== "object" || Array.isArray(m)) throw new ProtoError("not a chat message");
  if (m.t === "m" && /^[0-9a-f]{16}$/.test(m.i) && typeof m.x === "string" && m.x.length > 0 && textBytes(m.x) <= MAX_TEXT_BYTES && Number.isFinite(m.ts)) return { t: "m", i: m.i, x: m.x, ts: m.ts };
  if (m.t === "a" && /^[0-9a-f]{16}$/.test(m.i)) return { t: "a", i: m.i };
  if (m.t === "c") return { t: "c" };
  throw new ProtoError("unknown chat message");
}
