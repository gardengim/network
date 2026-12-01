// Byte-level primitives shared by every codec. Integers on the wire are big-endian; every u64 is a BigInt (a Number would silently
// lose bits above 2^53: incarnations are clock-derived and revisions are milliseconds, so they are the very values that grow).
// Nothing here knows about the protocol.

export class WireError extends Error {}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const U64 = (1n << 64n) - 1n;

export function utf8(s) {
  // Python's str.encode() refuses lone surrogates; TextEncoder would silently replace them with U+FFFD. Refuse them too.
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new WireError("lone surrogate");
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) throw new WireError("lone surrogate");
  }
  return enc.encode(s);
}

export function fromUtf8(bytes) {
  try { return dec.decode(bytes); } catch { throw new WireError("invalid UTF-8"); }
}

export function concat(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
}

export function eq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export const u8 = (n) => Uint8Array.of(n);
export function u16(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new WireError("u16 out of range");
  return Uint8Array.of(n >> 8, n & 255);
}
export function u32(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new WireError("u32 out of range");
  return Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
}
export function u64(v) {
  if (typeof v !== "bigint" || v < 0n || v > U64) throw new WireError("u64 out of range (must be a BigInt)");
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) { out[i] = Number(v & 255n); v >>= 8n; }
  return out;
}

// length-prefixed identifier: u16 length, UTF-8 (as `_ident` in policy.py)
export function ident(s) {
  const b = utf8(s);
  return concat(u16(b.length), b);
}

export function hex(bytes) { return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""); }
export function fromHex(h) {
  if (typeof h !== "string" || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new WireError("bad hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// A cursor over received bytes. Every read is bounds-checked; a failure is a WireError, never a partial value.
export class Reader {
  constructor(data, i = 0) { this.d = data; this.i = i; }
  get left() { return this.d.length - this.i; }
  take(n) {
    if (!Number.isInteger(n) || n < 0 || this.i + n > this.d.length) throw new WireError("truncated");
    const out = this.d.subarray(this.i, this.i + n);
    this.i += n;
    return out;
  }
  u8() { return this.take(1)[0]; }
  u16() { const b = this.take(2); return (b[0] << 8) | b[1]; }
  u32() { const b = this.take(4); return ((b[0] << 24) >>> 0) + (b[1] << 16) + (b[2] << 8) + b[3]; }
  u64() {
    const b = this.take(8);
    let v = 0n;
    for (const x of b) v = (v << 8n) | BigInt(x);
    return v;
  }
  ident() { return fromUtf8(this.take(this.u16())); }          // u16-prefixed UTF-8 (no bound beyond the frame itself; callers check)
  rest() { return this.take(this.left); }
}

// Python compares str by code point, which is the same order as their UTF-8 bytes. JavaScript's `<` and sort() compare UTF-16 code units,
// which differ above U+FFFF. Every ordering the protocol depends on (parties sorted, "the smaller ID calls") goes through here.
export function cmpId(a, b) {
  const x = utf8(a), y = utf8(b);
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return x.length === y.length ? 0 : x.length < y.length ? -1 : 1;
}
export const sortIds = (ids) => [...ids].sort(cmpId);

// base64 (standard, padded) and base64url (unpadded) with the strictness the Python side applies: only the canonical text is accepted.
export function b64encode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function b64decode(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4) throw new WireError("not base64");
  let raw;
  try { raw = atob(text); } catch { throw new WireError("not base64"); }
  const out = Uint8Array.from(raw, (c) => c.charCodeAt(0));
  if (b64encode(out) !== text) throw new WireError("non-canonical base64");   // stray padding bits
  return out;
}
export function b64urlEncode(bytes) { return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
export function b64urlDecode(text) {
  if (typeof text !== "string" || /[^A-Za-z0-9_-]/.test(text)) throw new WireError("not base64url");
  const std = text.replace(/-/g, "+").replace(/_/g, "/");
  const pad = std + "=".repeat((4 - (std.length % 4)) % 4);
  const raw = b64decode(pad);
  if (b64urlEncode(raw) !== text) throw new WireError("non-canonical base64url");
  return raw;
}

export async function sha256(...parts) { return new Uint8Array(await crypto.subtle.digest("SHA-256", concat(...parts))); }

// Python's base64.b64decode(text, validate=True): alphabet and padding are checked, but non-zero spare bits in the last character are
// accepted. Used only where the Python side does exactly that (the text form of a signaling record), so both reach the same verdict.
export function b64decodeValidate(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4) throw new WireError("not base64");
  try { return Uint8Array.from(atob(text), (c) => c.charCodeAt(0)); } catch { throw new WireError("not base64"); }
}
