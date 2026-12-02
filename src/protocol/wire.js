// The canonical encodings of PROTOCOL.md, byte for byte as the Python reference implementation (messaging.py, policy.py, rtc.py, sigrelay.py,
// invitation.py, discovery.py, netsignal.py). This module only encodes, decodes and builds the bytes that are signed; it never signs or verifies
// (crypto/ed25519.js does) and never decides anything. A decoder accepts exactly the encoding an encoder produces, and raises WireError otherwise.
import { WireError, Reader, concat, u8, u16, u32, u64, ident, utf8, fromUtf8, eq, hex, fromHex, cmpId, sortIds, sha256,
         b64encode, b64decodeValidate, b64urlEncode, b64urlDecode, U64 } from "./bytes.js";

export { WireError };
const text = (s) => utf8(s);
const domain = (s) => text(s + "\0");

// ---------------------------------------------------------------------------------------------------------- limits (policy.py, rtc.py)
export const MAX_FRAME = 4096;
export const MAX_PATH = 8;
export const MAX_ID = 255;

// ---------------------------------------------------------------------------------------------------------- section 2: protocol messages
export const KINDS = ["PROPOSE", "ACCEPT", "REJECT", "DISCONNECT", "ACK", "HELLO"];   // wire codes 1..6
export const MSG_DOMAIN = domain("p2p-topology/1");

export function msgBody(m) {
  const src = utf8(m.src), dst = utf8(m.dst);
  const k = KINDS.indexOf(m.kind);
  if (k < 0) throw new WireError("bad kind");
  return concat(u8(1), u8(k + 1), u64(m.srcInc), u64(m.dstInc), u64(m.epoch), u16(src.length), src, u16(dst.length), dst);
}
export const msgSigned = (m) => concat(MSG_DOMAIN, msgBody(m));
export const encodeMsg = (m) => concat(msgBody(m), m.sig);

export function decodeMsg(data) {
  const r = new Reader(data);
  const ver = r.u8(), kind = r.u8(), srcInc = r.u64(), dstInc = r.u64(), epoch = r.u64();
  const n = r.u16(), src = r.take(n), k = r.u16(), dst = r.take(k), sig = r.rest();
  if (ver !== 1 || kind < 1 || kind > KINDS.length || sig.length !== 64) throw new WireError("bad version, kind or length");
  return { kind: KINDS[kind - 1], src: fromUtf8(src), dst: fromUtf8(dst), epoch, srcInc, dstInc, sig: Uint8Array.from(sig) };
}

// ---------------------------------------------------------------------------------------------------------- section 13/15: policy data
export class Policy {
  // parties: two distinct IDs (sorted here); relays: single-relay routes in preference order; paths: ordered chains of 2..MAX_PATH relays.
  constructor(parties, relays, paths) { this.parties = parties; this.relays = relays; this.paths = paths; Object.freeze(this); }

  static make(parties, relays = [], paths = []) {
    const norm = (p) => (typeof p === "string" ? [p] : [...p]);
    parties = [...parties]; relays = [...relays]; paths = paths.map(norm);
    for (const x of [...parties, ...relays, ...paths.flat()]) if (typeof x !== "string") throw new WireError("peer IDs are strings");
    parties = sortIds(parties);
    const ids = [...parties, ...relays];
    if (parties.length !== 2 || parties[0] === parties[1]) throw new WireError("a policy has exactly two distinct parties");
    if (new Set(ids).size !== ids.length) throw new WireError("relays must be distinct and not parties");
    if ([...ids, ...paths.flat()].some((x) => !x || utf8(x).length > 0xffff) || relays.length > 255 || paths.length > 255) throw new WireError("bad peer ID");
    for (const path of paths) {
      if (path.length < 2 || path.length > MAX_PATH || new Set([...path, ...parties]).size !== path.length + 2) throw new WireError("a path has 2 to 8 distinct relays, none of them a party");
    }
    if (new Set(paths.map((p) => JSON.stringify(p))).size !== paths.length) throw new WireError("paths must be distinct");
    return new Policy(parties, relays, paths);
  }

  toBytes() {
    const ids = [...this.parties, ...this.relays];
    const head = this.paths.length ? concat(u8(3), u8(this.relays.length), u8(this.paths.length)) : concat(u8(2), u8(this.relays.length));
    const parts = [head, ...ids.map(ident)];
    for (const path of this.paths) parts.push(u8(path.length), ...path.map(ident));
    return concat(...parts);
  }

  static fromBytes(data) {            // -> [Policy, bytes used]; WireError unless canonical
    const r = new Reader(data);
    const form = r.u8(), nRelays = r.u8();
    if (form !== 2 && form !== 3) throw new WireError("unknown form");
    const nPaths = form === 3 ? r.u8() : 0;
    const ids = [];
    for (let i = 0; i < 2 + nRelays; i++) ids.push(r.ident());
    const paths = [];
    for (let i = 0; i < nPaths; i++) { const m = r.u8(); const p = []; for (let j = 0; j < m; j++) p.push(r.ident()); paths.push(p); }
    const p = Policy.make(ids.slice(0, 2), ids.slice(2), paths);
    const used = r.i;
    if (!eq(p.toBytes(), data.subarray(0, used))) throw new WireError("not canonical");
    return [p, used];
  }

  async id() { return hex((await sha256(this.toBytes())).subarray(0, 8)); }           // the first 16 hex digits of SHA-256 of the canonical bytes

  get routes() { return [...this.relays.map((r) => [r]), ...this.paths]; }
  get members() { return [...new Set([...this.parties, ...this.routes.flat()])]; }

  // Where `me` stands on each route for a frame from src to dst (policy.py Policy.legs): only structure, no consent.
  legs(me, src, dst) {
    const out = [];
    for (const r of this.routes) {
      const chain = [this.parties[0], ...r, this.parties[1]];
      for (const seq of [chain, [...chain].reverse()]) {
        if (seq.includes(src) && seq.includes(me) && seq.includes(dst)) {
          const s = seq.indexOf(src), i = seq.indexOf(me), d = seq.indexOf(dst);
          if (s <= i && i <= d && s < d) {
            const leg = { prev: i > s ? seq[i - 1] : null, next: i < d ? seq[i + 1] : null, between: seq.slice(s + 1, d), n: r.length };
            if (!out.some((l) => l.prev === leg.prev && l.next === leg.next && l.n === leg.n && l.between.join("\0") === leg.between.join("\0"))) out.push(leg);
          }
        }
      }
    }
    return out;
  }

  toDict() { const d = { parties: [...this.parties], relays: [...this.relays] }; if (this.paths.length) d.paths = this.paths.map((p) => [...p]); return d; }
  static fromDict(d) {
    if (!d || typeof d !== "object" || Array.isArray(d) || Object.keys(d).some((k) => !["parties", "relays", "paths"].includes(k)) || !("parties" in d)) {
      throw new WireError("policy needs parties, and may have relays and paths");
    }
    const paths = d.paths ?? [];
    if (typeof paths === "string" || !Array.isArray(paths) || paths.some((p) => typeof p === "string" || !Array.isArray(p))) throw new WireError("paths is a list of lists of peer IDs");
    return Policy.make(d.parties, d.relays ?? [], paths);
  }
  // sorted keys, no spaces: json.dumps(sort_keys=True, separators=(",", ":"))
  // (json.dumps' default ensure_ascii: non-ASCII is written as \uXXXX per UTF-16 unit)
  toJson() { return JSON.stringify(this.toDict(), ["paths", "parties", "relays"].sort()).replace(/[\u0080-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")); }
  static fromJson(t) { return Policy.fromDict(JSON.parse(t)); }
}

// ---------------------------------------------------------------------------------------------------------- 13.2 policy record, 14.2 sync summary
export const POLICY_KINDS = ["POLICY_PROPOSE", "POLICY_ACCEPT", "POLICY_WITHDRAW"];
export const CONSENT = ["POLICY_PROPOSE", "POLICY_ACCEPT"];
export const RECORD_DOMAIN = domain("p2p-topology-policy/1");
export const SYNC_DOMAIN = domain("p2p-topology-policy-sync/1");

export function recordBody(r) {
  const k = POLICY_KINDS.indexOf(r.kind);
  if (k < 0) throw new WireError("bad kind");
  return concat(u8(2), u8(k + 1), u64(r.inc), u64(r.n), ident(r.src), ident(r.dst), r.policy.toBytes());
}
export const recordSigned = (r) => concat(RECORD_DOMAIN, recordBody(r));
export const encodeRecord = (r) => concat(recordBody(r), r.sig);

export function decodeRecord(data) {
  const rd = new Reader(data);
  const ver = rd.u8(), kind = rd.u8(), inc = rd.u64(), n = rd.u64();
  if (ver !== 2 || kind < 1 || kind > POLICY_KINDS.length || n < 1n) throw new WireError("bad version, kind or counter");
  const src = rd.ident(), dst = rd.ident();
  const [policy, used] = Policy.fromBytes(data.subarray(rd.i));
  const sig = data.subarray(rd.i + used);
  if (sig.length !== 64) throw new WireError("bad signature length");
  return { type: "record", kind: POLICY_KINDS[kind - 1], src, dst, inc, n, policy, sig: Uint8Array.from(sig), epoch: n };
}

export function syncBody(s) {
  const rows = s.entries.map((e) => {
    const pid = fromHex(e[0]);
    if (pid.length !== 8) throw new WireError("bad policy id");
    return concat(pid, u64(e[1]), u64(e[2]), u64(e[3]), u64(e[4]));
  });
  return concat(u8(3), u8(s.reply ? 1 : 0), ident(s.src), ident(s.dst), u16(s.entries.length), ...rows);
}
export const syncSigned = (s) => concat(SYNC_DOMAIN, syncBody(s));
export const encodeSync = (s) => concat(syncBody(s), s.sig);

export function decodeSync(data) {
  const r = new Reader(data);
  const ver = r.u8(), flags = r.u8();
  if (ver !== 3 || flags > 1) throw new WireError("bad version or flags");
  const src = r.ident(), dst = r.ident(), count = r.u16();
  if (data.length !== r.i + 40 * count + 64) throw new WireError("bad length");
  const entries = [];
  for (let i = 0; i < count; i++) entries.push([hex(r.take(8)), r.u64(), r.u64(), r.u64(), r.u64()]);
  for (let i = 1; i < entries.length; i++) if (!(entries[i - 1][0] < entries[i][0])) throw new WireError("entries must be ascending and unique");
  return { type: "sync", kind: "POLICY_SYNC", src, dst, reply: flags === 1, entries, sig: Uint8Array.from(r.rest()), epoch: 0n };
}

export const decodePolicyFrame = (data) => (data[0] === 3 ? decodeSync(data) : decodeRecord(data));
export const encodePolicyFrame = (x) => (x.type === "sync" ? encodeSync(x) : encodeRecord(x));
export const policySigned = (x) => (x.type === "sync" ? syncSigned(x) : recordSigned(x));

// ---------------------------------------------------------------------------------------------------------- section 28: generic application data (appdata.py)
export const DATA = 4, MAX_DATA_PAYLOAD = 2048;
export const DATA_DOMAIN = domain("p2p-topology-data/1");
export function dataBody(m) {
  if (!(m.payload instanceof Uint8Array) || m.payload.length > MAX_DATA_PAYLOAD) throw new WireError("payload too large");
  const src = utf8(m.src), dst = utf8(m.dst);
  if (src.length < 1 || src.length > MAX_ID || dst.length < 1 || dst.length > MAX_ID) throw new WireError("bad peer ID length");
  return concat(u8(DATA), u64(m.inc), u64(m.id), u16(src.length), src, u16(dst.length), dst, u16(m.payload.length), m.payload);
}
export const dataSigned = (m) => concat(DATA_DOMAIN, dataBody(m));
export const encodeData = (m) => concat(dataBody(m), m.sig);
export function decodeData(data) {
  const r = new Reader(data);
  if (r.u8() !== DATA) throw new WireError("not a DATA frame");
  const inc = r.u64(), id = r.u64();
  const ends = [];
  for (let i = 0; i < 2; i++) { const n = r.u16(); if (n < 1 || n > MAX_ID) throw new WireError("bad peer ID length"); ends.push(fromUtf8(r.take(n))); }
  const k = r.u16();
  if (k > MAX_DATA_PAYLOAD) throw new WireError("bad length");
  const payload = Uint8Array.from(r.take(k)), sig = Uint8Array.from(r.rest());
  if (sig.length !== 64) throw new WireError("bad length");
  return { kind: "DATA", src: ends[0], dst: ends[1], inc, id, epoch: id, payload, sig };
}

// ---------------------------------------------------------------------------------------------------------- 12.1 transport control frames
export const FORWARD = 0xf0, UNDELIVERED = 0xf1;
export const REFUSED = 1, NO_ROUTE = 2;
export const MAX_TTL = 3;

export const encodeForward = (ttl, inner) => concat(u8(FORWARD), u8(ttl), inner);
export function encodeUndelivered(reason, dst, origin = null) {
  const d = utf8(dst), o = origin === null ? new Uint8Array(0) : ident(origin);
  return concat(u8(UNDELIVERED), u8(reason), u16(d.length), d, o);
}
export function decodeUndelivered(data) {            // -> {reason, dst, origin|null}; WireError when malformed (rtc._on_undelivered)
  const r = new Reader(data);
  if (r.u8() !== UNDELIVERED) throw new WireError("not UNDELIVERED");
  const reason = r.u8();
  const dst = fromUtf8(r.take(r.u16()));
  if (reason !== REFUSED && reason !== NO_ROUTE) throw new WireError("bad reason");
  let origin = null;
  if (r.left) { const k = r.u16(); if (k === 0 || r.left !== k) throw new WireError("bad origin"); origin = fromUtf8(r.rest()); }
  return { reason, dst, origin };
}

// ---------------------------------------------------------------------------------------------------------- rtc.py signaling records (OFFER, ANSWER)
export const OFFER = 1, ANSWER = 2;
export const SIGNAL_DOMAIN = domain("p2p-topology-signal/1");

export function signalBody(s) {
  const src = utf8(s.src), dst = utf8(s.dst), sdp = utf8(s.sdp);
  if (s.nonce.length !== 16 || s.ref.length !== 32) throw new WireError("bad nonce or ref");
  return concat(u8(1), u8(s.type), u16(src.length), src, u16(dst.length), dst, s.nonce, s.ref, u32(sdp.length), sdp);
}
export const signalSigned = (s) => concat(SIGNAL_DOMAIN, signalBody(s));
export const signalBytes = (s) => concat(signalBody(s), s.sig);
export const encodeSignal = (s) => b64encode(signalBytes(s));

export function decodeSignalBytes(data) {
  const r = new Reader(data);
  const ver = r.u8(), type = r.u8();
  const src = r.take(r.u16()), dst = r.take(r.u16()), nonce = r.take(16), ref = r.take(32), sdp = r.take(r.u32()), sig = r.rest();
  if (ver !== 1 || (type !== OFFER && type !== ANSWER) || sig.length !== 64) throw new WireError("bad version, type or length");
  return { type, src: fromUtf8(src), dst: fromUtf8(dst), nonce: Uint8Array.from(nonce), ref: Uint8Array.from(ref), sdp: fromUtf8(sdp), sig: Uint8Array.from(sig) };
}
export const decodeSignal = (t) => decodeSignalBytes(b64decodeValidate(t));

// ---------------------------------------------------------------------------------------------------------- 16.2 TCP / WSS signaling frame
export const MAX_SIGNAL = 16384, CHALLENGE = 32;
export const ENROLL = 2;                       // Experiment 19: first byte of a client frame that puts its own invitation in front of its offer (an offer starts with 1)
export const frame = (payload) => concat(u32(payload.length), payload);

// ---------------------------------------------------------------------------------------------------------- 21.2 RTC-carried signaling (sigrelay.py)
export const SIG = 0x20, SIGNOTICE = 0x21;
export const S = { REQUEST: 1, CHALLENGE: 2, OFFER: 3, ANSWER: 4, REFUSED: 5, CANCEL: 6, INTRODUCE: 7 };   // 7: Experiment 19, PROTOCOL.md 29.3
export const MAX_PROOF = 256;
export const MAX_SIG_BODY = 8192, MAX_SIG_PATH = 6;
export const MAX_SIG_FRAME = 1 + 1 + 16 + 2 * (2 + MAX_ID) + 1 + MAX_SIG_PATH * (2 + MAX_ID) + 4 + MAX_SIG_BODY + 64;
export const SIGRELAY_DOMAIN = domain("p2p-topology-sigrelay/1");

function lp(s) {
  const b = utf8(s);
  if (b.length < 1 || b.length > MAX_ID) throw new WireError("bad peer ID length");
  return concat(u16(b.length), b);
}
export function sigBody(f) {
  if (f.txid.length !== 16) throw new WireError("bad txid");
  return concat(u8(f.stage), f.txid, lp(f.src), lp(f.dst), u8(f.path.length), ...f.path.map(lp), u32(f.body.length), f.body);
}
export const sigSigned = (f) => concat(SIGRELAY_DOMAIN, sigBody(f));
export const encodeSigFrame = (f) => concat(u8(SIG), sigBody(f), f.sig);

function lpRead(r) {
  const n = r.u16();
  if (n < 1 || n > MAX_ID) throw new WireError("bad peer ID length");
  return fromUtf8(r.take(n));
}
function pathRead(r) {
  const n = r.u8();
  if (n < 2 || n > MAX_SIG_PATH) throw new WireError("bad path length");
  const p = [];
  for (let i = 0; i < n; i++) p.push(lpRead(r));
  return p;
}
export function decodeSigFrame(data) {
  if (data.length > MAX_SIG_FRAME || data[0] !== SIG) throw new WireError("bad frame");
  const r = new Reader(data, 1);
  const stage = r.u8(), txid = Uint8Array.from(r.take(16));
  const src = lpRead(r), dst = lpRead(r), path = pathRead(r);
  const n = r.u32();
  if (n > MAX_SIG_BODY) throw new WireError("oversize body");
  const body = Uint8Array.from(r.take(n)), sig = Uint8Array.from(r.take(64));
  if (r.left !== 0 || stage < S.REQUEST || stage > S.INTRODUCE) throw new WireError("bad stage or trailing bytes");
  return { stage, txid, src, dst, path, body, sig };
}
export function encodeSigNotice(reason, txid, origin, path) { return concat(u8(SIGNOTICE), u8(reason), txid, lp(origin), u8(path.length), ...path.map(lp)); }
export function decodeSigNotice(data) {
  if (data.length > 2048 || data[0] !== SIGNOTICE) throw new WireError("bad notice");
  const r = new Reader(data, 1);
  const reason = r.u8(), txid = Uint8Array.from(r.take(16)), origin = lpRead(r), path = pathRead(r);
  if (r.left !== 0 || (reason !== 1 && reason !== 2)) throw new WireError("bad notice");
  return { reason, txid, origin, path };
}
export const goesForward = (f) => (f.stage === S.CANCEL ? f.src === f.path[0] : f.stage === S.REQUEST || f.stage === S.OFFER || f.stage === S.INTRODUCE);

// ---------------------------------------------------------------------------------------------------------- 19.1 invitation, 18.1 contact record
export const INVITE_DOMAIN = domain("p2p-invite/1");
export const FP_DOMAIN = domain("p2p-fingerprint/1");
export const INVITE_PREFIX = "p2p-invite-1:";
export const MAX_INVITE_BYTES = 512, MAX_INVITE_TEXT = 1024, MAX_ENDPOINTS = 4;

// IPv4/IPv6 text canonicalisation lives in endpoint.js; the codecs only need "is this the canonical spelling".
import { canonicalEndpoint } from "./endpoint.js";

export function inviteBody(inv) {
  const id = utf8(inv.id);
  return concat(u8(1), u8(id.length), id, inv.key, u64(inv.expires), u8(inv.endpoints.length), ...inv.endpoints.map((e) => { const b = utf8(e); return concat(u8(b.length), b); }));
}
export const inviteSigned = (inv) => concat(INVITE_DOMAIN, inviteBody(inv));
export const encodeInvitation = (inv) => concat(inviteBody(inv), inv.sig);

export function decodeInvitation(data) {
  if (!(data instanceof Uint8Array)) throw new WireError("malformed");
  if (data.length > MAX_INVITE_BYTES) throw new WireError("oversize");
  const r = new Reader(data);
  const ver = r.u8(), n = r.u8();
  const id = fromUtf8(r.take(n)), key = Uint8Array.from(r.take(32)), expires = r.u64(), k = r.u8();
  const endpoints = [];
  for (let i = 0; i < k; i++) endpoints.push(fromUtf8(r.take(r.u8())));
  const sig = Uint8Array.from(r.rest());
  if (ver !== 1 || sig.length !== 64 || k > MAX_ENDPOINTS || !id) throw new WireError("bad version or length");
  const inv = { id, key, expires, endpoints, sig };
  const canon = [...new Set(endpoints.map(canonicalEndpoint))].sort((a, b) => cmpId(a, b));
  if (canon.length !== endpoints.length) throw new WireError("non-canonical: duplicate endpoints");
  if (!eq(encodeInvitation({ ...inv, endpoints: canon }), data)) throw new WireError("non-canonical");
  return inv;
}
export const inviteToText = (inv) => INVITE_PREFIX + b64urlEncode(encodeInvitation(inv));
export function inviteFromText(t) {            // structure only: the signature and the expiry are checked by the caller (crypto)
  if (typeof t !== "string" || t.length > MAX_INVITE_TEXT) throw new WireError(typeof t === "string" ? "oversize" : "malformed");
  if (!t.startsWith(INVITE_PREFIX)) throw new WireError("malformed: not an invitation");
  return decodeInvitation(b64urlDecode(t.slice(INVITE_PREFIX.length)));
}
export async function fingerprint(peerId, key) {
  const id = utf8(peerId);
  return hex(await sha256(FP_DOMAIN, u16(id.length), id, key));
}
export const showFingerprint = (fp) => fp.match(/.{8}/g).join(" ");
export function normalizeFingerprint(t) {
  const clean = [...String(t)].filter((c) => !" :-\t\n".includes(c)).join("").toLowerCase();
  if (clean.length !== 64 || /[^0-9a-f]/.test(clean)) throw new WireError("a fingerprint is 64 hexadecimal digits");
  return clean;
}

export const CONTACT_DOMAIN = domain("p2p-contact/1");
export const MAX_SCOPE = 8;
export function contactBody(c) {
  const o = utf8(c.owner);
  return concat(u8(1), u8(o.length), o, u64(c.revision), u64(c.expires), u8(c.endpoints.length),
    ...c.endpoints.map((e) => { const b = utf8(e); return concat(u8(b.length), b); }), u8(c.scope.length),
    ...c.scope.map((p) => { const b = utf8(p); return concat(u8(b.length), b); }));
}
export const contactSigned = (c) => concat(CONTACT_DOMAIN, contactBody(c));
export const encodeContact = (c) => concat(contactBody(c), c.sig);
export function decodeContact(data) {
  const r = new Reader(data);
  const ver = r.u8(), n = r.u8();
  const owner = fromUtf8(r.take(n)), revision = r.u64(), expires = r.u64(), k = r.u8();
  const endpoints = [];
  for (let i = 0; i < k; i++) endpoints.push(fromUtf8(r.take(r.u8())));
  const s = r.u8();
  const scope = [];
  for (let i = 0; i < s; i++) scope.push(fromUtf8(r.take(r.u8())));
  const sig = Uint8Array.from(r.rest());
  if (ver !== 1 || sig.length !== 64 || k > MAX_ENDPOINTS || s > MAX_SCOPE) throw new WireError("bad version or length");
  const c = { owner, revision, expires, endpoints, scope, sig };
  const canonical = { ...c, endpoints: [...new Set(endpoints.map(canonicalEndpoint))].sort(cmpId), scope: [...new Set(scope)].sort(cmpId) };
  if (!owner || utf8(owner).length > MAX_ID || canonical.scope.some((p) => !p || utf8(p).length > MAX_ID)) throw new WireError("record out of bounds");
  if (!eq(encodeContact(canonical), data)) throw new WireError("not canonical");
  return c;
}
export const QUERY = 0x10, REPLY = 0x11, ADVERT = 0x12;
export { U64 };
