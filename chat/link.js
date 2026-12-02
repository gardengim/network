// Conversation links and the join proof. APPLICATION layer: the network knows nothing of this.
//
//   link     <site>/chat/#j=<base64url of  v u8 | u16 n | creator invitation (n bytes) | ticket secret 16 | u8 k | k x (u8 len | bootstrap Peer ID) >
//   proof    HMAC-SHA256(ticket secret, "p2p-chat-join/1\0" | lp(joiner Peer ID) | lp(creator Peer ID))          32 bytes, sent in the INTRODUCE
//
// The fragment is never sent in an HTTP request (and the page has no-referrer); the page removes it once it has stored what it needs. The ticket secret never travels
// in a frame: only a proof bound to the joiner's identity and to the creator, so a proof cannot be replayed by another identity or against another creator. A one-to-one
// link is bound to the first identity that proves it; anyone else holding the link is refused.
import { b64urlEncode, b64urlDecode, concat, u8, u16, utf8, hex, eq } from "../src/protocol/bytes.js";
import { decodeInvitation } from "../src/protocol/wire.js";

export const LINK_VERSION = 1, TICKET_BYTES = 16, MAX_BOOTS = 4;
export class LinkError extends Error {}

export function makeLink(base, invitation, ticket, bootstraps = []) {
  if (ticket.length !== TICKET_BYTES || bootstraps.length > MAX_BOOTS) throw new LinkError("bad link parts");
  const ids = bootstraps.map((b) => { const x = utf8(b); if (x.length < 1 || x.length > 255) throw new LinkError("bad bootstrap"); return concat(u8(x.length), x); });
  return `${base}#j=${b64urlEncode(concat(u8(LINK_VERSION), u16(invitation.length), invitation, ticket, u8(ids.length), ...ids))}`;
}

// text (a whole link, or just the part after "j=") -> { invitation (bytes), inv (decoded), ticket (bytes), bootstraps: [ids] }. LinkError for anything that is not exactly a link.
export function parseLink(text) {
  try {
    const m = /(?:#|^)j=([A-Za-z0-9_-]{1,2000})$/.exec(String(text).trim());
    if (!m) throw new LinkError("not a conversation link");
    const d = b64urlDecode(m[1]);
    if (d[0] !== LINK_VERSION) throw new LinkError("this link is from a newer version");
    const n = (d[1] << 8) | d[2], invitation = d.slice(3, 3 + n), ticket = d.slice(3 + n, 3 + n + TICKET_BYTES);
    if (invitation.length !== n || ticket.length !== TICKET_BYTES) throw new LinkError("truncated link");
    let i = 3 + n + TICKET_BYTES;
    const k = d[i++], bootstraps = [];
    if (k > MAX_BOOTS) throw new LinkError("bad link");
    for (let j = 0; j < k; j++) { const len = d[i++]; const raw = d.slice(i, i + len); if (!len || raw.length !== len) throw new LinkError("truncated link"); bootstraps.push(new TextDecoder("utf-8", { fatal: true }).decode(raw)); i += len; }
    if (i !== d.length) throw new LinkError("trailing bytes");
    return { invitation, inv: decodeInvitation(invitation), ticket, bootstraps };
  } catch (e) { throw e instanceof LinkError ? e : new LinkError("not a conversation link"); }
}

const lp = (s) => { const b = utf8(s); return concat(u16(b.length), b); };
export async function joinProof(ticket, joinerId, creatorId) {
  const key = await crypto.subtle.importKey("raw", ticket, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, concat(utf8("p2p-chat-join/1\0"), lp(joinerId), lp(creatorId))));
}
export async function proofMatches(ticket, proof, joinerId, creatorId) { return eq(await joinProof(ticket, joinerId, creatorId), proof); }
export const ticketId = async (ticket) => hex(new Uint8Array(await crypto.subtle.digest("SHA-256", ticket)).slice(0, 8));

// A short code both ends can compute from the two keys, to compare by voice or in person if they want to be sure nobody else holds the link. Not a secret.
export async function safetyCode(keyA, keyB) {
  const [x, y] = hex(keyA) < hex(keyB) ? [keyA, keyB] : [keyB, keyA];
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(utf8("p2p-chat-safety/1\0"), x, y)));
  const n = ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0;
  const s = String(n % 10 ** 9).padStart(9, "0");
  return `${s.slice(0, 3)} ${s.slice(3, 6)} ${s.slice(6)}`;
}
