// Self-certifying Peer IDs (idcert.py, PROTOCOL.md 29.1): "u-" + lowercase base32 (no padding) of the first 16 bytes of SHA-256("p2p-id/1\0" + public key).
// An optional convention: it makes an ID impossible to claim for any key but the one that hashes to it, and certifies nothing else.
import { utf8, concat, sha256 } from "../protocol/bytes.js";

const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
export const ID_PREFIX = "u-";
export async function selfCertifyingId(publicKey) {
  const h = (await sha256(utf8("p2p-id/1\0"), publicKey)).slice(0, 16);
  let out = "", bits = 0, acc = 0;
  for (const b of h) { acc = (acc << 8) | b; bits += 8; while (bits >= 5) { out += ALPHABET[(acc >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += ALPHABET[(acc << (5 - bits)) & 31];
  return ID_PREFIX + out;
}
export const isSelfCertifying = async (id, publicKey) => id === await selfCertifyingId(publicKey);
