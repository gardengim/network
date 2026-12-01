// Contact endpoints (discovery.py): an IP literal and a port in exactly one spelling. "1.2.3.4:5" or "[::1]:5". No names, no zone ids.
import { WireError } from "./bytes.js";

function parseV4(s) {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p) || (p.length > 1 && p[0] === "0")) return null;   // Python's ipaddress rejects leading zeros
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

// -> 8 hextets (numbers) or null
function parseV6(s) {
  if (!s || /[^0-9a-fA-F:.]/.test(s)) return null;
  let tail = [];
  const lastColon = s.lastIndexOf(":");
  if (s.includes(".")) {                      // embedded IPv4 in the last 32 bits
    const v4 = parseV4(s.slice(lastColon + 1));
    if (!v4) return null;
    tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    s = s.slice(0, lastColon + 1) + "0:0";
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const group = (t) => (t === "" ? [] : t.split(":"));
  const head = group(halves[0]), back = halves.length === 2 ? group(halves[1]) : [];
  const all = [...head, ...back];
  if (all.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  let h;
  if (halves.length === 2) {
    if (head.length + back.length > 7) return null;
    h = [...head.map((g) => parseInt(g, 16)), ...Array(8 - head.length - back.length).fill(0), ...back.map((g) => parseInt(g, 16))];
  } else {
    if (head.length !== 8) return null;
    h = head.map((g) => parseInt(g, 16));
  }
  if (tail.length) { h[6] = tail[0]; h[7] = tail[1]; }
  return h;
}

// Python's IPv6Address.compressed: lower-case, no leading zeros, the longest run (>1) of zero groups replaced by "::" (the first on a tie).
function compressV6(h) {
  // Python >= 3.13 spells an IPv4-mapped address (::ffff:0:0/96) with a dotted tail; earlier versions used hex groups. The reference requires 3.13,
  // so that spelling is THE canonical one (found in Experiment 18.1: a latent dependence of the canonical form on the Python version).
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) return `::ffff:${h[6] >> 8}.${h[6] & 255}.${h[7] >> 8}.${h[7] & 255}`;
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8;) {
    if (h[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && h[j] === 0) j++;
    if (j - i > bestLen) { best = i; bestLen = j - i; }
    i = j;
  }
  const hex = h.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, best).join(":"), right = hex.slice(best + bestLen).join(":");
  return `${left}::${right}`;
}

export function parseEndpoint(text) {          // -> {family, host (canonical), port, v4|v6 parts}; WireError if it is not a syntactically valid endpoint
  if (typeof text !== "string" || text.includes("%")) throw new WireError("not a canonical IP endpoint");
  let host, port, family, parts;
  if (text.startsWith("[")) {
    const i = text.indexOf("]:");
    if (i < 0) throw new WireError("not a canonical IP endpoint");
    const raw = text.slice(1, i);
    port = text.slice(i + 2);
    parts = parseV6(raw);
    if (!parts) throw new WireError("not a canonical IP endpoint");
    host = `[${compressV6(parts)}]`; family = 6;
  } else {
    const i = text.indexOf(":");
    if (i < 0) throw new WireError("not a canonical IP endpoint");
    port = text.slice(i + 1);
    parts = parseV4(text.slice(0, i));
    if (!parts) throw new WireError("not a canonical IP endpoint");
    host = parts.join("."); family = 4;
  }
  if (!/^[0-9]+$/.test(port) || String(Number(port)) !== port || Number(port) < 1 || Number(port) > 65535) throw new WireError("not a canonical IP endpoint");
  if (`${host}:${port}` !== text) throw new WireError("not a canonical IP endpoint");
  return { family, host, port: Number(port), parts };
}
export function canonicalEndpoint(text) { parseEndpoint(text); return text; }

const inV6 = (h, prefix, bits) => {                    // h inside prefix/bits
  for (let i = 0; i < 8 && bits > 0; i++, bits -= 16) {
    const m = bits >= 16 ? 0xffff : (0xffff << (16 - bits)) & 0xffff;
    if ((h[i] & m) !== (prefix[i] & m)) return false;
  }
  return true;
};
const V6_RESERVED = [["0::", 8], ["100::", 8], ["200::", 7], ["400::", 6], ["800::", 5], ["1000::", 4], ["4000::", 3], ["6000::", 3], ["8000::", 3],
                     ["a000::", 3], ["c000::", 3], ["e000::", 4], ["f000::", 5], ["f800::", 6], ["fe00::", 9]].map(([p, b]) => [parseV6(p), b]);

// discovery.endpoint_allowed: never unspecified, multicast, broadcast or reserved; loopback and link-local only with allowLocal.
export function endpointAllowed(text, allowLocal = false) {
  let e;
  try { e = parseEndpoint(text); } catch { return false; }
  if (e.family === 4) {
    const [a, b, c, d] = e.parts;
    if ((a === 0 && b === 0 && c === 0 && d === 0) || a >= 224) return false;      // unspecified; multicast 224/4 and reserved 240/4 (incl. broadcast)
    return allowLocal || !(a === 127 || (a === 169 && b === 254));
  }
  const h = e.parts;
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) {      // Python >= 3.13: an IPv4-mapped address is judged as the IPv4 address it carries
    return endpointAllowed(`${h[6] >> 8}.${h[6] & 255}.${h[7] >> 8}.${h[7] & 255}:${e.port}`, allowLocal);
  }
  if (h.every((x) => x === 0)) return false;
  if ((h[0] & 0xff00) === 0xff00) return false;                                       // multicast ff00::/8
  if (V6_RESERVED.some(([p, bits]) => inV6(h, p, bits))) return false;               // reserved (Python: includes ::/8, so ::1 and ::ffff:x too)
  const link = (h[0] & 0xffc0) === 0xfe80;
  return allowLocal || !link;
}
