// A small QR Code encoder (ISO/IEC 18004: byte mode, error-correction L or M, versions 1-40), written for this page so that nothing third-party is loaded.
// It only draws text the person already holds (a code, a challenge, an offer, an answer): no key, nothing secret is added. Checked by decoding with the
// platform's own barcode reader (e2e/qr.test.js) over every version and both levels.
const ECC = {                                      // [error-correction codewords per block, number of blocks] per version 1..40; format bits
  L: { fmt: 1, cw: [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    blocks: [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25] },
  M: { fmt: 0, cw: [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    blocks: [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49] },
};
const rawModules = (v) => { let r = (16 * v + 128) * v + 64; if (v >= 2) { const a = Math.floor(v / 7) + 2; r -= (25 * a - 10) * a - 55; if (v >= 7) r -= 36; } return r; };
const dataWords = (v, e) => Math.floor(rawModules(v) / 8) - ECC[e].cw[v - 1] * ECC[e].blocks[v - 1];
export const capacity = (v, e) => Math.floor((8 * dataWords(v, e) - 4 - (v <= 9 ? 8 : 16)) / 8);   // bytes of text that fit

function mul(x, y) { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((y >>> i) & 1) * x; } return z; }
function remainder(data, degree) {                 // Reed-Solomon over GF(256)
  let div = new Array(degree).fill(0); div[degree - 1] = 1; let root = 1;
  for (let i = 0; i < degree; i++) { for (let j = 0; j < degree; j++) { div[j] = mul(div[j], root); if (j + 1 < degree) div[j] ^= div[j + 1]; } root = mul(root, 2); }
  const r = new Array(degree).fill(0);
  for (const b of data) { const f = b ^ r.shift(); r.push(0); div.forEach((c, i) => { r[i] ^= mul(c, f); }); }
  return r;
}
const bit = (x, i) => ((x >>> i) & 1) !== 0;

// text -> { size, dark(x, y), version, level }. Level M when it fits in version 20 or less (about 660 bytes), else L: fewer, bigger modules scan better from a screen.
export function qr(text) {
  const bytes = new TextEncoder().encode(text);
  let version = 0, level = "M";
  find: for (const e of ["M", "L"]) for (let v = 1; v <= 40; v++) { const bits = 4 + (v <= 9 ? 8 : 16) + 8 * bytes.length; if (bits <= 8 * dataWords(v, e)) { if (e === "M" && v > 20) continue find; version = v; level = e; break find; } }
  if (!version) throw new Error("too much text for a QR code");
  const size = 4 * version + 17, bits = [];
  const put = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  put(4, 4); put(bytes.length, version <= 9 ? 8 : 16); for (const b of bytes) put(b, 8);
  const cap = 8 * dataWords(version, level);
  put(0, Math.min(4, cap - bits.length)); put(0, (8 - (bits.length % 8)) % 8);
  const data = []; for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  for (let pad = 0xec; data.length < cap / 8; pad ^= 0xec ^ 0x11) data.push(pad);
  // blocks, error correction, interleaving
  const { cw, blocks: nb } = ECC[level], eccLen = cw[version - 1], n = nb[version - 1], raw = Math.floor(rawModules(version) / 8), shortN = n - (raw % n), shortLen = Math.floor(raw / n), blocks = [];
  for (let i = 0, k = 0; i < n; i++) { const d = data.slice(k, k + shortLen - eccLen + (i < shortN ? 0 : 1)); k += d.length; const e = remainder(d, eccLen); if (i < shortN) d.push(0); blocks.push(d.concat(e)); }
  const out = []; for (let i = 0; i < blocks[0].length; i++) blocks.forEach((b, j) => { if (i !== shortLen - eccLen || j >= shortN) out.push(b[i]); });
  // function patterns
  const m = Array.from({ length: size }, () => new Array(size).fill(false)), fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, d) => { m[y][x] = d; fn[y][x] = true; };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  const finder = (cx, cy) => { for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) { const d = Math.max(Math.abs(dx), Math.abs(dy)), x = cx + dx, y = cy + dy; if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, d !== 2 && d !== 4); } };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  const al = []; if (version > 1) { const na = Math.floor(version / 7) + 2, step = version === 32 ? 26 : Math.ceil((version * 4 + 4) / (na * 2 - 2)) * 2; al.push(6); for (let p = size - 7; al.length < na; p -= step) al.splice(1, 0, p); }
  for (const ax of al) for (const ay of al) { if ((ax === 6 && ay === 6) || (ax === 6 && ay === al[al.length - 1]) || (ax === al[al.length - 1] && ay === 6)) continue; for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1); }
  const format = (mask) => {
    const d = (ECC[level].fmt << 3) | mask; let r = d; for (let i = 0; i < 10; i++) r = (r << 1) ^ ((r >>> 9) * 0x537);
    const b = ((d << 10) | r) ^ 0x5412;
    for (let i = 0; i <= 5; i++) set(8, i, bit(b, i)); set(8, 7, bit(b, 6)); set(8, 8, bit(b, 7)); set(7, 8, bit(b, 8)); for (let i = 9; i < 15; i++) set(14 - i, 8, bit(b, i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(b, i)); for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(b, i)); set(8, size - 8, true);
  };
  format(0);
  if (version >= 7) { let r = version; for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25); const b = (version << 12) | r; for (let i = 0; i < 18; i++) { const a = size - 11 + (i % 3), c = Math.floor(i / 3); set(a, c, bit(b, i)); set(c, a, bit(b, i)); } }
  // data in the zigzag, then the best mask
  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) { if (right === 6) right = 5; for (let v = 0; v < size; v++) for (let j = 0; j < 2; j++) { const x = right - j, y = ((right + 1) & 2) === 0 ? size - 1 - v : v; if (!fn[y][x] && i < out.length * 8) { m[y][x] = bit(out[i >>> 3], 7 - (i & 7)); i++; } } }
  const MASK = [(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x, y) => x % 3 === 0, (x, y) => (x + y) % 3 === 0, (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0, (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0];
  const apply = (mask) => { for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fn[y][x] && MASK[mask](x, y)) m[y][x] = !m[y][x]; };
  const penalty = () => {
    let p = 0, darkN = 0; const lines = [];
    for (let y = 0; y < size; y++) { lines.push(m[y].map(Number).join("")); lines.push(m.map((r) => Number(r[y])).join("")); }
    for (const l of lines) { p += (l.match(/(0{5,}|1{5,})/g) ?? []).reduce((a, r) => a + r.length - 2, 0); p += 40 * ((l.match(/(?=(00001011101|10111010000))/g) ?? []).length); }
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) { if (m[y][x]) darkN++; if (x + 1 < size && y + 1 < size && m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) p += 3; }
    return p + 10 * Math.max(0, Math.ceil(Math.abs(darkN * 20 - size * size * 10) / (size * size)) - 1);
  };
  let best = 0, bestP = Infinity;
  for (let mask = 0; mask < 8; mask++) { apply(mask); format(mask); const p = penalty(); if (p < bestP) { best = mask; bestP = p; } apply(mask); }
  apply(best); format(best);
  return { size, version, level, mask: best, dark: (x, y) => m[y][x] };
}

// The QR as an SVG (black on white with the 4-module quiet zone, whatever the page theme): one path of horizontal runs.
export function qrSvg(text, className = "qr") {
  const q = qr(text), NS = "http://www.w3.org/2000/svg", Z = 4, N = q.size + 2 * Z;
  let d = ""; for (let y = 0; y < q.size; y++) for (let x = 0; x < q.size;) { if (!q.dark(x, y)) { x++; continue; } let e = x; while (e < q.size && q.dark(e, y)) e++; d += `M${x + Z} ${y + Z}h${e - x}v1h${x - e}z`; x = e; }
  const svg = document.createElementNS(NS, "svg"); svg.setAttribute("viewBox", `0 0 ${N} ${N}`); svg.setAttribute("class", className); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "QR code"); svg.setAttribute("shape-rendering", "crispEdges");
  const bg = document.createElementNS(NS, "rect"); bg.setAttribute("width", N); bg.setAttribute("height", N); bg.setAttribute("fill", "#fff");
  const path = document.createElementNS(NS, "path"); path.setAttribute("d", d); path.setAttribute("fill", "#000"); svg.append(bg, path);
  return svg;
}
