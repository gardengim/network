// The DOM layer: draws App.view() and forwards user actions. Every string that comes from a peer or a record is inserted as TEXT (never as markup).
import { App, checkPeerId } from "../app.js";
import { qrSvg } from "./qr.js";

const h = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) { if (k === "onclick" || k === "oninput" || k === "onchange") e[k] = v; else if (v === true) e.setAttribute(k, ""); else if (v !== false && v != null) e.setAttribute(k, v); }
  for (const kid of kids.flat()) e.append(kid instanceof Node ? kid : document.createTextNode(String(kid ?? "")));
  return e;
};
const SECTIONS = ["Identity", "Pair", "Trust", "Connections", "Policies", "Topology", "Diagnostics", "About"];
let app, section = "Identity", flash = "", draft = {};
const main = document.getElementById("main"), nav = document.getElementById("nav"), who = document.getElementById("who");

main.addEventListener("input", (e) => { if (e.target.id) draft[e.target.id] = e.target.value; });
const say = (text, bad = false) => { flash = (bad ? "✗ " : "✓ ") + text; render(); };
const attempt = (fn, okText) => async () => { try { const r = await fn(); say(r?.note ?? okText); } catch (e) { say(e.message || String(e), true); } };
const field = (name, label, opts = {}) => [h("label", { for: name }, label), (opts.area ? h("textarea", { id: name, "data-testid": name, value: draft[name] ?? "" }) : h("input", { id: name, "data-testid": name, autocomplete: "off", spellcheck: "false" })),
  (() => { const el = null; return el; })()].filter(Boolean);
const val = (id) => document.getElementById(id)?.value ?? "";
const keep = () => {};                                                  // drafts are kept as the person types (see the input listener below)
const refill = () => { for (const e of main.querySelectorAll("input, textarea")) if (e.id && draft[e.id] != null) e.value = draft[e.id]; };

function identity(v) {
  return h("section", {}, h("h2", {}, "Your identity"),
    h("div", { class: "card" }, h("p", {}, "Peer ID: ", h("code", { "data-testid": "peer-id" }, v.id)), h("p", {}, "Fingerprint: ", h("code", { "data-testid": "fingerprint" }, v.fingerprint)),
      h("p", { class: "mute" }, "Give your Peer ID and fingerprint to the people you want to connect with, over a channel you already trust. Your private key never leaves this browser and cannot be exported."),
      h("p", { class: "mute" }, "Incarnation ", v.incarnation, " (it rises on every start so peers can tell a restart from a replay).")),
    h("div", { class: "card" }, h("h3", {}, "Connect a device"), h("p", {}, "The guided way: ", h("button", { "data-testid": "to-pair", onclick: () => { section = "Pair"; render(); } }, "Pair with another device"))),
    h("div", { class: "card" }, h("h3", {}, "Invitation for others"),
      h("p", { class: "mute" }, "A signed statement of your Peer ID and key. It carries no address (a browser cannot be called) and trusts nothing by itself: the other person must compare your fingerprint, read to them over a channel they already trust, before approving it."),
      h("textarea", { id: "my-invite", "data-testid": "my-invite", readonly: true }),
      h("div", { class: "row" }, h("button", { "data-testid": "invite-make", onclick: attempt(async () => { draft["my-invite"] = await app.myInvitation(); }, "invitation made: send it with your fingerprint, by two different channels if you can") }, "Make my invitation"),
        h("button", { "data-testid": "invite-copy", onclick: attempt(async () => { const t = draft["my-invite"]; if (!t) throw new Error("make the invitation first"); try { await navigator.clipboard.writeText(t); } catch { document.getElementById("my-invite").select(); throw new Error("copying is not allowed here: the text is selected, copy it by hand"); } }, "copied") }, "Copy"))),
    h("div", { class: "card" }, h("p", {}, "Public key: ", h("code", {}, v.publicKey))));
}
// Guided pairing: the same steps as Trust, Policies and Connections > Manual signaling, in order, with the clipboard done for you. Nothing here decides for you: you still
// compare the fingerprint and type it, you still press the button that allows communication, and every signed message is checked exactly as before.
// A text can also be handed over as a QR code. The QR holds a LINK to this page with the text after the #: the phone's camera app opens it, the browser never sends a
// fragment to any server, and the page asks before using it. The link carries only the text that was shown on screen (a code, challenge, offer or answer).
const qrOpen = { code: false, out: false };
const linkFor = (text) => location.origin + location.pathname + location.search + "#p=" + text;
let scanned = null;
const qrBlock = (key, text) => {
  if (!text) return [];
  const box = qrOpen[key] ? (() => { let svg; try { svg = qrSvg(linkFor(text)); } catch { return [h("p", { class: "bad", "data-testid": "qr-too-long" }, "This text is too long for a QR code: use Copy / the clipboard instead.")]; } svg.dataset.link = linkFor(text); return [h("div", { class: "qrbox", "data-testid": "qr-" + key + "-img" }, svg), h("p", { class: "mute" }, "Scan it with the other device's camera: it opens this page and asks before using the text. Hold the screen still and make the code as large as you can.")]; })() : [];
  return [h("button", { "data-testid": "qr-" + key, onclick: () => { qrOpen[key] = !qrOpen[key]; render(); } }, qrOpen[key] ? "Hide QR" : "Show as QR"), ...box];
};
const scannedCard = () => !scanned ? "" : h("div", { class: "card", "data-testid": "scanned" }, h("h3", {}, "A text arrived from a scanned link"),
  h("p", {}, scanned.startsWith("p2p-invite-1:") ? "It looks like the other device's code." : scanned.startsWith("p2p-challenge:") ? "It looks like a challenge." : "It looks like an offer or an answer.", ` (${scanned.length} characters)`),
  h("div", { class: "row" }, h("button", { "data-testid": "scanned-use", onclick: attempt(async () => { const t = scanned; scanned = null; return { note: await take(t) }; }, "") }, "Use it"),
    h("button", { "data-testid": "scanned-ignore", onclick: () => { scanned = null; render(); } }, "Ignore")));
const copy = async (t) => { try { await navigator.clipboard.writeText(t); return true; } catch { return false; } };
const sent = async (reply, to, what) => { draft["pair-out"] = reply; qrOpen.out = true; const c = await copy(reply); return `${what}: ${c ? "copied, " : "select and copy the text below, "}send it to ${to}`; };
const take = async (text) => {
  const r = await app.pair(text);
  if (r.kind === "invitation") return r.status === "known" ? `${r.id} is already approved` : `read the code of ${r.id}: compare its fingerprint with the one on ${r.id}'s own screen, type it below and approve`;
  if (r.kind === "challenge") return sent(r.reply, r.peer, "offer made");
  if (r.kind === "offer") return sent(r.reply, r.peer, "answer made");
  return `answer from ${r.peer} applied: the connection is coming up`;
};
const pasteAndGo = async () => { let t; try { t = await navigator.clipboard.readText(); } catch { throw new Error("this browser did not let the page read the clipboard: paste the text into the box and press Continue"); } if (!t.trim()) throw new Error("the clipboard is empty"); return take(t); };
function pair(v, code) {
  const peerCard = (p) => {
    const pol = v.policies.find((x) => x.parties.includes(p)), c = v.connections.find((x) => x.peer === p), iCall = c?.role === "I call";
    let step;
    if (!pol) step = [h("p", {}, "Next: allow direct communication with ", h("code", {}, p), ". This is your consent; do it on both devices."), h("button", { "data-testid": "pair-allow", onclick: attempt(async () => { await app.propose({ parties: [v.id, p] }); }, `you allow communication with ${p}`) }, `Allow communication with ${p}`)];
    else if (c?.link === "open") step = [h("p", { class: "ok", "data-testid": "pair-done" }, `Connected to ${p}. `, pol.agreed ? "Both of you agreed to the policy." : `Waiting for ${p} to agree to the policy.`)];
    else if (iCall) step = [h("p", {}, "Next: on ", h("code", {}, p), " press Start connection, then paste what it shows here (the button below the box).")];
    else step = [h("p", {}, "Next: press Start connection, send the text to ", h("code", {}, p), ", then paste its reply here. (Do this after ", p, " approved you and allowed communication.)"),
      h("button", { "data-testid": "pair-start", onclick: attempt(async () => ({ note: await sent(app.manual.issueChallenge(), p, "challenge made") }), "") }, "Start connection")];
    return h("div", { class: "card", "data-testid": "pair-peer" }, h("h3", {}, p, " ", h("small", {}, "approved")), ...step);
  };
  return h("section", {}, h("h2", {}, "Pair with another device"),
    h("p", { class: "mute" }, "Open this page on both devices, create an identity on each, then follow the numbers. Everything stays on the two devices: nothing is sent to a server. On different networks (for example a phone on mobile data) a public STUN server may be needed: Connections > ICE servers."),
    scannedCard(),
    h("div", { class: "card" }, h("h3", {}, "1. Your code"), h("p", { class: "mute" }, "It names you and holds your public key, nothing else. Send it to the other device."),
      h("textarea", { id: "pair-code", "data-testid": "pair-code", readonly: true }, code),
      h("button", { "data-testid": "pair-copy", onclick: attempt(async () => { if (!(await copy(code))) { document.getElementById("pair-code").select(); throw new Error("copying is blocked here: the text is selected, copy it by hand"); } }, "copied") }, "Copy my code"), ...qrBlock("code", code)),
    h("div", { class: "card" }, h("h3", {}, "2. What the other device sent"), h("p", { class: "mute" }, "Its code, or later a challenge, offer or answer: paste whatever it sent; the page works out what to do and puts the reply on your clipboard."),
      h("button", { "data-testid": "pair-paste", onclick: attempt(async () => ({ note: await pasteAndGo() }), "") }, "Paste from clipboard and continue"),
      ...field("pair-in", "or paste it here", { area: true }), h("button", { "data-testid": "pair-go", onclick: attempt(async () => { const t = val("pair-in"); draft["pair-in"] = ""; return { note: await take(t) }; }, "") }, "Continue"),
      ...field("pair-out", "Send this back (already copied when possible)", { area: true }), ...qrBlock("out", draft["pair-out"])),
    ...v.pending.map(candidate), ...v.trust.map(peerCard),
    !v.pending.length && !v.trust.length ? h("p", { class: "mute" }, "Nobody is paired yet.") : "");
}
const candidate = (c) => h("div", { class: "card", "data-testid": "candidate" }, h("p", {}, "Candidate ", h("code", {}, c.id)), h("p", {}, "Fingerprint ", h("code", {}, c.fingerprint)), h("p", { class: "mute", "data-testid": "cand-where" }, c.endpoints.length ? "Can be called at: " + c.endpoints.join(", ") : "Gave no address: it cannot be called; it can only call, or be reached by manual or relayed signaling."),
      h("label", { for: "fp-" + c.id }, "Type or paste the fingerprint you compared"), h("input", { id: "fp-" + c.id, "data-testid": "fp-input", autocomplete: "off" }),
      h("div", { class: "row" }, h("button", { "data-testid": "approve", onclick: attempt(() => app.approve(c.id, val("fp-" + c.id)), `approved ${c.id}`) }, "Approve this key"),
        h("button", { onclick: attempt(() => app.replace(c.id, val("fp-" + c.id)), `replaced the key of ${c.id}`) }, "Replace the approved key")));
function trust(v) {
  return h("section", {}, h("h2", {}, "Trust"),
    h("p", { class: "mute" }, "A peer is trusted only after you compare its fingerprint with one you got somewhere else. Nothing is trusted because it connected, was relayed, or was introduced."),
    h("div", { class: "card" }, h("h3", {}, "Paste an invitation"), ...field("inv", "Invitation text", { area: true }),
      h("button", { "data-testid": "inv-read", onclick: attempt(async () => { keep(); const r = await app.receiveInvitation(val("inv")); draft.cand = `${r.id}`; draft.candfp = ""; draft.inv = ""; }, "invitation read: it is a candidate only") }, "Read invitation")),
    ...v.pending.map(candidate),
    h("h3", {}, "Approved peers"), v.trust.length ? v.trust.map((p) => h("div", { class: "card row", "data-testid": "trusted" }, h("code", {}, p), h("button", { class: "danger", onclick: attempt(() => app.remove(p), `removed ${p}: its sessions are closed now`) }, "Remove"))) : h("p", { class: "mute" }, "None yet."));
}
function connections(v) {
  if (draft.ice == null && v.ice.length) draft.ice = JSON.stringify(v.ice);
  const rows = v.connections.map((c) => h("tr", { "data-testid": "conn-row" }, h("td", {}, h("code", {}, c.peer)), h("td", {}, c.trusted ? "approved" : "NOT approved"), h("td", { class: c.link === "open" ? "ok" : "" }, c.link), h("td", {}, c.via ?? "–"),
    h("td", {}, c.waitingToBeCalled ? "waits to be called (their ID is smaller)" : c.role), h("td", {}, c.relationship ?? "–", c.path ? ` / ${c.path}` : ""), h("td", { class: c.failure ? "bad" : "mute" }, c.failure ?? "")));
  const peers = v.trust;
  return h("section", {}, h("h2", {}, "Connections"),
    h("p", { class: "mute" }, "A session is opened by the peer with the smaller ID. If your ID is the larger one you can only wait to be called, and this page says so instead of breaking the rule."),
    h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Peer", "Trust", "Session", "Signaled via", "Who calls", "Relationship / path", "Last failure"].map((t) => h("th", {}, t)))), h("tbody", {}, rows))),
    h("div", { class: "card" }, h("h3", {}, "Where to reach a peer (signaling locator)"), h("p", { class: "mute" }, "A wss:// address that carries signed signaling for that peer. It is not an identity and not a trust anchor: a wrong server can only make the call fail."),
      ...field("loc-peer", "Peer ID"), ...field("loc-url", "wss:// locator (several: one per line)", { area: true }),
      h("button", { "data-testid": "loc-save", onclick: attempt(async () => { keep(); await app.setLocators(val("loc-peer").trim(), val("loc-url").split("\n").map((s) => s.trim()).filter(Boolean)); }, "locator saved") }, "Save"),
      h("ul", {}, Object.entries(v.locators).map(([p, l]) => h("li", {}, h("code", {}, p), " → ", l.map((x) => x.url).join(", "))))),
    h("div", { class: "card" }, h("h3", {}, "ICE servers (STUN / TURN)"), h("p", { class: "mute" }, "Empty means no third party is contacted, which only works on one network. A STUN server learns this browser's public address; a TURN server relays encrypted traffic. Credentials stay in this browser. Reload after saving."),
      ...field("ice", 'JSON list, e.g. [{"urls":"stun:stun.example.org:3478"}]', { area: true }), h("button", { "data-testid": "ice-save", onclick: attempt(() => app.setIce(val("ice")), "saved: reload the page to apply") }, "Save"),
      h("p", { class: "mute" }, "Only for devices on different networks. Google's public STUN server learns this browser's public IP address when it gathers candidates; nothing else is sent. It is not used unless you press this."),
      h("button", { "data-testid": "ice-google", onclick: attempt(async () => { draft.ice = JSON.stringify([{ urls: "stun:stun.l.google.com:19302" }]); await app.setIce(draft.ice); }, "saved Google's public STUN server: reload the page to apply") }, "Use Google's public STUN server")),
    h("div", { class: "card" }, h("h3", {}, "Signal through a peer I already have a session with"), h("p", { class: "mute" }, "Comma-separated path: me, relay(s), peer. The relay must also have agreed to carry signaling for that pair."),
      ...field("path", "Path"), h("button", { "data-testid": "path-add", onclick: attempt(async () => { keep(); await app.addPath(val("path").split(",").map((s) => s.trim())); }, "path saved") }, "Add path"),
      h("ul", {}, v.paths.map((p) => h("li", {}, h("code", {}, p.join(" > ")), " ", h("button", { onclick: attempt(() => app.removePath(p), "path removed") }, "Remove")))),
      ...field("carry", "Carry signaling between (two Peer IDs, comma-separated)"), h("button", { "data-testid": "carry-add", onclick: attempt(async () => { keep(); const [x, y] = val("carry").split(",").map((s) => s.trim()); await app.carrySignaling(x, y); }, "this browser will carry signed signaling for that pair") }, "Allow"),
      h("ul", {}, v.carry.map(([x, y]) => h("li", {}, `${x} ↔ ${y} `, h("button", { onclick: attempt(() => app.carrySignaling(x, y, false), "stopped carrying") }, "Stop"))))),
    h("div", { class: "card" }, h("h3", {}, "Manual signaling (copy and paste)"), h("p", { class: "mute" }, "The same signed exchange, with you as the courier. The larger ID asks for a challenge, the smaller ID answers it with an offer."),
      h("div", { class: "row" }, h("button", { "data-testid": "man-challenge", onclick: attempt(async () => { draft["man-out"] = await app.manual.issueChallenge(); }, "challenge made: send it to the caller") }, "1. Make a challenge")),
      ...field("man-peer", "Peer I am calling (smaller ID only)"), ...field("man-in", "Paste here (challenge, offer or answer)", { area: true }),
      h("div", { class: "row" },
        h("button", { "data-testid": "man-offer", onclick: attempt(async () => { keep(); draft["man-out"] = await app.manual.makeOffer(val("man-peer").trim(), val("man-in")); }, "offer made: send it back") }, "2. Make offer from challenge"),
        h("button", { "data-testid": "man-answer", onclick: attempt(async () => { keep(); draft["man-out"] = await app.manual.answer(val("man-in")); }, "answer made: send it back") }, "3. Answer an offer"),
        h("button", { "data-testid": "man-finish", onclick: attempt(async () => { keep(); await app.manual.finish(val("man-in")); }, "answer applied: the session is coming up") }, "4. Apply the answer")),
      ...field("man-out", "Result to send", { area: true })));
}
function policies(v) {
  return h("section", {}, h("h2", {}, "Policies"),
    h("p", { class: "mute" }, "A policy says who may communicate and through whom. Nothing is routed automatically: consent is a signed stance of each party, and a relay carries traffic only after it consented."),
    h("div", { class: "card" }, h("h3", {}, "Propose a policy"), ...field("pol-other", "The other party's Peer ID"), ...field("pol-relays", "Relay Peer IDs (comma-separated, optional; each is a single-relay route)"), ...field("pol-paths", "Multi-relay paths (one per line, comma-separated relays)", { area: true }),
      h("button", { "data-testid": "pol-propose", onclick: attempt(async () => { keep(); const split = (s) => s.split(",").map((x) => x.trim()).filter(Boolean); await app.propose({ parties: [v.id, val("pol-other").trim()], relays: split(val("pol-relays")), paths: val("pol-paths").split("\n").map(split).filter((p) => p.length) }); }, "proposed: your stance is signed and stored first") }, "Propose")),
    ...v.policies.map((p) => h("div", { class: "card", "data-testid": "policy" }, h("p", {}, "Parties ", h("code", {}, p.parties.join(" ↔ ")), p.relays.length ? ` via ${p.relays.join(" | ")}` : "", p.paths.length ? ` paths ${p.paths.map((x) => x.join(">")).join(" | ")}` : ""),
      h("p", { class: p.agreed ? "ok" : "mute" }, p.agreed ? "agreed by every party" : "not agreed", " — stances: ", Object.entries(p.stances).map(([k, s]) => `${k} ${s}`).join(", ")),
      h("div", { class: "row" }, h("button", { onclick: attempt(() => app.accept(p.pid), "accepted") }, "Accept"), h("button", { class: "danger", onclick: attempt(() => app.withdraw(p.pid), "withdrawn") }, "Withdraw"), h("button", { onclick: attempt(async () => { const r = await app.reclaim(p.pid); if (!r.length) throw new Error("not reclaimable yet: withdraw first and wait until the other side acknowledged"); }, "released from the working set; the history is kept") }, "Release")))));
}
function topology(v) {
  const t = v.topology, W = 640, H = 360, cx = W / 2, cy = H / 2, R = 130, pos = { [v.id]: [cx, cy] };
  t.nodes.filter((n) => n !== v.id).forEach((n, i, a) => { const ang = (2 * Math.PI * i) / Math.max(1, a.length) - Math.PI / 2; pos[n] = [cx + R * 1.5 * Math.cos(ang), cy + R * Math.sin(ang)]; });
  const NS = "http://www.w3.org/2000/svg", s = (tag, attrs = {}, ...k) => { const e = document.createElementNS(NS, tag); for (const [a, b] of Object.entries(attrs)) e.setAttribute(a, b); for (const x of k) e.append(x); return e; };
  const line = (a, b, cls) => s("line", { x1: pos[a][0], y1: pos[a][1], x2: pos[b][0], y2: pos[b][1], class: cls });
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Local topology view", "data-testid": "topology" });
  if (document.getElementById("net")?.value !== "conn" && draft.net !== "conn") for (const [a, b] of t.topologyEdges) if (pos[b]) svg.append(line(a, b, "edge-topo"));
  if (draft.net !== "topo") for (const [a, b] of t.connectionEdges) if (pos[b]) svg.append(line(a, b, "edge-conn"));
  if (draft.net !== "conn") for (const [a, b] of t.multihop) if (pos[b]) svg.append(line(a, b, "edge-multi"));
  for (const n of t.nodes) { const [x, y] = pos[n]; svg.append(s("circle", { cx: x, cy: y, r: n === v.id ? 16 : 11, fill: n === v.id ? "var(--acc)" : "var(--card)", stroke: "var(--fg)" }), s("text", { x, y: y + 28, "text-anchor": "middle" }, document.createTextNode(n.length > 18 ? n.slice(0, 17) + "…" : n))); }
  return h("section", {}, h("h2", {}, "Topology (what this peer knows)"),
    h("p", { class: "mute" }, "A local view only: no peer sees the whole network and this page never asks anyone for it. ", h("strong", {}, "Connections"), " (solid) are open sessions. ", h("strong", {}, "Topology"), " (dashed) is who my policies put next to me — wanted, not necessarily connected. Dotted: reached through relays."),
    h("div", { class: "row", role: "group", "aria-label": "Which network" }, ["both", "conn", "topo"].map((k) => h("button", { "aria-current": String((draft.net ?? "both") === k), onclick: () => { draft.net = k; render(); } }, { both: "Both", conn: "Connection network", topo: "Topology network" }[k]))), svg);
}
function diagnostics(v) {
  const d = v.diagnostics;
  return h("section", {}, h("h2", {}, "Diagnostics"), h("p", { class: "mute" }, "Counts, classes and states only. No keys, signatures, session descriptions or addresses are recorded here, so this is safe to copy into a bug report."),
    h("pre", { class: "card mono", "data-testid": "diag" }, JSON.stringify({ ...d, log: undefined }, null, 1)), h("h3", {}, "Recent events"), h("pre", { class: "card mono" }, d.log.map((l) => `${new Date(l[0] * 1000).toISOString().slice(11, 19)}  ${l[1]}  ${l[2]}`).join("\n") || "none"));
}
async function about() {
  let release = null; try { release = await (await fetch("release.json", { cache: "no-store" })).json(); } catch { /* a development copy has none */ }
  const out = h("pre", { class: "card mono", "data-testid": "release" }, release ? `release ${release.version}\nroot  ${release.root}\n${Object.keys(release.files).length} files` : "No release.json next to this page: a development copy.");
  const verify = h("button", { "data-testid": "verify", onclick: async () => {
    if (!release) return; const bad = [];
    for (const [f, hsh] of Object.entries(release.files)) { const b = new Uint8Array(await (await fetch(f, { cache: "no-store" })).arrayBuffer()); const d = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", b)), (x) => x.toString(16).padStart(2, "0")).join(""); if (d !== hsh) bad.push(f); }
    out.textContent += bad.length ? `\nMISMATCH: ${bad.join(", ")}` : "\nevery file matches the hashes this page was published with";
  } }, "Check files against release.json");
  return h("section", {}, h("h2", {}, "About this software"), h("p", {}, "This page is only software distribution. Publishing it gives nobody authority over your peers, your trust or your topology. Your identity belongs to this browser profile and this address (origin): another address is another identity."),
    h("p", { class: "mute" }, "Check that the root hash above equals the one the publisher announced somewhere else (a release note you trust). The check below only proves that this page's files agree with the file next to them."), verify, out,
    h("h3", {}, "What a browser can and cannot do"), h("ul", {}, h("li", {}, "A page that is hidden, locked or suspended may stop answering; sessions then end and are made again. This is not an always-on relay."), h("li", {}, "Data lives in IndexedDB. Clearing site data, private browsing, or storage pressure can remove the identity; this page refuses to invent a new one silently."),
      h("li", {}, "It needs a secure context (https or localhost) for Web Crypto, and a browser with Ed25519 and WebRTC."), h("li", {}, "Only one tab at a time may use a profile.")));
}

let shown = "";
async function render() {
  shown = picture();
  const v = app.state === "running" ? app.view() : null;
  who.textContent = v ? `${v.id} · ${v.fingerprint}` : "";
  nav.replaceChildren(...SECTIONS.map((s) => h("button", { "aria-current": String(s === section), "data-testid": "nav-" + s.toLowerCase(), onclick: () => { section = s; flash = ""; render(); } }, s)));
  let body;
  if (app.state === "needs-identity") body = h("section", {}, h("h2", {}, "Create this browser's identity"), h("p", {}, "Choose a Peer ID. It is a name, not a secret, and it decides who calls whom (the smaller ID calls). A key is made and kept in this browser; it cannot be exported."), ...field("new-id", "Peer ID"),
    h("button", { "data-testid": "create-identity", onclick: async () => { keep(); const bad = checkPeerId(val("new-id")); if (bad) return say(bad, true); try { await app.createIdentity(val("new-id")); watch(); section = scanned ? "Pair" : "Identity"; say("identity created"); } catch (e) { say(e.message, true); } } }, "Create identity"));
  else if (!v) body = h("section", {}, h("h2", {}, { locked: "Another tab is using this profile", unavailable: "This browser cannot run a peer here", damaged: "The stored identity is damaged" }[app.state] ?? app.state), h("p", { "data-testid": "why" }, app.why), h("p", { class: "mute" }, "Nothing was created and nothing will be replaced."));
  else body = section === "About" ? await about() : section === "Pair" ? pair(v, await app.myInvitation()) : { Identity: identity, Trust: trust, Connections: connections, Policies: policies, Topology: topology, Diagnostics: diagnostics }[section](v);
  main.replaceChildren(flash ? h("p", { role: "status", "data-testid": "flash", class: flash.startsWith("✗") ? "bad" : "ok" }, flash) : "", body);
  refill();
}

app = await App.start({ dbName: new URLSearchParams(location.search).get("profile") ?? "p2p-topology" });
window.app = app;                                       // for tests and for the curious; it grants nothing the page does not already hold
// Redraw only when what is shown changed AND the person is not interacting: the app ticks every second, and redrawing an unchanged page threw away text selections,
// lost focus and swallowed clicks that landed mid-redraw (and wiped the About check's verdict).
const picture = () => app.state === "running" ? JSON.stringify(app.view(), (_, x) => (typeof x === "bigint" ? x.toString() : x)) : "";
const interacting = () => { const a = document.activeElement, sel = getSelection(); return (main.contains(a) && ["INPUT", "TEXTAREA"].includes(a.tagName)) || (sel && !sel.isCollapsed && main.contains(sel.anchorNode)); };
const watch = () => app.subscribe(() => { if (!interacting() && picture() !== shown) render(); });
if (app.state === "running") watch();
// A link made by a QR code (#p=text): take the text out of the address at once, then hand it to the one tab that owns this profile (a second tab cannot run a peer).
const hash = /^#p=(.+)$/s.exec(location.hash);
let incoming = null;
if (hash) { history.replaceState(null, "", location.pathname + location.search); try { incoming = decodeURIComponent(hash[1]).trim(); } catch { incoming = hash[1].trim(); } }
const bc = "BroadcastChannel" in globalThis ? new BroadcastChannel("p2p-pair") : null;
if (bc) bc.onmessage = (e) => { if (app.state === "running" && typeof e.data === "string" && e.data.length < 4000) { scanned = e.data; section = "Pair"; render(); } };
if (incoming && app.state === "locked") { bc?.postMessage(incoming); flash = "✓ the scanned text was sent to your other tab of this page: switch to it and press Use it; you can close this tab"; }
else if (incoming && incoming.length < 4000) { scanned = incoming; if (app.state === "running") section = "Pair"; }
await render();
