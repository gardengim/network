// The chat's screens: Home, New conversation, Conversation, Settings. Plain DOM, no framework. Everything a person sees is in words about THE CONVERSATION: no Peer IDs,
// fingerprints, policies, relays or signaling anywhere on these screens (the Settings screen has an optional technical section for anyone who wants it).
import { ChatEngine } from "./engine.js";
import { LinkError } from "./link.js";
import { MAX_TEXT_BYTES, textBytes } from "./proto.js";
import { qrSvg } from "../src/ui/qr.js";

const $app = document.getElementById("app");
const h = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) { if (k === "on") for (const [ev, f] of Object.entries(v)) e.addEventListener(ev, f); else if (k === "class") e.className = v; else if (v === true) e.setAttribute(k, ""); else if (v !== false && v != null) e.setAttribute(k, v); }
  for (const kid of kids.flat()) e.append(kid instanceof Node ? kid : document.createTextNode(String(kid ?? "")));
  return e;
};
const time = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const MSG_STATE = { pending: "Sending…", sent: "Sent", delivered: "Delivered" };

let engine, current = null, route = { view: "home" };
const go = (r) => { route = r; render(); };
function render() {
  current?.stop?.();
  $app.replaceChildren();
  current = ({ home, new: newConv, conv, settings, join })[route.view](route);
  $app.append(current.el);
  current.update?.();
}
const bar = (title, { back, sub, actions = [] } = {}) => h("header", { class: "bar" },
  back ? h("button", { class: "icon", "aria-label": "Back", on: { click: () => go({ view: "home" }) } }, "‹") : null,
  h("h1", {}, title, sub != null ? h("span", { class: "sub", id: "sub" }, sub) : null), ...actions);

// ---- Home
function home() {
  const newBtn = h("button", { class: "primary", on: { click: () => go({ view: "new" }) } }, "New conversation"), list = h("ul", { class: "list" }), banner = h("div"), empty = h("div", { class: "card center" }, h("p", {}, h("b", {}, "Private conversation with one person.")), h("p", { class: "muted" }, "Create a link, send it to them, and talk. Nothing to sign up for."));
  const el = h("div", { class: "stack" }, bar("Chat", { actions: [h("button", { class: "icon", "aria-label": "Settings", on: { click: () => go({ view: "settings" }) } }, "⚙")] }),
    h("main", {}, banner, newBtn, list, empty));
  const update = () => {
    const svc = engine.service();
    newBtn.disabled = svc === "none";                                   // nothing can start without a connection service: say so instead of making a link that cannot work
    banner.replaceChildren(svc === "none" ? h("p", { class: "banner bad" }, "This site has no connection service configured, so conversations cannot start.") : svc === "down" ? h("p", { class: "banner" }, "Can't reach the connection service. Existing conversations keep working; new ones can't start until it is back.") : "");
    const items = engine.list().filter((c) => c.peer || c.state === "open");
    list.replaceChildren(...items.map((c) => {
      const st = engine.status(c), last = c.msgs[c.msgs.length - 1];
      return h("li", {}, h("button", { class: "item", on: { click: () => go({ view: c.peer ? "conv" : "new", cid: c.cid }) } },
        h("span", { class: "dot " + st.kind, title: st.text }), h("span", { class: "t" }, h("b", {}, c.peer ? "Other participant" : "Link not opened yet"), h("span", {}, last ? (last.dir === "out" ? "You: " : "") + last.x : st.text)), c.unread ? h("span", { class: "badge" }, c.unread) : null));
    }));
    empty.hidden = items.length > 0;
  };
  const stop = engine.subscribe(update);
  return { el, update, stop };
}

// ---- New conversation: the link, and waiting for someone to open it
function newConv(r) {
  const out = h("div", { class: "stack" }), status = h("p", { class: "center", role: "status" });
  const el = h("div", { class: "stack" }, bar("New conversation", { back: true }), h("main", {}, out, status));
  let cid = r.cid, link = null;
  const show = async () => {
    if (!cid && engine.service() === "none") return out.replaceChildren(h("p", { class: "banner bad", id: "no-service" }, "This site has no connection service configured, so a conversation cannot be started yet. No link was made."), h("p", { class: "small muted" }, "A connection service is what introduces two devices the first time. Come back when the site has one."));
    if (!cid) ({ cid, link } = await engine.createConversation()); else link = await engine.linkFor(cid);
    if (!link) return go({ view: "conv", cid });
    const input = h("input", { type: "text", readonly: true, value: link, "aria-label": "Conversation link", id: "link", on: { focus: (e) => e.target.select() } });
    const copy = h("button", { class: "primary", id: "copy", on: { click: async () => { try { await navigator.clipboard.writeText(link); copy.textContent = "Copied"; } catch { input.select(); copy.textContent = "Select and copy the link"; } } } }, "Copy link");
    const share = navigator.share ? h("button", { id: "share", on: { click: () => navigator.share({ title: "Chat", text: "Join my conversation:", url: link }).catch(() => {}) } }, "Share…") : null;
    out.replaceChildren(
      h("p", {}, "Send this link to ", h("b", {}, "one"), " person. When they open it, you are connected."),
      input, h("div", { class: "row" }, copy, share), h("div", { class: "card" }, qrSvg(link), h("p", { class: "small muted center" }, "Or let them scan this.")),
      h("p", { class: "small muted" }, "The link works once, for the first person who uses it, and stops working after 24 hours if nobody does. Anyone who gets the link before them could join instead, so send it only through a channel you trust. Keep this page open (or come back to it) until they join."));
  };
  show();
  const update = () => { const c = engine.convs.get(cid); if (c?.peer) return go({ view: "conv", cid }); if (!cid) return; status.textContent = engine.service() === "up" ? "Waiting for someone to open the link…" : "Waiting for the connection service…"; };
  const stop = engine.subscribe(update);
  return { el, update, stop };
}

// ---- Joining a link that was just opened
function join(r) {
  const el = h("div", { class: "stack" }, bar("Chat"), h("main", {}, h("p", { class: "center", id: "joining", role: "status" }, "Joining the conversation…")));
  return { el, update() {} };
}

// ---- Conversation. The compose form is built ONCE and never replaced: only the message list and the status line change (so typing, selection and focus are never disturbed).
function conv(r) {
  const c0 = engine.convs.get(r.cid); if (!c0) { go({ view: "home" }); return { el: h("div") }; }
  const msgs = h("div", { id: "msgs", role: "log", "aria-label": "Messages" }), banner = h("div"), info = h("div");
  const ta = h("textarea", { rows: 1, placeholder: "Message", "aria-label": "Message", id: "input", maxlength: 1500 }), send = h("button", { class: "primary", id: "send", type: "submit" }, "Send");
  const form = h("form", { class: "compose", on: { submit: async (e) => { e.preventDefault(); const text = ta.value; if (!text.trim()) return; ta.value = ""; try { await engine.send(r.cid, text); } catch (err) { ta.value = text; banner.replaceChildren(h("p", { class: "banner bad" }, err.message)); } ta.focus(); } } }, ta, send);
  ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); form.requestSubmit(); } });
  const menu = h("button", { class: "icon", "aria-label": "Conversation details", on: { click: () => { info.hidden = !info.hidden; if (!info.hidden) details(); } } }, "⋯");
  const el = h("div", { class: "stack", style: null }, bar("Other participant", { back: true, sub: "", actions: [menu] }), h("main", {}, banner, info, msgs, form));
  info.hidden = true;
  const details = async () => {
    const c = engine.convs.get(r.cid), code = await engine.safety(c);
    info.replaceChildren(h("div", { class: "card stack" },
      code ? h("p", { class: "small" }, "Safety code: ", h("code", { class: "k", id: "safety" }, code), h("br"), "If you want to be sure nobody else joined your link, compare this code with the other person by voice or in person. It is the same on both sides.") : null,
      h("p", { class: "small muted" }, "Messages are stored only on this device. Clearing this site's data removes them, together with your identity here."),
      h("div", { class: "row" }, c.state === "open" ? h("button", { id: "end", on: { click: async () => { if (confirm("End this conversation? The other participant is told if they are connected, and nobody can send messages in it afterwards.")) { await engine.end(r.cid); update(); } } } }, "End conversation") : null,
        h("button", { class: "danger", id: "delete", on: { click: async () => { if (confirm("Delete this conversation from this device? Its messages are removed here (not on the other participant's device).")) { await engine.deleteConversation(r.cid); go({ view: "home" }); } } } }, "Delete from this device"))));
  };
  let shown = -1, stick = true;
  msgs.addEventListener("scroll", () => { stick = msgs.scrollTop + msgs.clientHeight >= msgs.scrollHeight - 40; });
  const update = () => {
    const c = engine.convs.get(r.cid); if (!c) return go({ view: "home" });
    const st = engine.status(c);
    el.querySelector("#sub").textContent = st.text;
    const open = c.state === "open"; ta.disabled = send.disabled = !open;
    ta.placeholder = open ? "Message" : "This conversation has ended";
    const sig = c.msgs.map((m) => m.i + m.st).join();
    if (sig !== shown) {
      shown = sig;
      msgs.replaceChildren(...c.msgs.map((m) => h("div", { class: "msg " + m.dir, "data-state": m.st ?? "" }, m.x, h("span", { class: "meta" }, time(m.at), m.dir === "out" ? " · " + MSG_STATE[m.st] : ""))));
      if (stick) msgs.scrollTop = msgs.scrollHeight;
    }
    if (c.unread) engine.markRead(c.cid);
    const pend = engine.pending(c);
    banner.replaceChildren(pend && st.kind !== "connected" && open ? h("p", { class: "banner" }, `${pend} message${pend > 1 ? "s" : ""} will be sent when the connection is back. If the other participant is offline for long, they will not arrive.`) : "");
  };
  const stop = engine.subscribe(update);
  queueMicrotask(() => ta.focus());
  return { el, update, stop };
}

// ---- Settings
function settings() {
  const tech = h("div", { class: "card stack", hidden: true }), stun = h("input", { type: "checkbox", id: "stun", checked: engine.settings.useStun !== false, on: { change: async (e) => { await engine.setStun(e.target.checked); note.textContent = "Takes effect the next time you open the chat."; } } }), note = h("p", { class: "small muted" });
  const showTech = async () => {
    const v = engine.app.view();
    tech.replaceChildren(h("p", { class: "small" }, "Technical details (for troubleshooting)."), h("p", { class: "small" }, "Your Peer ID: ", h("code", { class: "k" }, v.id)), h("p", { class: "small" }, "Fingerprint: ", h("code", { class: "k" }, v.fingerprint)),
      h("p", { class: "small" }, "Connection service: ", engine.service()), h("pre", { class: "small", id: "diag" }, JSON.stringify({ chat: engine.counts, network: v.diagnostics.rejected, signaling: v.diagnostics.signaling }, (k, x) => typeof x === "bigint" ? String(x) : x, 1)),
      h("p", { class: "small" }, h("a", { href: "../" }, "Open the technical peer console")));
  };
  const el = h("div", { class: "stack" }, bar("Settings", { back: true }), h("main", {},
    h("div", { class: "card stack" }, h("b", {}, "Privacy"),
      h("p", { class: "small" }, "Messages travel directly between the two devices over an encrypted WebRTC connection. There is no chat server that stores or relays them, and no account."),
      h("p", { class: "small" }, "A small connection service helps two devices find each other the first time. It sees that two anonymous identities connected, not what they say. The other participant can see your network address, as in any direct connection; this chat does not hide it."),
      h("p", { class: "small" }, "Your identity on this device is a random key made here. It is not linked to a name, an email or a phone number, and it cannot be recovered or moved to another device. Clearing this site's data (or the button below) removes it, together with every conversation.")),
    h("label", { class: "row card" }, stun, h("span", { class: "small" }, "Use a public STUN server to find my connection address (needed for most connections between different networks; the provider learns that a connection is being attempted).")), note,
    h("button", { id: "tech", on: { click: () => { tech.hidden = !tech.hidden; if (!tech.hidden) showTech(); } } }, "Technical details"), tech,
    h("button", { class: "danger", id: "erase", on: { click: async () => { if (confirm("Erase everything this chat keeps on this device: your identity and all conversations? This cannot be undone, and you will not be able to rejoin your conversations.")) { await engine.resetEverything(); location.replace(location.pathname); } } } }, "Erase all data on this device")));
  return { el };
}

// ---- start
async function main() {
  const base = location.origin + location.pathname;
  let config = { bootstraps: [] };
  try { const r = await fetch("config.json", { cache: "no-store" }); if (r.ok) config = await r.json(); } catch { /* no configuration: the Home screen says so */ }
  const hash = location.hash;
  engine = await ChatEngine.start({ config, base });
  if (engine.state === "locked") return $app.replaceChildren(h("main", {}, h("p", { class: "center" }, "This chat is open in another tab. Close that tab, or use it there.")));
  if (engine.state === "unavailable") return $app.replaceChildren(h("main", {}, h("p", { class: "banner bad" }, "This browser can't run the chat: " + engine.why + ".")));
  if (engine.state === "damaged") return $app.replaceChildren(h("main", {}, h("p", { class: "banner bad" }, "The identity stored on this device can't be read. Nothing has been replaced or deleted, so your conversations are untouched."), h("p", { class: "small muted" }, engine.why),
    h("button", { class: "danger", id: "erase", on: { click: async () => { if (confirm("Erase the stored identity and all conversations on this device and start over? This cannot be undone.")) { const { indexedDB: idb } = window; for (const n of ["p2p-chat-net", "p2p-chat-app"]) await new Promise((ok) => { const q = idb.deleteDatabase(n); q.onsuccess = q.onerror = q.onblocked = () => ok(); }); location.replace(location.pathname); } } } }, "Erase and start over")));
  if (/^#j=/.test(hash) && engine.service() === "none") {
    go({ view: "home" });
    $app.querySelector("main")?.prepend(h("p", { class: "banner bad", id: "join-error" }, "This link can't be opened yet: this site has no connection service configured, so conversations cannot start. Nothing was joined. Keep the link and try again later."));
    return;
  }
  if (/^#j=/.test(hash)) {
    go({ view: "join" });
    try { const c = await engine.join(hash); history.replaceState(null, "", location.pathname + location.search); return go({ view: "conv", cid: c.cid }); }
    catch (e) {
      history.replaceState(null, "", location.pathname + location.search);
      go({ view: "home" });
      $app.querySelector("main")?.prepend(h("p", { class: "banner bad", id: "join-error" }, e instanceof LinkError ? `This link can't be used: ${e.message}.` : `Couldn't join: ${e.message ?? e}.`));
      return;
    }
  }
  go({ view: "home" });
}
main();
