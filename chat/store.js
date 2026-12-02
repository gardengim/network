// The chat's OWN local storage (IndexedDB "p2p-chat-app"): conversations, their messages, and the open link tickets. It is separate from the network state (identity, trust,
// policies live in the network profile "p2p-chat-net"), so clearing or inspecting one never touches the other by accident. Nothing here leaves the browser.
export const APP_DB = "p2p-chat-app", NET_DB = "p2p-chat-net";
const STORES = ["conversations", "tickets", "settings"];
const MAX_MSGS = 1000, MAX_SEEN = 500;

export class ChatStore {
  static async open(name = APP_DB) {
    const db = await new Promise((ok, no) => {
      const r = indexedDB.open(name, 1);
      r.onupgradeneeded = () => { for (const s of STORES) r.result.createObjectStore(s); };
      r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); r.onblocked = () => no(new Error("storage blocked"));
    });
    return new ChatStore(db, name);
  }
  constructor(db, name) { this.db = db; this.name = name; }
  _tx(store, mode, fn) { return new Promise((ok, no) => { const t = this.db.transaction(store, mode); const r = fn(t.objectStore(store)); t.oncomplete = () => ok(r?.result); t.onerror = t.onabort = () => no(t.error); }); }
  get(store, key) { return this._tx(store, "readonly", (s) => s.get(key)); }
  put(store, key, value) { return this._tx(store, "readwrite", (s) => s.put(value, key)); }
  del(store, key) { return this._tx(store, "readwrite", (s) => s.delete(key)); }
  all(store) { return this._tx(store, "readonly", (s) => s.getAll()); }
  async clear() { for (const s of STORES) await this._tx(s, "readwrite", (x) => x.clear()); }
  close() { this.db.close(); }
}
export const bounded = (conv) => {                       // a conversation never grows without bound: the oldest messages and remembered ids go first
  if (conv.msgs.length > MAX_MSGS) conv.msgs.splice(0, conv.msgs.length - MAX_MSGS);
  if (conv.seen.length > MAX_SEEN) conv.seen.splice(0, conv.seen.length - MAX_SEEN);
  return conv;
};
