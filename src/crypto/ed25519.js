// Ed25519 through the browser's Web Crypto API. No cryptography is implemented here and no other algorithm is ever substituted:
// if the engine lacks Ed25519, `ed25519Available()` says so and the application reports the incompatibility (see ui/app.js).
import { WireError, concat } from "../protocol/bytes.js";

const PKCS8_PREFIX = Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20);

export async function ed25519Available() {
  try {
    if (!globalThis.crypto?.subtle) return { ok: false, why: "Web Crypto (crypto.subtle) is missing: this needs a secure context (https or localhost)" };
    const k = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    const sig = await crypto.subtle.sign("Ed25519", k.privateKey, Uint8Array.of(1));
    const ok = await crypto.subtle.verify("Ed25519", k.publicKey, sig, Uint8Array.of(1));
    return ok && sig.byteLength === 64 ? { ok: true } : { ok: false, why: "Ed25519 self-test failed" };
  } catch (e) {
    return { ok: false, why: `Ed25519 is not supported by this browser engine (${e.name})` };
  }
}

// A local private key. `extractable` is false for real identities: the private key can be used to sign but never read back by script,
// and is stored in IndexedDB as a CryptoKey (structured clone), not as bytes.
export class Identity {
  constructor(privateKey, publicRaw) { this.privateKey = privateKey; this.publicKey = publicRaw; Object.freeze(this); }

  static async generate() {
    const pair = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    return new Identity(pair.privateKey, new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
  }

  // Deterministic keys, for the conformance vectors only (the seed is public in those): never used for a real identity.
  static async fromSeedForTests(seed) {
    if (seed.length !== 32) throw new WireError("seed must be 32 bytes");
    const sk = await crypto.subtle.importKey("pkcs8", concat(PKCS8_PREFIX, seed), "Ed25519", true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", sk);
    const pub = Uint8Array.from(atob(jwk.x.replace(/-/g, "+").replace(/_/g, "/") + "="), (c) => c.charCodeAt(0));
    return new Identity(sk, pub);
  }

  static fromStored(privateKey, publicRaw) { return new Identity(privateKey, publicRaw); }

  async sign(data) { return new Uint8Array(await crypto.subtle.sign("Ed25519", this.privateKey, data)); }
}

const cache = new Map();            // raw public key (hex) -> CryptoKey: importing a key is the expensive part of a verification
export async function importPublic(raw) {
  if (!(raw instanceof Uint8Array) || raw.length !== 32) throw new WireError("a public key is 32 bytes");
  const id = Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("");
  let k = cache.get(id);
  if (!k) {
    k = await crypto.subtle.importKey("raw", raw, "Ed25519", true, ["verify"]);
    if (cache.size > 256) cache.clear();
    cache.set(id, k);
  }
  return k;
}

// true only for a valid signature; never throws for bad input (a malformed key or signature is simply not authentic)
export async function verify(publicRaw, sig, data) {
  try {
    if (!sig || sig.length !== 64) return false;
    return await crypto.subtle.verify("Ed25519", await importPublic(publicRaw), sig, data);
  } catch { return false; }
}
