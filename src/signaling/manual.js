// Manual (copy/paste) signaling: the SAME exchange as TCP/WSS/RTC-carried signaling, with a person as the courier. Nothing is weakened:
//   1. the CALLEE issues a challenge (32 random bytes, single use, expires)     "p2p-challenge:<base64url>"
//   2. the CALLER pastes it and makes a signed OFFER whose `ref` is that challenge (the smaller ID calls: no glare, no negotiation)
//   3. the CALLEE pastes the offer: the SAME admission decisions as every other carrier (LinkManager.accept) run, and a signed ANSWER comes out
//   4. the CALLER pastes the answer: RtcNode.finish checks signature, nonce, DTLS fingerprint binding and the approved key
// The courier (you, a chat, a QR code) holds no key and decides nothing. A replayed or stale offer is refused because its challenge was used or expired.
import { b64urlEncode, b64urlDecode, b64encode, eq } from "../protocol/bytes.js";
import { decodeSignal } from "../protocol/wire.js";
import { initiator } from "../peer/linkmanager.js";
import { SignalingError } from "../rtc/node.js";

export const CHALLENGE_PREFIX = "p2p-challenge:", CHALLENGE_LEN = 32;

export class ManualSignaling {
  constructor(lm, { lifetimeS = 300, max = 8 } = {}) { this.lm = lm; this.node = lm.node; this.lifetime = lifetimeS; this.max = max; this.issued = []; this.used = 0; }
  _purge() { const now = this.node._clock(); this.issued = this.issued.filter((c) => c.expires > now); }
  issueChallenge() {
    this._purge();
    if (this.issued.length >= this.max) this.issued.shift();                                  // bounded: the oldest unused challenge is forgotten
    const bytes = crypto.getRandomValues(new Uint8Array(CHALLENGE_LEN));
    this.issued.push({ bytes, expires: this.node._clock() + this.lifetime });
    return CHALLENGE_PREFIX + b64urlEncode(bytes);
  }
  static parseChallenge(text) {
    const t = String(text).trim();
    if (!t.startsWith(CHALLENGE_PREFIX)) throw new SignalingError("not a challenge");
    const b = b64urlDecode(t.slice(CHALLENGE_PREFIX.length));
    if (b.length !== CHALLENGE_LEN) throw new SignalingError("bad challenge");
    return b;
  }
  // caller side. Refuses when I am not the caller: reporting "unavailable" is better than a session that violates the rule.
  async makeOffer(peer, challengeText) {
    if (!initiator(this.node.id, peer)) throw new SignalingError(`caller rule: ${peer} calls ${this.node.id}; paste the challenge on the other side instead`);
    if (!this.lm.authorized().has(peer)) throw new SignalingError("no longer authorized: no policy of mine needs a session with this peer");
    return this.node.makeOffer(peer, ManualSignaling.parseChallenge(challengeText));
  }
  // callee side: any offer must answer one of MY outstanding challenges, once
  async answer(offerText) {
    this._purge();
    let s; try { s = decodeSignal(offerText.trim()); } catch { throw new SignalingError("malformed"); }
    const i = this.issued.findIndex((c) => eq(c.bytes, s.ref));
    if (i < 0) throw new SignalingError("stale: no such challenge (used, expired or never issued)");
    const [c] = this.issued.splice(i, 1);                                                      // single use, consumed BEFORE anything is decided
    this.used++;
    try { return b64encode(await this.lm.accept(offerText.trim(), c.bytes)); }
    catch (e) { throw new SignalingError(`refused: ${e.reason ?? e.message}`); }
  }
  finish(answerText) { return this.node.finish(answerText.trim()); }
}
