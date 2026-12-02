// The browser's signaling carrier over WebSocket (the client side of wssignal.py): the SAME exchange as TCP signaling (netsignal.py), one request per
// connection. challenge (32 bytes) -> signed offer bytes -> 0x00|answer bytes, or 0x01 (refused, no reason). The URL is a signaling LOCATOR chosen by the
// operator; it is not a Contact endpoint, says nothing about identity, and a wrong or hostile server can only fail the call: the answer is a signed
// record that RtcNode.finish checks against the key I approved for that peer.
import { b64decodeValidate, concat, u16 } from "../protocol/bytes.js";
import { ENROLL } from "../protocol/wire.js";
import { SignalingError } from "../rtc/node.js";

export const SUBPROTOCOL = "p2p-signal.v1", MAX_SIGNAL = 16384, CHALLENGE = 32;

// -> async (locator {url}, offerCb(challenge) -> text, timeoutMs) -> the signed answer's bytes. `locator.enroll` (optional, raw bytes of MY invitation): Experiment 19, sent in front
// of the offer as ENROLL | u16 n | invitation | offer; a door that has not turned open admission on refuses it like any other call, with no reason.
export const wssCarrier = ({ WebSocketImpl = globalThis.WebSocket } = {}) => (locator, offerCb, timeoutMs) => new Promise((resolve, reject) => {
  let ws, done = false, stage = "challenge";
  const fail = (m) => { if (!done) { done = true; clearTimeout(timer); try { ws?.close(); } catch { /* closing anyway */ } reject(new SignalingError(m)); } };
  const timer = setTimeout(() => fail("timeout"), timeoutMs);
  try { ws = new WebSocketImpl(locator.url, SUBPROTOCOL); } catch { return fail("signaling failed: bad url"); }
  ws.binaryType = "arraybuffer";
  ws.onerror = () => fail("signaling failed: connection");
  ws.onclose = () => fail("signaling failed: closed");
  ws.onmessage = async (ev) => {
    if (done) return;
    if (!(ev.data instanceof ArrayBuffer) || ev.data.byteLength > MAX_SIGNAL) return fail("signaling failed: bad message");
    const data = new Uint8Array(ev.data);
    try {
      if (stage === "challenge") {
        if (data.length !== CHALLENGE) return fail("bad challenge");
        stage = "answer";
        const offer = b64decodeValidate(await offerCb(data));
        ws.send(locator.enroll ? concat(Uint8Array.of(ENROLL), u16(locator.enroll.length), locator.enroll, offer) : offer);
      } else if (data[0] === 0 && data.length > 1) {
        done = true; clearTimeout(timer); ws.close(); resolve(data.slice(1));
      } else fail("refused");
    } catch (e) { fail(String(e?.message ?? e)); }
  };
});
