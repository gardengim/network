// The relationship protocol of PROTOCOL.md sections 2-11 (messaging.py). Local state only: a Peer reads other peers' messages, never their state.
// `send(msg)` hands a SIGNED message to a transport (it may be lost); `keys.get(id)` is the approved public key of that peer or undefined.
// Everything is async because Ed25519 in Web Crypto is. The owner runs the methods of one Peer one at a time (see Mailbox), so inside one
// call the order "change state, then send" is exactly the order of the Python code.
import { encodeMsg, decodeMsg, msgSigned, KINDS } from "../protocol/wire.js";
import { verify } from "../crypto/ed25519.js";
import { cmpId } from "../protocol/bytes.js";

export const [PROPOSE, ACCEPT, REJECT, DISCONNECT, ACK, HELLO] = KINDS;
export const IDLE = "idle", OUTGOING = "outgoing", INCOMING = "incoming", LINKED = "linked";

export async function signMsg(m, identity) { return { ...m, sig: await identity.sign(msgSigned(m)) }; }
export async function authentic(m, publicRaw) { return verify(publicRaw, m.sig, msgSigned(m)); }

// A queue that runs async tasks strictly one after another, whatever order they were posted in and whether or not an earlier one failed.
export class Mailbox {
  constructor(onError = (e) => console.error(e)) { this.tail = Promise.resolve(); this.onError = onError; this.pending = 0; }
  // post(fn): the caller gets fn's result or error. post(fn, true): nobody awaits it (a received frame, a tick): a failure is REPORTED to onError.
  post(fn, report = false) {
    this.pending++;
    const run = this.tail.then(fn, fn);
    this.tail = run.then(() => { this.pending--; }, (e) => { this.pending--; if (report) this.onError(e); });
    return report ? run.catch(() => {}) : run;
  }
  idle() { return this.tail; }
}

export class Peer {
  constructor(id, send, inc, identity, keys, helloEvery = 1) {
    this.id = id; this._send = send; this.inc = BigInt(inc); this._identity = identity; this._keys = keys;
    this.helloEvery = Math.max(1, Math.trunc(helloEvery));        // opt-in pacing (Experiment 17); 1 = the HELLO probe on every tick
    this._ticks = 0;
    this.rel = new Map();           // remote id -> [epoch (BigInt), status]
    this.rinc = new Map();          // remote id -> highest incarnation seen from it (BigInt)
    this.closing = new Map();       // "remote\0epoch" -> [remote, epoch]: DISCONNECTs sent and not yet ACKed
    this.anomalies = [];            // authentic messages no correct run can produce
    this.unauthenticated = 0;       // messages dropped for a bad/missing signature
  }

  forget(y) {                       // y is a stranger again (the key that authenticated it is gone)
    this.rel.delete(y); this.rinc.delete(y);
    for (const [k, [r]] of [...this.closing]) if (r === y) this.closing.delete(k);
  }

  view(y) { return this.rel.get(y) ?? [0n, IDLE]; }
  _with(status) { return new Set([...this.rel].filter(([, [, s]]) => s === status).map(([y]) => y)); }
  get links() { return this._with(LINKED); }
  get outgoing() { return this._with(OUTGOING); }
  get incoming() { return this._with(INCOMING); }
  _set(y, epoch, status) { this.rel.set(y, [epoch, status]); }

  async _tell(kind, y, epoch = 0n) {
    const m = await signMsg({ kind, src: this.id, dst: y, epoch, srcInc: this.inc, dstInc: this.rinc.get(y) ?? 0n }, this._identity);
    await this._send(m);
  }

  async _offer(y) { await (this.rinc.has(y) ? this._tell(PROPOSE, y, this.view(y)[0]) : this._tell(HELLO, y)); }

  // ---- user operations (return true if they changed state)
  async hello(y) { await this._tell(HELLO, y); }

  async propose(y) {
    const [epoch, status] = this.view(y);
    if (y === this.id || status === LINKED || status === OUTGOING) return false;
    if (status === INCOMING) return this.accept(y);
    this._set(y, epoch + 1n, OUTGOING);
    await this._offer(y);
    return true;
  }

  async accept(y) {
    const [epoch, status] = this.view(y);
    if (status !== INCOMING) return false;
    this._set(y, epoch, LINKED);
    await this._tell(ACCEPT, y, epoch);
    return true;
  }

  async reject(y) {
    const [epoch, status] = this.view(y);
    if (status !== INCOMING) return false;
    this._set(y, epoch, IDLE);
    await this._tell(REJECT, y, epoch);
    return true;
  }

  async disconnect(y) {
    const [epoch, status] = this.view(y);
    if (status !== LINKED) return false;
    await this._close(y, epoch);
    return true;
  }

  async cancel(y) {                 // withdraw my outstanding proposal
    const [epoch, status] = this.view(y);
    if (status !== OUTGOING) return false;
    if (this.rinc.has(y)) await this._close(y, epoch);
    else this._set(y, epoch - 1n, IDLE);           // the PROPOSE never left: un-use the epoch
    return true;
  }

  async _close(y, epoch) {
    this._set(y, epoch, IDLE);
    this.closing.set(`${y}\0${epoch}`, [y, epoch]);
    await this._tell(DISCONNECT, y, epoch);
  }

  // Retry everything unanswered; probe links and pending invitations so that a restarted peer (or a replay from a dead life) is noticed.
  async tick(quiet = null) {
    this._ticks++;
    const slow = this.helloEvery <= 1 || quiet === null || this._ticks % this.helloEvery === 0;
    for (const y of [...this.rel.keys()].sort(cmpId)) {
      const [, status] = this.rel.get(y);
      if (status === OUTGOING) await this._offer(y);
      else if (status === INCOMING || (status === LINKED && (slow || !quiet(y)))) await this._tell(HELLO, y);
    }
    const pending = [...this.closing.values()].sort(([a, e], [b, f]) => cmpId(a, b) || (e < f ? -1 : e > f ? 1 : 0));
    for (const [y, epoch] of pending) await this._tell(DISCONNECT, y, epoch);
  }

  _observe(y, inc) {                // false if the message is from a dead life of y; may need to re-propose (returned as a task)
    const old = this.rinc.get(y) ?? 0n;
    if (inc < (old > 1n ? old : 1n)) return { ok: false };
    let after = null;
    if (inc > old) {                // y restarted (or first contact): the old session is void
      this.rinc.set(y, inc);
      for (const [k, [r]] of [...this.closing]) if (r === y) this.closing.delete(k);
      if (this.view(y)[1] === OUTGOING) { this._set(y, 1n, OUTGOING); after = () => this._tell(PROPOSE, y, 1n); }
      else this.rel.delete(y);
    }
    return { ok: true, after };
  }

  async receive(m) {
    const y = m.src;
    if (m.dst !== this.id || y === this.id) return;
    const key = this._keys.get(y);
    if (!key || !(await authentic(m, key))) { this.unauthenticated++; return; }
    const o = this._observe(y, m.srcInc);
    if (!o.ok) return;
    if (o.after) await o.after();
    if (m.dstInc !== this.inc) { await this._tell(HELLO, y); return; }   // meant for an earlier life of mine: tell them who I am now
    const e = m.epoch;
    const [mine, status] = this.view(y);
    switch (m.kind) {
      case PROPOSE:
        if (e < mine || (e === mine && status === IDLE)) await this._tell(REJECT, y, e);       // stale, or already answered
        else if (e === mine) {
          if (status === LINKED) await this._tell(ACCEPT, y, e);                               // my ACCEPT was lost
          else if (status === OUTGOING) this._set(y, e, LINKED);                               // crossed: both proposed
        } else if (e === mine + 1n) this._set(y, e, INCOMING);                                 // the next epoch supersedes older state
        break;                                                                                  // e > mine + 1: a gap; the sender's retried DISCONNECTs close it
      case ACCEPT:
        if (e === mine && status === OUTGOING) this._set(y, e, LINKED);
        else if (e > mine) this.anomalies.push(m);
        break;
      case REJECT:
        if (e === mine && status === OUTGOING) this._set(y, e, IDLE);
        else if (e > mine) this.anomalies.push(m);
        break;
      case DISCONNECT:
        if (e <= mine + 1n) {
          await this._tell(ACK, y, e);
          if (e === mine + 1n || (e === mine && status !== IDLE)) this._set(y, e, IDLE);       // e == mine+1: cancelled before I saw it
        }
        break;
      case ACK:
        this.closing.delete(`${y}\0${e}`);
        break;
    }
  }
}
