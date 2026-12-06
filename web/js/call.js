// 1:1 audio and video calls (PROTOCOL.md 13).
//
// Signalling rides in ordinary ratchet-encrypted envelopes as content type
// 0x03, so the relay sees only that the two of you exchanged some messages.
// Media goes through TURN only (T-14) and every frame is SFrame-encrypted
// under keys derived from call secrets that were themselves sent inside the
// ratchet (T-15). If either guarantee is unavailable, there is no call: no
// fallback to direct connections and no fallback to unencrypted frames.

import { newCallId, newCallSecret, sframeKey } from '../pkg/ephemera_web.js';

const RING_MS = 45_000;
const enc = new TextEncoder();
const dec = new TextDecoder();
const $ = (id) => document.getElementById(id);

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s) => Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
const b64 = (b) => btoa(String.fromCharCode(...b));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** True if this browser can apply SFrame to WebRTC media at all. */
export function e2eeSupported() {
  return 'RTCRtpScriptTransform' in window
    || ('RTCRtpSender' in window && 'createEncodedStreams' in RTCRtpSender.prototype);
}

function isRelayCandidate(c) {
  return typeof c?.candidate === 'string' && / typ relay( |$)/.test(c.candidate);
}

export class Calls {
  constructor({ app, sendContent, T, addSystem }) {
    this.app = app;
    this.sendContent = sendContent;
    this.T = T;
    this.addSystem = addSystem;
    this.call = null;
    this.outbox = Promise.resolve();
    $('btn-hangup').onclick = () => this.hangup('ended');
    $('btn-accept').onclick = () => this.accept();
  }

  // ------------------------------------------------------------- signalling

  signal(peer, msg) {
    // One at a time, in order: an ICE candidate must not overtake its offer.
    this.outbox = this.outbox
      .then(() => this.sendContent(peer, this.T.CALL, 0, 0, enc.encode(JSON.stringify(msg))))
      .catch((e) => console.warn('call signal failed', e));
    return this.outbox;
  }

  onSignal(from, body) {
    let m;
    try { m = JSON.parse(dec.decode(body)); } catch { return; }
    const c = this.call;
    if (m.t === 'offer') return this.#incoming(from, m);
    if (!c || c.peer !== from || c.id !== m.call) return; // stale or foreign
    if (m.t === 'answer' && c.role === 'caller' && !c.answered) return this.#answered(m);
    if (m.t === 'ice') return this.#remoteCandidate(m.c);
    if (m.t === 'end') return this.#finish(m.reason === 'busy' ? `${from} is busy.` : m.reason === 'declined' ? `${from} declined.` : 'Call ended.');
  }

  // ------------------------------------------------------------------ setup

  async #iceServers() {
    try {
      const t = await this.app.relay.get('/v1/turn');
      return [{ urls: t.urls, username: t.username, credential: t.credential }];
    } catch {
      return null;
    }
  }

  async #prepare(peer, role, id, video) {
    if (!e2eeSupported()) {
      throw new Error('This browser cannot encrypt call media end to end, so calls are disabled here.');
    }
    const iceServers = await this.#iceServers();
    if (!iceServers) {
      throw new Error('This relay has no TURN server, so calls are unavailable. A direct connection would reveal both IP addresses.');
    }
    const legacy = !('RTCRtpScriptTransform' in window);
    const pc = new RTCPeerConnection({
      iceServers,
      iceTransportPolicy: 'relay', // T-14: never offer host or reflexive addresses
      bundlePolicy: 'max-bundle',
      rtcpMuxPolicy: 'require',
      ...(legacy ? { encodedInsertableStreams: true } : {}),
    });
    const worker = new Worker('/js/sframe-worker.js', { type: 'module' });
    const secret = newCallSecret();
    const c = {
      peer, role, id, video, pc, worker, legacy, secret,
      pending: [], answered: false, started: null, stream: null, attached: new WeakSet(),
    };
    this.call = c;

    // Our sending keys, from our own secret.
    const callee = role === 'callee';
    const keys = {};
    for (const kind of ['audio', 'video']) {
      const k = sframeKey(secret, unhex(id), callee, kind === 'video');
      keys[kind] = { kid: k.kid, material: k.material() };
      k.free();
    }
    worker.postMessage({ type: 'send-keys', keys }, Object.values(keys).map((k) => k.material.buffer));

    pc.onicecandidate = (e) => {
      if (e.candidate && isRelayCandidate(e.candidate)) {
        this.signal(peer, { t: 'ice', call: id, c: e.candidate.toJSON() });
      }
    };
    pc.ontrack = (e) => {
      this.#transform(e.receiver, 'recv', e.track.kind);
      const remote = $('remote-video');
      if (remote.srcObject !== e.streams[0]) remote.srcObject = e.streams[0];
    };
    pc.onconnectionstatechange = () => {
      const s = pc.connectionState;
      if (s === 'connected') {
        c.started ??= performance.now();
        $('call-status').textContent = `In call with ${peer}`;
        this.#describeProtection();
      } else if (s === 'failed') {
        this.hangup('failed');
      }
    };

    c.stream = await navigator.mediaDevices.getUserMedia({ audio: true, video });
    $('local-video').srcObject = c.stream;
    return c;
  }

  #transform(endpoint, dir, kind) {
    const c = this.call;
    if (c.attached.has(endpoint)) return;
    c.attached.add(endpoint);
    if (!c.legacy) {
      endpoint.transform = new RTCRtpScriptTransform(c.worker, { dir, kind });
    } else {
      const { readable, writable } = endpoint.createEncodedStreams();
      c.worker.postMessage({ type: 'stream', readable, writable, options: { dir, kind } }, [readable, writable]);
    }
  }

  #addTracks() {
    const c = this.call;
    for (const track of c.stream.getTracks()) {
      const sender = c.pc.addTrack(track, c.stream);
      this.#transform(sender, 'send', track.kind);
      // Attach the receive side now, before any media can arrive. Waiting
      // for ontrack is too late on the caller's side in Chrome.
      const t = c.pc.getTransceivers().find((x) => x.sender === sender);
      if (t) this.#transform(t.receiver, 'recv', track.kind);
    }
    // VP8 only: the worker knows how many VP8 header bytes the RTP layer
    // needs in clear (PROTOCOL.md 13.4). Other codecs would get it wrong.
    if (c.video && RTCRtpReceiver.getCapabilities) {
      const codecs = RTCRtpReceiver.getCapabilities('video').codecs
        .filter((x) => /^video\/(VP8|rtx)$/i.test(x.mimeType));
      for (const t of c.pc.getTransceivers()) {
        if (t.sender.track?.kind === 'video' || t.receiver.track?.kind === 'video') {
          try { t.setCodecPreferences(codecs); } catch { /* best effort */ }
        }
      }
    }
  }

  #peerKeys(peerSecret) {
    const c = this.call;
    const peerIsCallee = c.role === 'caller';
    const keys = [];
    for (const video of [false, true]) {
      const k = sframeKey(peerSecret, unhex(c.id), peerIsCallee, video);
      keys.push({ kid: k.kid, material: k.material() });
      k.free();
    }
    peerSecret.fill(0);
    c.worker.postMessage({ type: 'recv-keys', keys }, keys.map((k) => k.material.buffer));
  }

  async #remoteCandidate(cand) {
    const c = this.call;
    if (!isRelayCandidate(cand)) return; // T-14: refuse anything that is not TURN
    if (!c.pc?.remoteDescription) {
      c.pending.push(cand); // still ringing, or offer not applied yet
      return;
    }
    try { await c.pc.addIceCandidate(cand); } catch { /* stale */ }
  }

  async #flushCandidates() {
    const c = this.call;
    for (const cand of c.pending.splice(0)) {
      try { await c.pc.addIceCandidate(cand); } catch { /* stale */ }
    }
  }

  // --------------------------------------------------------------- outgoing

  async start(peer) {
    if (this.call) return;
    const status = JSON.parse(this.app.client.peerStatus(peer));
    if (status.identity_changed) return;
    this.#show(`Calling ${peer}…`, false);
    try {
      const id = hex(newCallId());
      const c = await this.#prepare(peer, 'caller', id, true);
      this.#addTracks();
      const offer = await c.pc.createOffer();
      await c.pc.setLocalDescription(offer);
      await this.signal(peer, {
        t: 'offer', call: id, sdp: offer.sdp, video: true, secret: b64(c.secret),
      });
      c.ring = setTimeout(() => this.hangup('no_answer'), RING_MS);
    } catch (e) {
      this.#finish(e.message || 'Could not start the call.');
    }
  }

  async #answered(m) {
    const c = this.call;
    c.answered = true;
    clearTimeout(c.ring);
    this.#peerKeys(unb64(m.secret));
    await c.pc.setRemoteDescription({ type: 'answer', sdp: m.sdp });
    await this.#flushCandidates();
    $('call-status').textContent = `Connecting to ${c.peer}…`;
  }

  // --------------------------------------------------------------- incoming

  #incoming(from, m) {
    if (this.call) {
      if (this.call.id !== m.call) this.signal(from, { t: 'end', call: m.call, reason: 'busy' });
      return;
    }
    this.offer = { from, ...m };
    this.call = { peer: from, id: m.call, role: 'callee', ringing: true, pending: [] };
    this.#show(`${from} is calling…`, true);
    this.call.ring = setTimeout(() => this.hangup('no_answer'), RING_MS);
  }

  async accept() {
    const o = this.offer;
    if (!o || !this.call?.ringing) return;
    clearTimeout(this.call.ring);
    const early = this.call.pending;
    $('btn-accept').hidden = true;
    $('call-status').textContent = `Connecting to ${o.from}…`;
    try {
      const c = await this.#prepare(o.from, 'callee', o.call, o.video);
      c.pending.push(...early);
      this.#peerKeys(unb64(o.secret));
      await c.pc.setRemoteDescription({ type: 'offer', sdp: o.sdp });
      this.#addTracks();
      const answer = await c.pc.createAnswer();
      await c.pc.setLocalDescription(answer);
      await this.signal(o.from, { t: 'answer', call: o.call, sdp: answer.sdp, secret: b64(c.secret) });
      await this.#flushCandidates();
    } catch (e) {
      this.signal(o.from, { t: 'end', call: o.call, reason: 'failed' });
      this.#finish(e.message || 'Could not answer the call.');
    }
    this.offer = null;
  }

  // ------------------------------------------------------------------- end

  hangup(reason) {
    const c = this.call;
    if (!c) return;
    const declined = c.ringing && c.role === 'callee' && reason === 'ended';
    this.signal(c.peer, { t: 'end', call: c.id, reason: declined ? 'declined' : reason });
    this.#finish(reason === 'no_answer' ? 'No answer.' : 'Call ended.');
  }

  #finish(note) {
    const c = this.call;
    this.call = null;
    this.offer = null;
    if (!c) return;
    clearTimeout(c.ring);
    c.stream?.getTracks().forEach((t) => t.stop());
    c.pc?.close();
    c.worker?.terminate(); // drops every SFrame key
    c.secret?.fill(0);
    $('remote-video').srcObject = null;
    $('local-video').srcObject = null;
    $('call-overlay').hidden = true;
    const secs = c.started ? Math.round((performance.now() - c.started) / 1000) : 0;
    const length = secs ? ` (${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, '0')})` : '';
    this.addSystem(c.peer, `${note}${length}`);
  }

  // --------------------------------------------------------------------- UI

  #show(text, incoming) {
    $('call-overlay').hidden = false;
    $('call-status').textContent = text;
    $('btn-accept').hidden = !incoming;
    $('hangup-label').textContent = incoming ? 'Decline' : 'Hang up';
    $('call-e2ee').textContent = '';
  }

  async #describeProtection() {
    $('hangup-label').textContent = 'Hang up';
    const status = JSON.parse(this.app.client.peerStatus(this.call.peer));
    $('call-e2ee').textContent = 'Audio and video are encrypted end to end (SFrame) and go through a relay, so neither of you sees the other\'s IP address.'
      + (status.verified ? '' : ' Compare safety numbers to rule out an impostor.');
  }

  /** Frame counters and the selected candidate pair, for tests and devtools. */
  async stats() {
    const c = this.call;
    if (!c?.worker) return null;
    const frames = await new Promise((resolve) => {
      const id = Math.random();
      const on = (e) => {
        if (e.data.type === 'stats' && e.data.id === id) {
          c.worker.removeEventListener('message', on);
          resolve(e.data.stats);
        }
      };
      c.worker.addEventListener('message', on);
      c.worker.postMessage({ type: 'stats', id });
    });
    let localType = null;
    let remoteType = null;
    let relayProtocol = null;
    const report = await c.pc.getStats();
    report.forEach((s) => {
      if (s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded') {
        const local = report.get(s.localCandidateId);
        localType = local?.candidateType;
        relayProtocol = local?.relayProtocol ?? null; // udp, tcp or tls to TURN
        remoteType = report.get(s.remoteCandidateId)?.candidateType;
      }
    });
    return { frames, localType, remoteType, relayProtocol, state: c.pc.connectionState };
  }
}
