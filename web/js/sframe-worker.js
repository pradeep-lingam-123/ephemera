// Encoded-transform worker: SFrame on every outgoing and incoming media frame.
//
// Keys arrive from the main thread as raw bytes, are imported as
// non-extractable WebCrypto keys and the bytes wiped. Frames that fail
// authentication, carry an unknown KID or replay a counter are dropped,
// never passed to the decoder (T-15).
//
// VP8 needs its payload header readable by the RTP depacketizer to find key
// frames, so the first 10 bytes of a key frame and 3 of a delta frame stay in
// clear, ahead of the SFrame header, and are bound in as SFrame metadata:
// readable by TURN, but any change to them fails the tag (PROTOCOL.md 13.4).

import { importKey, seal, open, ReplayWindow } from './sframe.js';

const send = {}; // kind -> {kid, key, salt}
const recv = new Map(); // kid -> {key, salt}
const counters = new Map(); // kid -> next ctr
const windows = new Map(); // kid -> ReplayWindow
const stats = { encrypted: { audio: 0, video: 0 }, decrypted: { audio: 0, video: 0 }, dropped: 0 };

function clearBytes(frame, kind) {
  if (kind !== 'video') return 0;
  return frame.type === 'key' ? 10 : 3;
}

async function protect(frame, controller, kind) {
  const k = send[kind];
  if (!k) return; // no key yet: drop rather than send in clear
  const data = new Uint8Array(frame.data);
  const n = Math.min(clearBytes(frame, kind), data.length);
  const ctr = counters.get(k.kid) ?? 0;
  counters.set(k.kid, ctr + 1);
  const clear = data.slice(0, n);
  const sealed = await seal(k, k.kid, ctr, clear, data.subarray(n));
  const out = new Uint8Array(n + sealed.length);
  out.set(clear, 0);
  out.set(sealed, n);
  frame.data = out.buffer;
  stats.encrypted[kind]++;
  controller.enqueue(frame);
}

async function unprotect(frame, controller, kind) {
  const data = new Uint8Array(frame.data);
  const n = clearBytes(frame, kind);
  try {
    if (data.length < n) throw new Error('short');
    const clear = data.subarray(0, n);
    const r = await open((kid) => recv.get(kid) ?? null, data.subarray(n), clear);
    let w = windows.get(r.kid);
    if (!w) windows.set(r.kid, (w = new ReplayWindow()));
    if (!w.check(r.ctr)) throw new Error('replay');
    const out = new Uint8Array(n + r.pt.length);
    out.set(clear, 0);
    out.set(r.pt, n);
    frame.data = out.buffer;
    stats.decrypted[kind]++;
    controller.enqueue(frame);
  } catch {
    stats.dropped++;
  }
}

function pipe(readable, writable, { dir, kind }) {
  const fn = dir === 'send' ? protect : unprotect;
  readable
    .pipeThrough(new TransformStream({ transform: (f, c) => fn(f, c, kind) }))
    .pipeTo(writable)
    .catch(() => {});
}

// Standard API (RTCRtpScriptTransform).
self.onrtctransform = (e) => {
  const t = e.transformer;
  pipe(t.readable, t.writable, t.options);
};

self.onmessage = async (e) => {
  const m = e.data;
  if (m.type === 'send-keys') {
    for (const [kind, { kid, material }] of Object.entries(m.keys)) {
      send[kind] = { kid, ...(await importKey(new Uint8Array(material))) };
    }
  } else if (m.type === 'recv-keys') {
    for (const { kid, material } of Object.values(m.keys)) {
      recv.set(kid, await importKey(new Uint8Array(material)));
    }
  } else if (m.type === 'stream') {
    // Chrome's older createEncodedStreams() path.
    pipe(m.readable, m.writable, m.options);
  } else if (m.type === 'stats') {
    self.postMessage({ type: 'stats', id: m.id, stats });
  }
};
