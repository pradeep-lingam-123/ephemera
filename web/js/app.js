// ephemera web client.
//
// Every key, ratchet and plaintext decision happens in Rust compiled to
// WebAssembly (crates/ephemera-web). This file moves bytes between the relay,
// encrypted storage and the DOM. It never builds an envelope or touches key
// material itself.

import init, {
  Client, sealAttachment, describeAttachment, openAttachment, receiptBody, parseReceipt,
} from '../pkg/ephemera_web.js';
import { Store } from './store.js';
import { Relay, RelayError } from './api.js';
import { Calls } from './call.js';
import { safeType } from './media.js';

export const T = { TEXT: 1, ATTACHMENT: 2, CALL: 3, RECEIPT: 4, CONTROL: 5 };
export const F = { ONE_VIEW: 1, EXPIRES: 2 };
const R = { DELIVERED: 1, VIEWED: 2, EXPIRED: 3 };

const $ = (id) => document.getElementById(id);
const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder();

export function b64encode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function b64decode(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const app = {
  client: null,
  store: new Store(),
  relay: null,
  /** peer -> messages. Only messages with no flags are ever persisted. */
  history: {},
  unread: {},
  current: null,
  calls: null,
};
window.ephemera = app; // handy in devtools and for the browser tests

// ------------------------------------------------------------------ storage

let saving = Promise.resolve();
function saveAccount() {
  // Serialised: every ratchet step is persisted before its envelope leaves.
  const bytes = app.client.export();
  saving = saving.then(() => app.store.put('account', bytes)).finally(() => bytes.fill(0));
  return saving;
}

function saveHistory() {
  const durable = {};
  for (const [peer, msgs] of Object.entries(app.history)) {
    // One-view and disappearing messages live in memory only (8.2, 8.3).
    durable[peer] = msgs.filter((m) => !m.flags && !m.system).map((m) => {
      const { objectUrl, ...rest } = m;
      return rest;
    });
  }
  return app.store.putJson('history', durable);
}

// --------------------------------------------------------------- relay auth

async function login() {
  const { nonce } = await app.relay.request('POST', '/v1/auth/challenge', {
    json: { username: app.client.username() }, auth: false,
  });
  const signature = app.client.signChallenge(nonce);
  const { token } = await app.relay.request('POST', '/v1/auth/verify', {
    json: { nonce, signature }, auth: false,
  });
  return token;
}

/**
 * Pin the relay's certificate key and keep a current sender certificate
 * (PROTOCOL.md 15.2, 15.3). A changed relay key is refused, and first
 * messages from new contacts cannot be checked until that is resolved.
 */
async function maintainCertificate() {
  const { key } = await app.relay.request('GET', '/v1/relay-key', { auth: false });
  try {
    app.client.pinRelayKey(key);
  } catch (e) {
    if (e.message === 'relay_key_changed') {
      $('status').textContent = 'relay key changed';
      $('status').className = 'status offline';
      $('status').title = 'The relay presented a different certificate key from the one this browser pinned. New contacts cannot be verified. Existing chats still work.';
    }
    throw e;
  }
  const now = Date.now() / 1000;
  if (app.client.needsCertificate(now)) {
    const { certificate } = await app.relay.get('/v1/certificate');
    app.client.setCertificate(certificate, now);
  }
  await saveAccount();
}

async function maintainPrekeys() {
  const publish = async () => {
    const body = app.client.pendingPublication();
    if (!body) return;
    await app.relay.post('/v1/keys/prekeys', JSON.parse(body));
    app.client.markPublished();
    await saveAccount();
  };
  await publish();
  if (app.client.rotateIfDue(Date.now() / 1000)) await publish();
  const count = await app.relay.get('/v1/keys/count');
  if (app.client.replenish(JSON.stringify(count))) await publish();
}

// ------------------------------------------------------------------ sending

const starting = new Map();
function ensureSession(peer) {
  if (app.client.hasSession(peer)) return Promise.resolve();
  // Two sends racing to a new contact must not fetch two bundles and
  // burn two of their one-time prekeys.
  if (!starting.has(peer)) {
    starting.set(peer, startSession(peer).finally(() => starting.delete(peer)));
  }
  return starting.get(peer);
}

async function startSession(peer) {
  if (app.client.needsCertificate(Date.now() / 1000)) await maintainCertificate();
  const bundle = await app.relay.get(`/v1/keys/${encodeURIComponent(peer)}`);
  const info = JSON.parse(app.client.startSession(peer, JSON.stringify(bundle)));
  await saveAccount();
  if (info.reduced_forward_secrecy) {
    // T-2: never silent.
    addSystem(peer, `${peer} had run out of single use keys, so this chat started with weaker forward secrecy for its first messages. It recovers as soon as they reply.`);
  }
}

/** Encrypt and send one Content. Returns the message id. */
export async function sendContent(peer, type, flags, ttlMs, body) {
  await ensureSession(peer);
  const out = JSON.parse(app.client.encrypt(peer, type, flags, ttlMs, body, Date.now()));
  await saveAccount(); // the chain step is durable before the envelope leaves
  await app.relay.send(peer, out.envelope);
  return out.message_id;
}

function composerFlags() {
  const ttl = Number($('opt-ttl').value);
  const oneView = $('opt-oneview').checked;
  return { flags: (oneView ? F.ONE_VIEW : 0) | (ttl ? F.EXPIRES : 0), ttl };
}

async function sendText(peer, text) {
  const { flags, ttl } = composerFlags();
  const msg = addMessage(peer, { dir: 'out', type: T.TEXT, text, flags, ttl_ms: ttl, status: 'sending' });
  try {
    msg.id = await sendContent(peer, T.TEXT, flags, ttl, utf8.encode(text));
    msg.status = 'sent';
  } catch (e) {
    msg.status = 'failed';
    reportError(peer, e);
  }
  afterChange(peer, msg);
}

async function sendAttachment(peer, bytes, mime, name) {
  const { flags, ttl } = composerFlags();
  const preview = objectUrl(bytes, mime);
  const msg = addMessage(peer, {
    dir: 'out', type: T.ATTACHMENT, flags, ttl_ms: ttl, status: 'sending',
    attachment: { mime, size: bytes.length, name }, objectUrl: preview,
  });
  try {
    const sealed = sealAttachment(bytes, mime);
    bytes.fill(0);
    const { blob_id } = await app.relay.request('POST', '/v1/blobs', {
      raw: sealed.ciphertext(),
      headers: {
        'X-Ephemera-Recipient': peer,
        'X-Ephemera-One-View': flags & F.ONE_VIEW ? '1' : '0',
      },
    });
    msg.id = await sendContent(peer, T.ATTACHMENT, flags, ttl, sealed.body(blob_id));
    sealed.free();
    msg.status = 'sent';
  } catch (e) {
    msg.status = 'failed';
    reportError(peer, e);
  }
  afterChange(peer, msg);
}

async function sendReceipt(peer, messageId, kind) {
  try {
    await sendContent(peer, T.RECEIPT, 0, 0, receiptBody(messageId, kind));
  } catch { /* receipts are best effort */ }
}

// ---------------------------------------------------------------- receiving

let inbox = Promise.resolve();
function onFrame(frame) {
  if (frame.type !== 'envelope') return;
  // One at a time: each decrypt advances a ratchet.
  inbox = inbox.then(() => receive(frame)).catch((e) => console.error(e));
}

/** Warn once for each contact the client has newly blocked. */
const warned = new Set();
function noticeIdentityChanges() {
  for (const peer of JSON.parse(app.client.peers())) {
    if (JSON.parse(app.client.peerStatus(peer)).identity_changed && !warned.has(peer)) {
      warned.add(peer);
      addSystem(peer, `${peer}'s identity key has changed. Sending is blocked until you compare safety numbers again.`);
    }
  }
  renderChats();
  if (app.current) renderConversation();
}

async function receive(frame) {
  // The relay does not say who sent this (PROTOCOL.md 15). The client works
  // it out: the session whose header key opens it, or the verified sender
  // sealed inside a first message.
  let r;
  try {
    r = JSON.parse(app.client.decrypt(frame.body));
  } catch (e) {
    app.relay.ack(frame.id); // undecryptable now means undecryptable forever
    if (e.message === 'identity_changed') noticeIdentityChanges();
    return; // replays, forgeries and strangers are dropped silently (T-5, T-7)
  }
  const from = r.from;
  await saveAccount();
  app.relay.ack(frame.id);
  const body = b64decode(r.body);

  switch (r.content_type) {
    case T.TEXT: {
      const msg = addMessage(from, {
        id: r.message_id, dir: 'in', type: T.TEXT, flags: r.flags, ttl_ms: r.ttl_ms,
        text: fromUtf8.decode(body), sent_at: r.sent_at_ms,
      });
      body.fill(0);
      afterChange(from, msg);
      if (!r.flags) sendReceipt(from, r.message_id, R.DELIVERED);
      break;
    }
    case T.ATTACHMENT: {
      const info = JSON.parse(describeAttachment(body));
      const msg = addMessage(from, {
        id: r.message_id, dir: 'in', type: T.ATTACHMENT, flags: r.flags, ttl_ms: r.ttl_ms,
        attachment: { ...info, body: r.body }, sent_at: r.sent_at_ms,
      });
      afterChange(from, msg);
      if (!r.flags) sendReceipt(from, r.message_id, R.DELIVERED);
      break;
    }
    case T.RECEIPT: {
      const { ref, kind } = JSON.parse(parseReceipt(body));
      const msg = (app.history[from] || []).find((m) => m.id === ref && m.dir === 'out');
      if (!msg) break;
      if (kind === R.VIEWED && msg.flags & F.ONE_VIEW) {
        // The recipient viewed it: delete our copy too (7.2).
        removeMessage(from, msg);
        addSystem(from, 'Your view once message was opened and deleted.');
      } else {
        msg.status = kind === R.DELIVERED ? 'delivered' : kind === R.VIEWED ? 'viewed' : msg.status;
        afterChange(from, msg);
      }
      break;
    }
    case T.CALL:
      app.calls.onSignal(from, body);
      break;
    default:
      break;
  }
}

function reportError(peer, e) {
  const code = e instanceof RelayError ? e.message : e?.message || String(e);
  const text = {
    identity_changed: 'Blocked: this contact\'s identity key changed. Compare safety numbers first.',
    not_found: 'No such user, or they have not published keys yet.',
    http_404: 'No such user, or they have not published keys yet.',
    offline: 'Not connected to the relay. Try again in a moment.',
    rate_limited: 'Too many requests for now. Wait a minute, then try again.',
    too_large: 'Too long for one message (over 32 KB). Send it as a file instead.',
  }[code] || `Could not send (${code}).`;
  addSystem(peer, text);
}

// ------------------------------------------------------------------ history

function addMessage(peer, msg) {
  msg.local = crypto.randomUUID();
  msg.at = msg.at || Date.now();
  (app.history[peer] ||= []).push(msg);
  if (peer !== app.current && msg.dir === 'in') app.unread[peer] = (app.unread[peer] || 0) + 1;
  return msg;
}

function addSystem(peer, text) {
  const msg = addMessage(peer, { system: true, text });
  afterChange(peer, msg);
}

function removeMessage(peer, msg) {
  if (msg.objectUrl) URL.revokeObjectURL(msg.objectUrl);
  app.history[peer] = (app.history[peer] || []).filter((m) => m !== msg);
  afterChange(peer);
}

function afterChange(peer) {
  saveHistory();
  renderChats();
  if (app.current === peer) renderConversation();
}

// ---------------------------------------------------------------- ephemeral

/**
 * Disappearing messages: the timer starts at local view time on the
 * monotonic clock (performance.now), never on sent_at_ms (8.2). Because they
 * are never persisted, a reload loses them, which is the required
 * fail-closed behaviour.
 */
function startTimerIfVisible(peer, msg) {
  if (!(msg.flags & F.EXPIRES) || msg.viewStart !== undefined) return;
  if (document.visibilityState !== 'visible' || app.current !== peer) return;
  msg.viewStart = performance.now();
  setTimeout(() => {
    removeMessage(peer, msg);
    if (msg.dir === 'in' && msg.id) sendReceipt(peer, msg.id, R.EXPIRED);
  }, msg.ttl_ms);
}

document.addEventListener('visibilitychange', () => {
  if (app.current) renderConversation();
});

/** View-once: fetch (atomically consumed by the relay), show, then wipe. */
async function viewOnce(peer, msg) {
  const content = $('viewer-content');
  content.replaceChildren();
  let plaintext = null;
  let url = null;
  try {
    if (msg.type === T.TEXT) {
      const p = document.createElement('p');
      p.textContent = msg.text;
      content.append(p);
    } else {
      const att = msg.attachment;
      const ct = await app.relay.get(`/v1/blobs/${att.blob_id}`);
      plaintext = openAttachment(b64decode(att.body), ct);
      url = objectUrl(plaintext, att.mime);
      content.append(mediaElement(att.mime, url, att.name));
    }
  } catch (e) {
    const p = document.createElement('p');
    p.textContent = e instanceof RelayError && e.status === 410
      ? 'Already viewed.' : 'This content could not be opened.';
    content.append(p);
  }
  $('viewer').hidden = false;
  $('btn-viewer-close').onclick = () => {
    $('viewer').hidden = true;
    content.replaceChildren();
    if (url) URL.revokeObjectURL(url);
    if (plaintext) plaintext.fill(0);
    msg.text = undefined;
    removeMessage(peer, msg);
    sendReceipt(peer, msg.id, R.VIEWED);
  };
}

// ---------------------------------------------------------------- rendering

/** A blob: URL for decrypted bytes, typed by the allow-list, never by the sender (T-30). */
function objectUrl(bytes, mime) {
  return URL.createObjectURL(new Blob([bytes], { type: safeType(mime) }));
}

function mediaElement(declared, url, name) {
  const mime = safeType(declared);
  if (mime.startsWith('image/')) {
    const img = document.createElement('img');
    img.src = url;
    img.alt = name || 'image';
    return img;
  }
  if (mime.startsWith('video/') || mime.startsWith('audio/')) {
    const el = document.createElement(mime.startsWith('video/') ? 'video' : 'audio');
    el.src = url;
    el.controls = true;
    return el;
  }
  const a = document.createElement('a');
  a.href = url;
  a.download = name || 'attachment';
  a.textContent = `Download ${name || 'attachment'}`;
  return a;
}

async function loadAttachment(msg) {
  if (msg.objectUrl || msg.loading) return;
  msg.loading = true;
  try {
    const ct = await app.relay.get(`/v1/blobs/${msg.attachment.blob_id}`);
    const pt = openAttachment(b64decode(msg.attachment.body), ct);
    msg.objectUrl = objectUrl(pt, msg.attachment.mime);
    pt.fill(0);
  } catch {
    msg.failed = true;
  }
  msg.loading = false;
  if (app.current) renderConversation();
}

function describe(msg) {
  const bits = [];
  if (msg.flags & F.ONE_VIEW) bits.push('view once');
  if (msg.flags & F.EXPIRES) bits.push(`disappears ${Math.round(msg.ttl_ms / 1000)}s after viewing`);
  return bits.join(' · ');
}

function renderMessage(peer, msg) {
  const li = document.createElement('li');
  if (msg.system) {
    li.className = 'msg system';
    li.textContent = msg.text;
    return li;
  }
  li.className = `msg ${msg.dir}`;
  const oneView = msg.flags & F.ONE_VIEW;

  if (msg.dir === 'in' && oneView) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = msg.type === T.TEXT ? 'View once: message' : `View once: ${msg.attachment.mime}`;
    b.className = 'ephemeral';
    b.onclick = () => viewOnce(peer, msg);
    li.append(b);
  } else if (msg.type === T.TEXT) {
    li.append(document.createTextNode(msg.text ?? ''));
  } else if (msg.type === T.ATTACHMENT) {
    const att = msg.attachment;
    if (msg.objectUrl) {
      li.append(mediaElement(att.mime, msg.objectUrl, att.name));
    } else if (msg.dir === 'in' && !msg.failed) {
      li.append(document.createTextNode('Decrypting attachment…'));
      loadAttachment(msg);
    } else {
      li.append(document.createTextNode(`${att.name || att.mime} (${Math.ceil(att.size / 1024)} KB)`));
    }
  }

  const meta = document.createElement('span');
  meta.className = 'meta';
  const when = new Date(msg.sent_at || msg.at).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  meta.textContent = [when, describe(msg), msg.dir === 'out' ? msg.status : ''].filter(Boolean).join(' · ');
  li.append(meta);
  if (!oneView || msg.dir === 'out') startTimerIfVisible(peer, msg);
  return li;
}

function renderChats() {
  const peers = new Set([...JSON.parse(app.client.peers()), ...Object.keys(app.history)]);
  const ul = $('chats');
  ul.replaceChildren();
  for (const peer of [...peers].sort()) {
    const li = document.createElement('li');
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = peer;
    li.dataset.peer = peer;
    if (peer === app.current) {
      li.className = 'active';
      b.setAttribute('aria-current', 'true');
    }
    if (app.unread[peer]) {
      const n = document.createElement('span');
      n.className = 'unread';
      n.textContent = app.unread[peer];
      n.setAttribute('aria-label', `${app.unread[peer]} unread`);
      b.append(n);
    }
    b.onclick = () => openChat(peer);
    li.append(b);
    ul.append(li);
  }
}

function renderConversation() {
  const peer = app.current;
  const status = JSON.parse(app.client.peerStatus(peer));
  $('peer-name').textContent = peer;
  const badge = $('peer-badge');
  badge.textContent = status.exists ? (status.verified ? 'verified' : 'not verified') : 'new';
  badge.className = `badge${status.verified ? ' verified' : ''}`;

  const banner = $('banner');
  if (status.identity_changed) {
    banner.hidden = false;
    banner.textContent = `${peer}'s identity key has changed. This happens if they reinstalled, or if someone is intercepting. Messages are blocked. Compare safety numbers through another channel, then: `;
    const b = document.createElement('button');
    b.textContent = 'I have checked again';
    b.onclick = async () => {
      app.client.acceptIdentityChange(peer);
      await saveAccount();
      addSystem(peer, 'New identity accepted. The next message starts a new session.');
    };
    banner.append(b);
  } else {
    banner.hidden = true;
  }
  $('btn-safety').disabled = !status.exists;
  $('btn-send').disabled = !!status.identity_changed;
  $('btn-call').disabled = !!status.identity_changed;

  const ol = $('messages');
  ol.replaceChildren(...(app.history[peer] || []).map((m) => renderMessage(peer, m)));
  ol.scrollTop = ol.scrollHeight;
}

function openChat(peer) {
  app.current = peer;
  app.unread[peer] = 0;
  $('shell').classList.remove('list');
  $('empty').hidden = true;
  $('chat').hidden = false;
  renderChats();
  renderConversation();
  $('text').focus();
}

// -------------------------------------------------------------------- media

let recorder = null;
async function toggleRecording(kind) {
  const button = kind === 'audio' ? $('btn-audio') : $('btn-video');
  if (recorder) {
    recorder.stop();
    return;
  }
  const stream = await navigator.mediaDevices.getUserMedia(
    kind === 'audio' ? { audio: true } : { audio: true, video: true },
  );
  const chunks = [];
  recorder = new MediaRecorder(stream);
  recorder.ondataavailable = (e) => chunks.push(e.data);
  recorder.onstop = async () => {
    stream.getTracks().forEach((t) => t.stop());
    button.classList.remove('recording');
    const mime = (recorder.mimeType || `${kind}/webm`).split(';')[0];
    recorder = null;
    const bytes = new Uint8Array(await new Blob(chunks, { type: mime }).arrayBuffer());
    await sendAttachment(app.current, bytes, mime, `${kind === 'audio' ? 'Voice' : 'Video'} note`);
  };
  recorder.start();
  button.classList.add('recording');
}

// -------------------------------------------------------------------- wiring

function wire() {
  $('new-chat').onsubmit = async (e) => {
    e.preventDefault();
    const peer = $('new-chat-name').value.trim().toLowerCase();
    $('new-chat-error').textContent = '';
    if (!/^[a-z0-9_.-]{3,32}$/.test(peer) || peer === app.client.username()) {
      $('new-chat-error').textContent = 'Enter another user\'s username.';
      return;
    }
    $('new-chat-name').value = '';
    app.history[peer] ||= [];
    openChat(peer);
  };
  $('composer').onsubmit = (e) => {
    e.preventDefault();
    const text = $('text').value;
    if (!text.trim() || !app.current) return;
    $('text').value = '';
    sendText(app.current, text);
  };
  $('btn-attach').onclick = () => $('file').click();
  $('file').onchange = async () => {
    const f = $('file').files[0];
    $('file').value = '';
    if (!f || !app.current) return;
    const bytes = new Uint8Array(await f.arrayBuffer());
    await sendAttachment(app.current, bytes, f.type || 'application/octet-stream', f.name);
  };
  $('btn-audio').onclick = () => toggleRecording('audio');
  $('btn-video').onclick = () => toggleRecording('video');
  $('btn-safety').onclick = () => {
    $('safety-peer').textContent = app.current;
    $('safety-number').textContent = app.client.safetyNumber(app.current).replace(/(\S+ \S+ \S+) /g, '$1\n');
    $('safety-dialog').showModal();
  };
  $('btn-verify').onclick = async () => {
    app.client.markVerified(app.current);
    await saveAccount();
    $('safety-dialog').close();
    renderConversation();
  };
  $('btn-safety-close').onclick = () => $('safety-dialog').close();
  $('btn-call').onclick = () => app.calls.start(app.current);
  // Narrow screens show the list or a chat, not both.
  $('btn-back').onclick = () => {
    app.current = null;
    $('chat').hidden = true;
    $('empty').hidden = false;
    $('shell').classList.add('list');
    renderChats();
  };
}

async function signup(e) {
  e.preventDefault();
  const input = $('username');
  const name = input.value.trim();
  $('signup-error').textContent = '';
  input.removeAttribute('aria-invalid');
  if (!/^[a-z0-9_.-]{3,32}$/.test(name)) {
    $('signup-error').textContent = name.length < 3
      ? 'Usernames need at least 3 characters.'
      : 'Use only lowercase letters, digits, dots, underscores or dashes, up to 32 of them.';
    input.setAttribute('aria-invalid', 'true');
    input.focus();
    return;
  }
  $('btn-signup').disabled = true;
  $('btn-signup').textContent = 'Creating your account…';
  try {
    const client = new Client(name);
    const res = await fetch('/v1/accounts', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: client.registration(),
    });
    if (res.status === 409) throw new Error('That username is taken. Try another.');
    if (res.status === 429) throw new Error('Too many accounts were made from this network in the last hour. Try again later.');
    if (!res.ok) throw new Error('That username is not allowed. Try another.');
    app.client = client;
    await saveAccount();
    await start();
  } catch (err) {
    $('signup-error').textContent = err.message;
    input.setAttribute('aria-invalid', 'true');
    $('btn-signup').disabled = false;
    $('btn-signup').textContent = 'Create your account';
  }
}

async function start() {
  document.documentElement.classList.remove('nav-open');
  $('onboarding').hidden = true;
  $('loading').hidden = true;
  $('shell').hidden = false;
  $('me').textContent = app.client.username();
  app.history = (await app.store.getJson('history')) || {};
  app.relay = new Relay(login);
  app.calls = new Calls({ app, sendContent, T, addSystem });
  wire();
  renderChats();
  // Pin the relay key and get a certificate, then publish, before going
  // online, so anyone who sees us can reach us and we can check them.
  await maintainCertificate().catch((e) => console.warn('certificate', e.message));
  await maintainPrekeys().catch((e) => console.warn('prekey maintenance', e));
  app.relay.connect(onFrame, (s) => {
    $('status').textContent = s;
    $('status').className = `status ${s}`;
  });
  setInterval(() => {
    maintainCertificate().catch(() => {});
    maintainPrekeys().catch(() => {});
  }, 60 * 60 * 1000);
}

async function boot() {
  await init();
  await app.store.open();
  const saved = await app.store.get('account');
  if (saved) {
    app.client = Client.import(saved);
    saved.fill(0);
    await start();
  } else {
    $('loading').hidden = true;
    $('onboarding').hidden = false;
    $('signup').onsubmit = signup;
  }
}

boot().catch((e) => {
  console.error(e);
  $('loading').textContent = `Could not start: ${e.message}. Reload the page to try again.`;
});
