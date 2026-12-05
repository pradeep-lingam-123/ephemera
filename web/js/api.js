// Relay transport: HTTP for keys and blobs, one WebSocket for envelopes.
//
// The relay is untrusted (THREAT-MODEL.md T-1). Nothing here decides
// anything about security. It moves bytes and re-authenticates when the
// relay says the 15-minute token has expired (PROTOCOL.md 10.2).

export class RelayError extends Error {
  constructor(status, code) {
    super(code || `http_${status}`);
    this.status = status;
  }
}

export class Relay {
  /** `login` is called whenever a fresh token is needed; it resolves to one. */
  constructor(login) {
    this.login = login;
    this.token = null;
    this.ws = null;
    this.waiting = new Map();
    this.backoff = 500;
    this.closed = false;
  }

  async request(method, path, { json, raw, headers = {}, auth = true } = {}) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const h = { ...headers };
      if (auth) {
        if (!this.token) this.token = await this.login();
        h.Authorization = `Bearer ${this.token}`;
      }
      let body;
      if (json !== undefined) {
        h['Content-Type'] = 'application/json';
        body = JSON.stringify(json);
      } else if (raw !== undefined) {
        h['Content-Type'] = 'application/octet-stream';
        body = raw;
      }
      const res = await fetch(path, { method, headers: h, body });
      if (res.status === 401 && auth && attempt === 0) {
        this.token = null; // expired: sign a new challenge and retry once
        continue;
      }
      if (!res.ok) {
        let code;
        try { code = (await res.json()).error; } catch { /* not JSON */ }
        throw new RelayError(res.status, code);
      }
      const type = res.headers.get('content-type') || '';
      if (type.includes('application/json')) return res.json();
      if (type.includes('application/octet-stream')) return new Uint8Array(await res.arrayBuffer());
      return null;
    }
    throw new RelayError(401, 'unauthorised');
  }

  get(path) { return this.request('GET', path); }
  post(path, json) { return this.request('POST', path, { json }); }

  /** Open the envelope stream and keep it open. */
  connect(onFrame, onStatus) {
    this.onFrame = onFrame;
    this.onStatus = onStatus;
    this.#open();
  }

  async #open() {
    if (this.closed) return;
    if (!this.token) {
      try { this.token = await this.login(); } catch (e) { return this.#retry(); }
    }
    const url = location.origin.replace(/^http/, 'ws') + '/v1/ws';
    // Browsers cannot set headers on a WebSocket; the token rides in a
    // subprotocol, never the URL, so it cannot land in an access log.
    const ws = new WebSocket(url, ['ephemera.v1', `bearer.${this.token}`]);
    this.ws = ws;
    ws.onopen = () => { this.backoff = 500; this.onStatus?.('online'); };
    ws.onmessage = (e) => {
      const frame = JSON.parse(e.data);
      if (frame.type === 'sent' || frame.type === 'error') {
        const w = this.waiting.get(frame.ref);
        if (w) {
          this.waiting.delete(frame.ref);
          frame.type === 'sent' ? w.resolve() : w.reject(new RelayError(0, frame.code));
        }
        return;
      }
      this.onFrame(frame);
    };
    ws.onclose = (e) => {
      this.onStatus?.('offline');
      for (const w of this.waiting.values()) w.reject(new RelayError(0, 'disconnected'));
      this.waiting.clear();
      // 4001: the token expired. Anything else: reconnect with backoff.
      if (e.code === 4001 || e.code === 1006) this.token = null;
      this.#retry();
    };
  }

  #retry() {
    if (this.closed) return;
    setTimeout(() => this.#open(), this.backoff);
    this.backoff = Math.min(this.backoff * 2, 15000);
  }

  /** Queue an envelope (base64) for `to`. Resolves when the relay has it. */
  send(to, body) {
    return new Promise((resolve, reject) => {
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
        return reject(new RelayError(0, 'offline'));
      }
      const ref = crypto.randomUUID();
      this.waiting.set(ref, { resolve, reject });
      this.ws.send(JSON.stringify({ type: 'send', ref, to, body }));
    });
  }

  ack(id) {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'ack', id }));
    }
  }

  close() {
    this.closed = true;
    this.ws?.close();
  }
}
