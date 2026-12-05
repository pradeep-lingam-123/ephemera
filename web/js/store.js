// Encrypted local storage (THREAT-MODEL.md TA-2).
//
// Everything the client persists (account keys, sessions, message history)
// is AES-GCM encrypted under a 256-bit WebCrypto key created with
// extractable: false. The key object lives in IndexedDB, but its raw bytes
// can never be read out by script, including injected script. The record name
// is bound in as associated data, so ciphertexts cannot be swapped between
// records.
//
// One-view and disappearing content is never written here at all
// (PROTOCOL.md 8.2, 8.3).

const DB = 'ephemera';
const STORE = 'kv';
const enc = new TextEncoder();

function request(r) {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

export class Store {
  async open() {
    const open = indexedDB.open(DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    this.db = await request(open);
    this.key = await this.#raw('wrapkey');
    if (!this.key) {
      this.key = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false, // non-extractable: script can use it, never read it
        ['encrypt', 'decrypt'],
      );
      await this.#rawPut('wrapkey', this.key);
    }
    this.queue = Promise.resolve();
  }

  #tx(mode) {
    return this.db.transaction(STORE, mode).objectStore(STORE);
  }

  #raw(name) {
    return request(this.#tx('readonly').get(name));
  }

  #rawPut(name, value) {
    return request(this.#tx('readwrite').put(value, name));
  }

  /** Encrypt and store bytes. Writes are serialised in call order. */
  put(name, bytes) {
    this.queue = this.queue.then(async () => {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: enc.encode(name) },
        this.key,
        bytes,
      );
      await this.#rawPut(name, { iv, ct });
    });
    return this.queue;
  }

  /** Load and decrypt, or null. */
  async get(name) {
    await this.queue;
    const rec = await this.#raw(name);
    if (!rec) return null;
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: rec.iv, additionalData: enc.encode(name) },
      this.key,
      rec.ct,
    );
    return new Uint8Array(pt);
  }

  async putJson(name, value) {
    return this.put(name, enc.encode(JSON.stringify(value)));
  }

  async getJson(name) {
    const b = await this.get(name);
    return b ? JSON.parse(new TextDecoder().decode(b)) : null;
  }

  /** Delete everything, including the wrapping key. */
  async wipe() {
    await this.queue;
    await request(this.#tx('readwrite').clear());
  }
}
