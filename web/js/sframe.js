// SFrame (RFC 9605) per-frame protection, cipher suite AES_128_GCM_SHA256_128.
//
// Key derivation happens in Rust (ephemera-core::sframe, checked against the
// RFC's test vector). This file only does the per-frame work, which has to
// run in the encoded-transform worker at media rate: header codec, nonce
// formation and WebCrypto AES-GCM. tests/sframe.test.mjs runs it against the
// same RFC vector.

export const KEY_LEN = 16;
export const NONCE_LEN = 12;
export const TAG_LEN = 16;

function minBigEndian(v) {
  const out = [];
  let x = BigInt(v);
  do {
    out.unshift(Number(x & 0xffn));
    x >>= 8n;
  } while (x > 0n);
  return out;
}

/** RFC 9605 4.3: values under 8 live in the config byte. */
export function encodeHeader(kid, ctr) {
  let config = 0;
  const tail = [];
  if (kid < 8) {
    config |= kid << 4;
  } else {
    const k = minBigEndian(kid);
    config |= 0x80 | ((k.length - 1) << 4);
    tail.push(...k);
  }
  if (ctr < 8) {
    config |= ctr;
  } else {
    const c = minBigEndian(ctr);
    config |= 0x08 | (c.length - 1);
    tail.push(...c);
  }
  return Uint8Array.from([config, ...tail]);
}

/** Returns {kid, ctr, len}, or null if the header is truncated. */
export function decodeHeader(bytes) {
  if (bytes.length < 1) return null;
  const config = bytes[0];
  let pos = 1;
  const field = (extended, value) => {
    if (!extended) return value;
    const len = value + 1;
    if (pos + len > bytes.length) return null;
    let v = 0n;
    for (let i = 0; i < len; i++) v = (v << 8n) | BigInt(bytes[pos + i]);
    pos += len;
    return v > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(v);
  };
  const kid = field(config & 0x80, (config >> 4) & 0x07);
  const ctr = field(config & 0x08, config & 0x07);
  if (kid === null || ctr === null) return null;
  return { kid, ctr, len: pos };
}

/** nonce = salt XOR encode_big_endian(ctr, 12). */
export function nonce(salt, ctr) {
  const n = Uint8Array.from(salt);
  let x = BigInt(ctr);
  for (let i = NONCE_LEN - 1; i >= NONCE_LEN - 8; i--) {
    n[i] ^= Number(x & 0xffn);
    x >>= 8n;
  }
  return n;
}

/** Import `key || salt` from Rust. The key is non-extractable; the input is wiped. */
export async function importKey(material) {
  const key = await crypto.subtle.importKey(
    'raw', material.slice(0, KEY_LEN), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'],
  );
  const salt = material.slice(KEY_LEN, KEY_LEN + NONCE_LEN);
  material.fill(0);
  return { key, salt };
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/** header || AEAD(key, nonce, aad = header || metadata, pt). */
export async function seal(k, kid, ctr, metadata, pt) {
  const header = encodeHeader(kid, ctr);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce(k.salt, ctr), additionalData: concat(header, metadata), tagLength: 128 },
    k.key, pt,
  );
  return concat(header, new Uint8Array(ct));
}

/** Inverse of seal. `keyFor(kid)` returns the key or null. Throws on failure. */
export async function open(keyFor, frame, metadata) {
  const h = decodeHeader(frame);
  if (!h || frame.length < h.len + TAG_LEN) throw new Error('malformed');
  const k = keyFor(h.kid);
  if (!k) throw new Error('unknown_kid');
  const header = frame.subarray(0, h.len);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce(k.salt, h.ctr), additionalData: concat(header, metadata), tagLength: 128 },
    k.key, frame.subarray(h.len),
  );
  return { kid: h.kid, ctr: h.ctr, pt: new Uint8Array(pt) };
}

/** Sliding replay window per KID (RFC 9605 7.4). */
export class ReplayWindow {
  constructor(size = 1024) {
    this.size = size;
    this.max = -1;
    this.seen = new Set();
  }

  /** True if `ctr` is fresh; records it. */
  check(ctr) {
    if (ctr <= this.max - this.size || this.seen.has(ctr)) return false;
    this.seen.add(ctr);
    if (ctr > this.max) {
      this.max = ctr;
      for (const c of this.seen) if (c <= this.max - this.size) this.seen.delete(c);
    }
    return true;
  }
}
