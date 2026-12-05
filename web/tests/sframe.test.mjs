// node --test web/tests/sframe.test.mjs
// The worker's SFrame code against RFC 9605 Appendix C, the same vector the
// Rust key schedule is tested with (ephemera-core::sframe).
import test from 'node:test';
import assert from 'node:assert/strict';
import { encodeHeader, decodeHeader, nonce, importKey, seal, open, ReplayWindow } from '../js/sframe.js';

const h = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');

test('RFC 9605 C.3, AES_128_GCM_SHA256_128', async () => {
  // sframe_key || sframe_salt as derived by the RFC (and by Rust).
  const k = await importKey(h('d34f547f4ca4f9a7447006fe7fcbf768' + '75234edefe07819026751816'));
  assert.equal(hex(nonce(k.salt, 0x4567)), '75234edefe07819026755d71');
  const metadata = h('4945544620534672616d65205747');
  const pt = h('64726166742d696574662d736672616d652d656e63');
  const ct = await seal(k, 0x123, 0x4567, metadata, pt);
  assert.equal(hex(ct),
    '9901234567b7412c2513a1b66dbb48841bbaf17f598751176ad847681a69c6d0b091c07018ce4adb34eb');
  const r = await open((kid) => (kid === 0x123 ? k : null), ct, metadata);
  assert.equal(hex(r.pt), hex(pt));
  await assert.rejects(open(() => null, ct, metadata), /unknown_kid/);
  await assert.rejects(open(() => k, ct, h('00')));
});

test('RFC 9605 C.1 headers and round trips', () => {
  assert.equal(hex(encodeHeader(0, 0)), '00');
  assert.equal(hex(encodeHeader(1, 1)), '11');
  assert.equal(hex(encodeHeader(0xff, 0)), '80ff');
  for (const kid of [0, 7, 8, 255, 256, 2 ** 40]) {
    for (const ctr of [0, 7, 8, 65535, 2 ** 48]) {
      const hdr = encodeHeader(kid, ctr);
      assert.deepEqual(decodeHeader(hdr), { kid, ctr, len: hdr.length });
    }
  }
  assert.equal(decodeHeader(h('99')), null);
});

test('replay window', () => {
  const w = new ReplayWindow(4);
  assert.ok(w.check(0));
  assert.ok(!w.check(0));
  assert.ok(w.check(10));
  assert.ok(!w.check(6)); // too old
  assert.ok(w.check(8));
  assert.ok(!w.check(8));
});
