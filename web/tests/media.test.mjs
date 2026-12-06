// node --test web/tests/media.test.mjs
// Attachment types come from the sender (THREAT-MODEL.md T-30).
import test from 'node:test';
import assert from 'node:assert/strict';
import { safeType, OPAQUE } from '../js/media.js';

test('types that can carry script never reach the browser', () => {
  for (const t of ['text/html', 'image/svg+xml', 'application/xhtml+xml', 'text/xml',
    'application/xml', 'text/javascript', 'application/pdf', 'multipart/x-mixed-replace',
    'image/svg+xml; charset=utf-8', 'TEXT/HTML', ' text/html', '', null, undefined, 42]) {
    assert.equal(safeType(t), OPAQUE, String(t));
  }
});

test('inert media keep their type, normalised', () => {
  assert.equal(safeType('image/png'), 'image/png');
  assert.equal(safeType('IMAGE/JPEG'), 'image/jpeg');
  assert.equal(safeType('audio/webm;codecs=opus'), 'audio/webm');
  assert.equal(safeType('video/mp4'), 'video/mp4');
});
