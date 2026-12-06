// What an attachment may become in the browser (THREAT-MODEL.md T-30).
//
// The sender chooses an attachment's MIME type. It arrives inside the
// encrypted descriptor (PROTOCOL.md 7.1), so it is authenticated as coming
// from the sender, which says nothing about whether it is safe: anyone can
// message anyone.
//
// The type becomes the type of a blob: URL on this origin. A blob: document
// opened in its own tab ("Open image in new tab", "Open link in new tab")
// does not inherit the app's Content-Security-Policy, so text/html or
// image/svg+xml there runs the sender's script on this origin, where it can
// use the non-extractable storage key to decrypt every record. Only types
// browsers show as inert media pass through. Everything else becomes
// application/octet-stream, which is downloaded, never rendered, however it
// is opened.

const INLINE = new Set([
  'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif',
  'video/mp4', 'video/webm', 'video/ogg',
  'audio/mpeg', 'audio/ogg', 'audio/webm', 'audio/wav', 'audio/mp4', 'audio/aac', 'audio/flac',
]);

/** The only type given to a blob that is not on the allow-list. */
export const OPAQUE = 'application/octet-stream';

/** The type to give the browser for a sender-declared `mime`. */
export function safeType(mime) {
  const t = String(mime ?? '').split(';')[0].trim().toLowerCase();
  return INLINE.has(t) ? t : OPAQUE;
}
