//! The content layer inside the AEAD — PROTOCOL.md section 7.
//!
//! The relay never sees any of this. A `Content` is the plaintext of every
//! ratchet message; attachments are sealed separately under a fresh random
//! key carried only inside a `Content` (T-13).
//!
//! What the relay does see is length, so both are padded (7.3): messages to
//! power-of-two buckets from 256 bytes to 32 KiB, attachments with Padmé.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

/// Text, UTF-8.
pub const TYPE_TEXT: u8 = 0x01;
/// Attachment descriptor (7.1).
pub const TYPE_ATTACHMENT: u8 = 0x02;
/// Call signalling (PROTOCOL.md 13.1).
pub const TYPE_CALL: u8 = 0x03;
/// Receipt (7.2).
pub const TYPE_RECEIPT: u8 = 0x04;
/// Session control.
pub const TYPE_CONTROL: u8 = 0x05;

/// Flag: one-view content.
pub const FLAG_ONE_VIEW: u8 = 0b0000_0001;
/// Flag: expires `ttl_ms` after local view time.
pub const FLAG_EXPIRES: u8 = 0b0000_0010;
const FLAGS_KNOWN: u8 = FLAG_ONE_VIEW | FLAG_EXPIRES;

/// Receipt kind: delivered.
pub const RECEIPT_DELIVERED: u8 = 0x01;
/// Receipt kind: viewed. For one-view content this deletes the sender's copy.
pub const RECEIPT_VIEWED: u8 = 0x02;
/// Receipt kind: expired.
pub const RECEIPT_EXPIRED: u8 = 0x03;

/// Header bytes before the body.
const HEADER_LEN: usize = 18;
/// Smallest message bucket (7.3).
pub const MIN_PADDED: usize = 256;
/// Largest message bucket. Bigger content goes as an attachment.
pub const MAX_PADDED: usize = 32 * 1024;
/// Largest body a message can carry.
pub const MAX_BODY: usize = MAX_PADDED - HEADER_LEN;
/// Attachments are padded as if they were at least this long.
pub const MIN_ATTACHMENT_PADDED: u64 = 256;

/// The bucket a `Content` of `unpadded` bytes is padded to, or `None` if it
/// does not fit the largest one (7.3).
pub fn message_bucket(unpadded: usize) -> Option<usize> {
    let b = unpadded.max(MIN_PADDED).checked_next_power_of_two()?;
    (b <= MAX_PADDED).then_some(b)
}

/// Padmé (Nikitin et al., PETS 2019): round `len` up so that at most
/// O(log log len) bits of it stay visible, at no more than about 12%
/// overhead. `None` only on overflow, which an honest length never reaches.
pub fn padme(len: u64) -> Option<u64> {
    if len < 2 {
        return Some(len);
    }
    let e = 63 - len.leading_zeros(); // floor(log2 len)
    let s = 32 - e.leading_zeros(); // floor(log2 e) + 1
    let mask = (1u64 << (e - s)) - 1;
    Some(len.checked_add(mask)? & !mask)
}

/// Padded length of an attachment of `plaintext_len` bytes (7.3).
pub fn attachment_padded_len(plaintext_len: u64) -> Option<u64> {
    padme(plaintext_len.max(MIN_ATTACHMENT_PADDED))
}

/// The AEAD plaintext of every message (7).
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Content {
    /// One of the `TYPE_*` constants.
    pub content_type: u8,
    /// `FLAG_*` bits.
    pub flags: u8,
    /// Sender-claimed send time, UTC milliseconds. Advisory only: it MUST NOT
    /// drive expiry (8.2).
    pub sent_at_ms: u64,
    /// Lifetime after local view, milliseconds. 0 = none.
    pub ttl_ms: u32,
    /// Type-specific body.
    pub body: Vec<u8>,
}

impl Content {
    /// Encode the 18-byte header and body, zero-padded to its bucket (7.3).
    /// Fails with `TooLarge` if the body exceeds `MAX_BODY`; nothing is
    /// encrypted in that case, so the caller's ratchet does not move.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let padded = message_bucket(HEADER_LEN + self.body.len()).ok_or(Error::TooLarge)?;
        let mut out = Zeroizing::new(Vec::with_capacity(padded));
        out.push(self.content_type);
        out.push(self.flags);
        out.extend_from_slice(&self.sent_at_ms.to_be_bytes());
        out.extend_from_slice(&self.ttl_ms.to_be_bytes());
        out.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.body);
        out.resize(padded, 0);
        Ok(out)
    }

    /// Decode, rejecting unknown types, reserved flag bits, length lies,
    /// non-canonical padding lengths and non-zero padding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::MalformedState);
        }
        let content_type = bytes[0];
        let flags = bytes[1];
        if !(TYPE_TEXT..=TYPE_CONTROL).contains(&content_type) || flags & !FLAGS_KNOWN != 0 {
            return Err(Error::MalformedState);
        }
        let sent_at_ms = u64::from_be_bytes(bytes[2..10].try_into().expect("8"));
        let ttl_ms = u32::from_be_bytes(bytes[10..14].try_into().expect("4"));
        let len = u32::from_be_bytes(bytes[14..18].try_into().expect("4")) as usize;
        let end = HEADER_LEN.checked_add(len).ok_or(Error::MalformedState)?;
        if message_bucket(end) != Some(bytes.len()) || bytes[end..].iter().any(|&b| b != 0) {
            return Err(Error::MalformedState);
        }
        Ok(Content {
            content_type,
            flags,
            sent_at_ms,
            ttl_ms,
            body: bytes[HEADER_LEN..end].to_vec(),
        })
    }
}

/// Identifier of a message for receipts: the first 16 bytes of SHA-256 over
/// the encoded envelope. Sender and recipient both hold the same bytes, so
/// neither needs an id the other could forge (7.2).
pub fn message_id(envelope: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(envelope);
    digest[..16].try_into().expect("16 bytes")
}

/// Encode a receipt body (7.2).
pub fn receipt(ref_id: &[u8; 16], kind: u8) -> Vec<u8> {
    let mut out = ref_id.to_vec();
    out.push(kind);
    out
}

/// Decode a receipt body.
pub fn parse_receipt(body: &[u8]) -> Result<([u8; 16], u8)> {
    if body.len() != 17 || !(RECEIPT_DELIVERED..=RECEIPT_EXPIRED).contains(&body[16]) {
        return Err(Error::MalformedState);
    }
    Ok((body[..16].try_into().expect("16"), body[16]))
}

/// An attachment descriptor (7.1). Holds the only copy of the content key.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentDescriptor {
    /// Relay blob identifier, 256 bits.
    pub blob_id: [u8; 32],
    /// Content encryption key, unique per blob (T-13).
    pub cek: [u8; 32],
    /// XChaCha20-Poly1305 nonce.
    pub cek_nonce: [u8; 24],
    /// SHA-256 of the stored ciphertext, checked before decryption.
    pub ct_digest: [u8; 32],
    /// Plaintext length.
    pub plaintext_len: u64,
    /// IANA media type, ASCII.
    pub mime: String,
}

impl AttachmentDescriptor {
    /// Encode (7.1).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(130 + self.mime.len()));
        out.extend_from_slice(&self.blob_id);
        out.extend_from_slice(&self.cek);
        out.extend_from_slice(&self.cek_nonce);
        out.extend_from_slice(&self.ct_digest);
        out.extend_from_slice(&self.plaintext_len.to_be_bytes());
        out.extend_from_slice(&(self.mime.len() as u16).to_be_bytes());
        out.extend_from_slice(self.mime.as_bytes());
        out
    }

    /// Decode, rejecting non-ASCII media types and length lies.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 130 {
            return Err(Error::MalformedState);
        }
        let mime_len = u16::from_be_bytes([bytes[128], bytes[129]]) as usize;
        if bytes.len() != 130 + mime_len || !bytes[130..].is_ascii() {
            return Err(Error::MalformedState);
        }
        Ok(AttachmentDescriptor {
            blob_id: bytes[0..32].try_into().expect("32"),
            cek: bytes[32..64].try_into().expect("32"),
            cek_nonce: bytes[64..88].try_into().expect("24"),
            ct_digest: bytes[88..120].try_into().expect("32"),
            plaintext_len: u64::from_be_bytes(bytes[120..128].try_into().expect("8")),
            mime: String::from_utf8(bytes[130..].to_vec()).map_err(|_| Error::MalformedState)?,
        })
    }
}

/// A sealed attachment waiting for its blob id.
pub struct SealedAttachment {
    /// Ciphertext to upload.
    pub ciphertext: Vec<u8>,
    /// Descriptor with `blob_id` still zero; fill it after upload.
    pub descriptor: AttachmentDescriptor,
}

/// Encrypt an attachment under a fresh random key (7.1, T-13).
pub fn seal_attachment(plaintext: &[u8], mime: &str) -> Result<SealedAttachment> {
    if !mime.is_ascii() || mime.len() > u16::MAX as usize {
        return Err(Error::MalformedState);
    }
    let mut cek = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut cek[..]);
    OsRng.fill_bytes(&mut nonce);
    // Pad before encrypting (7.3): the blob store sees only the bucket.
    let padded_len = attachment_padded_len(plaintext.len() as u64).ok_or(Error::TooLarge)?;
    let mut padded = Zeroizing::new(Vec::with_capacity(padded_len as usize));
    padded.extend_from_slice(plaintext);
    padded.resize(padded_len as usize, 0);
    let cipher = XChaCha20Poly1305::new((&*cek).into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), padded.as_slice())
        .map_err(|_| Error::DecryptFailed)?;
    let ct_digest: [u8; 32] = Sha256::digest(&ciphertext).into();
    Ok(SealedAttachment {
        descriptor: AttachmentDescriptor {
            blob_id: [0u8; 32],
            cek: *cek,
            cek_nonce: nonce,
            ct_digest,
            plaintext_len: plaintext.len() as u64,
            mime: mime.to_string(),
        },
        ciphertext,
    })
}

/// Decrypt an attachment. The digest is checked *before* the AEAD, so a
/// malicious blob store cannot feed arbitrary bytes into the cipher (7.1).
pub fn open_attachment(d: &AttachmentDescriptor, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let digest: [u8; 32] = Sha256::digest(ciphertext).into();
    if digest != d.ct_digest {
        return Err(Error::DecryptFailed);
    }
    let cipher = XChaCha20Poly1305::new((&d.cek).into());
    let mut padded = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(&d.cek_nonce), ciphertext)
            .map_err(|_| Error::DecryptFailed)?,
    );
    // `plaintext_len` comes from the sender: every comparison is checked.
    let expected = attachment_padded_len(d.plaintext_len).ok_or(Error::DecryptFailed)?;
    if padded.len() as u64 != expected {
        return Err(Error::DecryptFailed);
    }
    let real = d.plaintext_len as usize;
    if padded[real..].iter().any(|&b| b != 0) {
        return Err(Error::DecryptFailed);
    }
    padded.truncate(real);
    Ok(padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_round_trips_and_rejects_reserved_flags() {
        let c = Content {
            content_type: TYPE_TEXT,
            flags: FLAG_ONE_VIEW | FLAG_EXPIRES,
            sent_at_ms: 1_700_000_000_000,
            ttl_ms: 30_000,
            body: b"hi".to_vec(),
        };
        assert_eq!(Content::decode(&c.encode().unwrap()).unwrap(), c);
        let mut bad = c.encode().unwrap().to_vec();
        bad[1] |= 0b0100_0000;
        assert!(
            Content::decode(&bad).is_err(),
            "reserved flag bits MUST be zero"
        );
        let mut lie = c.encode().unwrap().to_vec();
        lie.push(0);
        assert!(Content::decode(&lie).is_err());
    }

    fn text(body: &[u8]) -> Content {
        Content {
            content_type: TYPE_TEXT,
            flags: 0,
            sent_at_ms: 1_700_000_000_000,
            ttl_ms: 0,
            body: body.to_vec(),
        }
    }

    /// Conformance item 21 at the content layer (PROTOCOL.md 7.3).
    #[test]
    fn messages_pad_to_power_of_two_buckets() {
        let short = text(b"ok").encode().unwrap();
        let long = text(&[b'x'; 200]).encode().unwrap();
        let receipt_body = receipt(&[7u8; 16], RECEIPT_DELIVERED);
        let mut rcpt = text(&receipt_body);
        rcpt.content_type = TYPE_RECEIPT;
        let rcpt = rcpt.encode().unwrap();
        assert_eq!(short.len(), 256);
        assert_eq!(long.len(), 256, "a 200-byte text looks like \"ok\"");
        assert_eq!(rcpt.len(), 256, "and so does a receipt");

        // Bucket edges: 238 bytes of body fill 256 exactly; one more doubles.
        assert_eq!(text(&[1; 238]).encode().unwrap().len(), 256);
        assert_eq!(text(&[1; 239]).encode().unwrap().len(), 512);
        assert_eq!(text(&vec![1; MAX_BODY]).encode().unwrap().len(), MAX_PADDED);
        assert!(matches!(
            text(&vec![1; MAX_BODY + 1]).encode(),
            Err(Error::TooLarge)
        ));

        // Every bucket is a power of two in [256, 32768].
        let sizes: std::collections::BTreeSet<usize> = (0..=MAX_BODY)
            .step_by(97)
            .map(|n| text(&vec![1; n]).encode().unwrap().len())
            .collect();
        assert_eq!(
            sizes.into_iter().collect::<Vec<_>>(),
            vec![256, 512, 1024, 2048, 4096, 8192, 16384, 32768]
        );
    }

    #[test]
    fn decode_rejects_non_canonical_padding() {
        let good = text(b"ok").encode().unwrap().to_vec();
        assert_eq!(Content::decode(&good).unwrap().body, b"ok");

        let mut dirty = good.clone();
        *dirty.last_mut().unwrap() = 1;
        assert!(Content::decode(&dirty).is_err(), "non-zero padding");

        let unpadded = good[..20].to_vec();
        assert!(Content::decode(&unpadded).is_err(), "missing padding");

        let mut over = good.clone();
        over.resize(512, 0);
        assert!(Content::decode(&over).is_err(), "padded past its bucket");

        let mut huge_len = good.clone();
        huge_len[14..18].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Content::decode(&huge_len).is_err(), "length lie");
    }

    #[test]
    fn padme_matches_the_formula_and_bounds() {
        // Hand-computed from the formula in PROTOCOL.md 7.3.
        assert_eq!(padme(256), Some(256)); // E=8, S=4: multiples of 16
        assert_eq!(padme(257), Some(272));
        assert_eq!(padme(1000), Some(1024)); // E=9, S=4: multiples of 32
        assert_eq!(padme(1100), Some(1152)); // E=10, S=4: multiples of 64
        assert_eq!(padme(25 * 1024 * 1024), Some(25 * 1024 * 1024));
        assert_eq!(padme(u64::MAX), None, "overflow is an error, not a wrap");

        let mut prev = 0;
        for len in (256u64..4_000_000).step_by(997) {
            let p = padme(len).unwrap();
            assert!(p >= len && p >= prev, "monotone and never shrinks");
            assert!((p - len) as f64 <= 0.12 * len as f64, "overhead at {len}");
            prev = p;
        }
        // Far fewer distinct sizes than lengths: that is the point.
        let distinct: std::collections::BTreeSet<u64> = (1_000_000u64..2_000_000)
            .map(|l| padme(l).unwrap())
            .collect();
        assert!(
            distinct.len() < 50,
            "{} sizes for a million lengths",
            distinct.len()
        );
    }

    #[test]
    fn attachments_are_padded_and_padding_is_checked() {
        let a = seal_attachment(&[5u8; 1000], "application/octet-stream").unwrap();
        let b = seal_attachment(&[5u8; 1010], "application/octet-stream").unwrap();
        assert_eq!(a.ciphertext.len(), 1024 + 16);
        assert_eq!(a.ciphertext.len(), b.ciphertext.len(), "same Padmé bucket");
        let tiny = seal_attachment(b"x", "text/plain").unwrap();
        assert_eq!(tiny.ciphertext.len(), 256 + 16, "small files share a floor");

        let d = AttachmentDescriptor::decode(&b.descriptor.encode()).unwrap();
        assert_eq!(open_attachment(&d, &b.ciphertext).unwrap().len(), 1010);

        // A descriptor that lies about the length fails, it does not
        // truncate or read out of bounds.
        let mut lie = d.clone();
        lie.plaintext_len = 900;
        assert!(open_attachment(&lie, &b.ciphertext).is_err());
        lie.plaintext_len = u64::MAX;
        assert!(open_attachment(&lie, &b.ciphertext).is_err());
    }

    #[test]
    fn attachment_round_trip_and_digest_check() {
        let mut sealed = seal_attachment(b"a photo", "image/png").unwrap();
        sealed.descriptor.blob_id = [3u8; 32];
        let d = AttachmentDescriptor::decode(&sealed.descriptor.encode()).unwrap();
        assert_eq!(
            &open_attachment(&d, &sealed.ciphertext).unwrap()[..],
            b"a photo"
        );

        let mut swapped = sealed.ciphertext.clone();
        swapped[0] ^= 1;
        assert!(
            open_attachment(&d, &swapped).is_err(),
            "digest catches the swap"
        );
    }

    #[test]
    fn every_attachment_gets_its_own_key() {
        let a = seal_attachment(b"same", "text/plain").unwrap();
        let b = seal_attachment(b"same", "text/plain").unwrap();
        assert_ne!(a.descriptor.cek, b.descriptor.cek, "T-13");
    }

    #[test]
    fn receipts_round_trip() {
        let id = message_id(b"envelope bytes");
        let (got, kind) = parse_receipt(&receipt(&id, RECEIPT_VIEWED)).unwrap();
        assert_eq!((got, kind), (id, RECEIPT_VIEWED));
        assert!(parse_receipt(&[0u8; 16]).is_err());
    }
}
