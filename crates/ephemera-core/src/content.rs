//! The content layer inside the AEAD — PROTOCOL.md section 7.
//!
//! The relay never sees any of this. A `Content` is the plaintext of every
//! ratchet message; attachments are sealed separately under a fresh random
//! key carried only inside a `Content` (T-13).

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
    /// Encode to the 18-byte header plus body.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(18 + self.body.len()));
        out.push(self.content_type);
        out.push(self.flags);
        out.extend_from_slice(&self.sent_at_ms.to_be_bytes());
        out.extend_from_slice(&self.ttl_ms.to_be_bytes());
        out.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    /// Decode, rejecting unknown types, reserved flag bits and length lies.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 18 {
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
        if bytes.len() != 18 + len {
            return Err(Error::MalformedState);
        }
        Ok(Content {
            content_type,
            flags,
            sent_at_ms,
            ttl_ms,
            body: bytes[18..].to_vec(),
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
    let cipher = XChaCha20Poly1305::new((&*cek).into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext)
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
    let plaintext = cipher
        .decrypt(XNonce::from_slice(&d.cek_nonce), ciphertext)
        .map_err(|_| Error::DecryptFailed)?;
    if plaintext.len() as u64 != d.plaintext_len {
        return Err(Error::DecryptFailed);
    }
    Ok(Zeroizing::new(plaintext))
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
        assert_eq!(Content::decode(&c.encode()).unwrap(), c);
        let mut bad = c.encode().to_vec();
        bad[1] |= 0b0100_0000;
        assert!(
            Content::decode(&bad).is_err(),
            "reserved flag bits MUST be zero"
        );
        let mut lie = c.encode().to_vec();
        lie.push(0);
        assert!(Content::decode(&lie).is_err());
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
