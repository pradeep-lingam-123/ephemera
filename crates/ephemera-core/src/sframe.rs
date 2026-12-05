//! SFrame (RFC 9605) key schedule and header codec for call media.
//!
//! Cipher suite `AES_128_GCM_SHA256_128` (0x0004). The per-frame AEAD runs
//! in the browser's WebCrypto inside an encoded-transform worker, because it
//! has to keep up with 50 audio frames and 30 video frames a second. This
//! module owns everything that decides *which* key: the base key, the
//! RFC 9605 derivation, and the header layout. The test module carries a
//! reference AEAD so the whole pipeline is checked against the RFC's test
//! vector (PROTOCOL.md 13).
//!
//! Base keys never come from DTLS or from anything the relay or TURN server
//! supplies (T-15). Each side generates a 32-byte call secret and sends it
//! only inside a ratchet-encrypted call message, so the media key inherits
//! the session's authentication and forward secrecy.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// `AES_128_GCM_SHA256_128`.
pub const CIPHER_SUITE: u16 = 0x0004;
/// AEAD key length, `Nk`.
pub const KEY_LEN: usize = 16;
/// AEAD nonce length, `Nn`.
pub const NONCE_LEN: usize = 12;
/// Tag length, `Nt`.
pub const TAG_LEN: usize = 16;
/// Length of the per-call secret each side contributes.
pub const CALL_SECRET_LEN: usize = 32;
/// Length of a call id.
pub const CALL_ID_LEN: usize = 16;
/// HKDF info binding a call secret to SFrame use in this protocol.
pub const CTX_SFRAME: &[u8] = b"ephemera_sframe_v1";

/// KID assignment (PROTOCOL.md 13.3). Every (sender, track kind) pair has its
/// own KID, so its own key and salt, so two encoders with independent
/// counters can never produce the same nonce under the same key.
pub fn kid(callee: bool, video: bool) -> u64 {
    (u64::from(callee) << 1) | u64::from(video)
}

/// The SFrame base key for one sender's media in one call:
/// `HKDF-SHA-256(salt = call_id, ikm = call_secret, info = CTX_SFRAME)`.
pub fn base_key(
    call_secret: &[u8; CALL_SECRET_LEN],
    call_id: &[u8; CALL_ID_LEN],
) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(Some(call_id), call_secret);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(CTX_SFRAME, out.as_mut())
        .expect("16 bytes is a valid HKDF-SHA-256 length");
    out
}

/// RFC 9605 section 4.4.2, `derive_key_salt`.
pub fn derive_key_salt(base_key: &[u8], kid: u64) -> (Zeroizing<[u8; KEY_LEN]>, [u8; NONCE_LEN]) {
    let hk = Hkdf::<Sha256>::new(Some(&[]), base_key);
    let label = |what: &[u8]| {
        let mut l = Vec::with_capacity(what.len() + 10);
        l.extend_from_slice(what);
        l.extend_from_slice(&kid.to_be_bytes());
        l.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
        l
    };
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let mut salt = [0u8; NONCE_LEN];
    hk.expand(&label(b"SFrame 1.0 Secret key "), key.as_mut())
        .expect("valid length");
    hk.expand(&label(b"SFrame 1.0 Secret salt "), &mut salt)
        .expect("valid length");
    (key, salt)
}

/// `nonce = salt XOR encode_big_endian(CTR, Nn)`.
pub fn nonce(salt: &[u8; NONCE_LEN], ctr: u64) -> [u8; NONCE_LEN] {
    let mut n = *salt;
    for (b, c) in n[NONCE_LEN - 8..].iter_mut().zip(ctr.to_be_bytes()) {
        *b ^= c;
    }
    n
}

fn min_be(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
    bytes[skip..].to_vec()
}

/// RFC 9605 section 4.3. Values below 8 sit in the config byte; larger ones
/// follow it in the minimum number of big-endian bytes.
pub fn encode_header(kid: u64, ctr: u64) -> Vec<u8> {
    let mut config = 0u8;
    let mut tail = Vec::new();
    if kid < 8 {
        config |= (kid as u8) << 4;
    } else {
        let k = min_be(kid);
        config |= 0x80 | (((k.len() - 1) as u8) << 4);
        tail.extend_from_slice(&k);
    }
    if ctr < 8 {
        config |= ctr as u8;
    } else {
        let c = min_be(ctr);
        config |= 0x08 | ((c.len() - 1) as u8);
        tail.extend_from_slice(&c);
    }
    let mut out = vec![config];
    out.extend_from_slice(&tail);
    out
}

/// Parse a header. Returns `(kid, ctr, header_len)`.
pub fn decode_header(bytes: &[u8]) -> Result<(u64, u64, usize)> {
    let config = *bytes.first().ok_or(Error::MalformedState)?;
    let mut pos = 1;
    let mut field = |extended: bool, value: u8| -> Result<u64> {
        if !extended {
            return Ok(u64::from(value));
        }
        let len = usize::from(value) + 1;
        let raw = bytes.get(pos..pos + len).ok_or(Error::MalformedState)?;
        pos += len;
        Ok(raw.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
    };
    let kid = field(config & 0x80 != 0, (config >> 4) & 0x07)?;
    let ctr = field(config & 0x08 != 0, config & 0x07)?;
    Ok((kid, ctr, pos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::Aes128Gcm;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// Reference SFrame encryption (RFC 9605 section 4.4.3).
    fn encrypt(base: &[u8], kid: u64, ctr: u64, metadata: &[u8], pt: &[u8]) -> Vec<u8> {
        let (key, salt) = derive_key_salt(base, kid);
        let header = encode_header(kid, ctr);
        let mut aad = header.clone();
        aad.extend_from_slice(metadata);
        let ct = Aes128Gcm::new_from_slice(key.as_ref())
            .unwrap()
            .encrypt(&nonce(&salt, ctr).into(), Payload { msg: pt, aad: &aad })
            .unwrap();
        [header, ct].concat()
    }

    fn decrypt(base: &[u8], metadata: &[u8], frame: &[u8]) -> Option<Vec<u8>> {
        let (kid, ctr, len) = decode_header(frame).ok()?;
        let (key, salt) = derive_key_salt(base, kid);
        let mut aad = frame[..len].to_vec();
        aad.extend_from_slice(metadata);
        Aes128Gcm::new_from_slice(key.as_ref())
            .unwrap()
            .decrypt(
                &nonce(&salt, ctr).into(),
                Payload {
                    msg: &frame[len..],
                    aad: &aad,
                },
            )
            .ok()
    }

    /// RFC 9605 Appendix C.3, cipher suite 0x0004, every intermediate value.
    #[test]
    fn rfc9605_c3_aes_128_gcm_vector() {
        let base = h("000102030405060708090a0b0c0d0e0f");
        let (key, salt) = derive_key_salt(&base, 0x123);
        assert_eq!(key.as_ref(), &h("d34f547f4ca4f9a7447006fe7fcbf768")[..]);
        assert_eq!(salt.to_vec(), h("75234edefe07819026751816"));
        assert_eq!(nonce(&salt, 0x4567).to_vec(), h("75234edefe07819026755d71"));
        let metadata = h("4945544620534672616d65205747");
        let pt = h("64726166742d696574662d736672616d652d656e63");
        let ct = encrypt(&base, 0x123, 0x4567, &metadata, &pt);
        assert_eq!(
            ct,
            h("9901234567b7412c2513a1b66dbb48841bbaf17f598751176ad847681a69c6d0b091c07018ce4adb34eb")
        );
        assert_eq!(decrypt(&base, &metadata, &ct).unwrap(), pt);
    }

    /// RFC 9605 Appendix C.1 samples, plus round trips at every boundary.
    #[test]
    fn header_codec() {
        assert_eq!(encode_header(0, 0), h("00"));
        assert_eq!(encode_header(1, 1), h("11"));
        assert_eq!(encode_header(0xff, 0), h("80ff"));
        assert_eq!(encode_header(0x123, 0x4567), h("9901234567"));
        for kid in [0, 7, 8, 0xff, 0x100, u64::MAX] {
            for ctr in [0, 7, 8, 0xffff, 1 << 40, u64::MAX] {
                let hdr = encode_header(kid, ctr);
                assert_eq!(decode_header(&hdr).unwrap(), (kid, ctr, hdr.len()));
            }
        }
        assert!(decode_header(&[]).is_err());
        assert!(decode_header(&h("99")).is_err()); // promises 4 more bytes
    }

    #[test]
    fn tampering_and_wrong_keys_fail() {
        let secret = [7u8; 32];
        let call = [9u8; 16];
        let base = base_key(&secret, &call);
        let frame = encrypt(base.as_ref(), kid(false, true), 42, b"vp8hdr", b"media");
        assert_eq!(decrypt(base.as_ref(), b"vp8hdr", &frame).unwrap(), b"media");
        // Clear codec bytes are authenticated.
        assert!(decrypt(base.as_ref(), b"vp8hdX", &frame).is_none());
        // Another call id, another key.
        let other = base_key(&secret, &[8u8; 16]);
        assert!(decrypt(other.as_ref(), b"vp8hdr", &frame).is_none());
        let mut bad = frame.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(decrypt(base.as_ref(), b"vp8hdr", &bad).is_none());
    }

    #[test]
    fn kids_are_distinct_per_sender_and_kind() {
        let all = [
            kid(false, false),
            kid(false, true),
            kid(true, false),
            kid(true, true),
        ];
        let mut sorted = all.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 4);
        assert!(all.iter().all(|&k| k < 8), "one-byte headers");
    }
}
