//! Sealed sender: the sender block of a first message and the relay's sender
//! certificates — PROTOCOL.md section 15.
//!
//! The sealed block carries the relay's certificate for the sender and the
//! sender's own binding signature over their agreement key. The first says
//! "the relay registered these keys under this username"; the second is what
//! stops the relay pairing someone's signing key with an agreement key of
//! its own (THREAT-MODEL.md T-27, T-28). Both are checked, in that order,
//! before the responder uses any key from the block.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, VerifyingKey};
use ephemera_wire::{SenderCertificate, CERT_MAX, SEALED_LEN};
use rand_core::{OsRng, RngCore};
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::IdentityPublic;

/// How long a certificate is valid (PROTOCOL.md 15.3).
pub const CERT_VALIDITY_SECS: u64 = 7 * 24 * 3600;
/// How long after expiry a recipient still accepts one: the relay's envelope
/// retention, since an honest message may wait that long.
pub const CERT_GRACE_SECS: u64 = 30 * 24 * 3600;
/// Plaintext of the sealed block: padded certificate and binding signature.
pub const BLOCK_LEN: usize = CERT_MAX + 64;

/// A verified sender: the certificate checked under the relay key and the
/// binding signature checked under the certified signing key.
#[derive(Debug, Clone)]
pub struct Sender {
    /// Username the relay registered these keys under.
    pub username: String,
    /// Ed25519 identity key.
    pub ik_sig: VerifyingKey,
    /// X25519 identity key, safe to use in PQXDH.
    pub ik_dh: PublicKey,
}

/// Verify a certificate's signature and expiry. Returns the certificate.
pub fn verify_certificate(
    cert: &[u8],
    relay_key: &VerifyingKey,
    now: u64,
) -> Result<SenderCertificate> {
    let (c, sig, used) =
        SenderCertificate::decode_prefix(cert).map_err(|_| Error::MalformedState)?;
    if used != cert.len() {
        return Err(Error::MalformedState);
    }
    relay_key
        .verify_strict(&c.signed_message(), &Signature::from_bytes(&sig))
        .map_err(|_| Error::BadSignature)?;
    if now > c.expires_at.saturating_add(CERT_GRACE_SECS) {
        return Err(Error::BadSignature);
    }
    Ok(c)
}

/// Seal `cert || ik_dh_sig` for a first message (PROTOCOL.md 15.4). `aad` is
/// every envelope byte before the sealed block.
pub fn seal(
    k_seal: &[u8; 32],
    aad: &[u8],
    cert: &[u8],
    ik_dh_sig: &Signature,
) -> Result<Box<[u8; SEALED_LEN]>> {
    if cert.len() > CERT_MAX {
        return Err(Error::MalformedState);
    }
    let mut block = Zeroizing::new([0u8; BLOCK_LEN]);
    block[..cert.len()].copy_from_slice(cert);
    block[CERT_MAX..].copy_from_slice(&ik_dh_sig.to_bytes());
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = XChaCha20Poly1305::new(k_seal.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: block.as_slice(),
                aad,
            },
        )
        .map_err(|_| Error::DecryptFailed)?;
    let mut out = Box::new([0u8; SEALED_LEN]);
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&ct);
    Ok(out)
}

/// Open a sealed block and run every check on its contents: the
/// certificate under the pinned relay key and its expiry, then the sender's
/// own binding signature over the certified agreement key.
pub fn open(
    k_seal: &[u8; 32],
    aad: &[u8],
    sealed: &[u8; SEALED_LEN],
    relay_key: &VerifyingKey,
    now: u64,
) -> Result<Sender> {
    let block = Zeroizing::new(
        XChaCha20Poly1305::new(k_seal.into())
            .decrypt(
                XNonce::from_slice(&sealed[..24]),
                Payload {
                    msg: &sealed[24..],
                    aad,
                },
            )
            .map_err(|_| Error::DecryptFailed)?,
    );
    let (_, _, used) =
        SenderCertificate::decode_prefix(&block[..CERT_MAX]).map_err(|_| Error::MalformedState)?;
    if block[used..CERT_MAX].iter().any(|&b| b != 0) {
        return Err(Error::MalformedState);
    }
    let c = verify_certificate(&block[..used], relay_key, now)?;
    let ik_sig = VerifyingKey::from_bytes(&c.ik_sig).map_err(|_| Error::MalformedKey)?;
    let ik_dh = PublicKey::from(c.ik_dh);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&block[CERT_MAX..]);
    IdentityPublic {
        sign: ik_sig,
        dh: ik_dh,
    }
    .verify_binding(&Signature::from_bytes(&sig))?;
    Ok(Sender {
        username: c.username,
        ik_sig,
        ik_dh,
    })
}
