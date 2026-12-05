//! X3DH key agreement — PROTOCOL.md section 4.
//!
//! Every Diffie-Hellman output is held in a [`Zeroizing`] wrapper and wiped
//! when it goes out of scope, and the concatenation buffer is allocated once
//! at its maximum size so it never reallocates. A reallocation frees the old
//! buffer without wiping it, which would leave partial key material in freed
//! heap memory (T-8, CRYPTO-INVENTORY.md F-1).
use ed25519_dalek::VerifyingKey;
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::kdf::{RootKey, INFO_X3DH};
use crate::keys::{IdentityKeyPair, OneTimePreKey, PreKeyBundle, SignedPreKey};

/// The 32-byte 0xFF prefix that domain-separates X25519 X3DH from other
/// protocols sharing the curve (PROTOCOL.md 4).
pub const F_PREFIX: [u8; 32] = [0xFF; 32];

/// Parameters the initiator must transmit so the responder can reconstruct the
/// same shared secret.
#[derive(Clone, Debug)]
pub struct InitialMessage {
    /// Initiator's ephemeral public key.
    pub ek_a: PublicKey,
    /// Which signed prekey was used.
    pub spk_id: u32,
    /// Which one-time prekey was used, or `keys::OPK_NONE`.
    pub opk_id: u32,
}

/// Compute `AD_ident` — PROTOCOL.md 4.1.
///
/// Ordering is always initiator first, so both parties derive identical bytes
/// regardless of which direction a message travels.
pub fn associated_data(initiator: &VerifyingKey, responder: &VerifyingKey) -> [u8; 64] {
    let mut ad = [0u8; 64];
    ad[..32].copy_from_slice(initiator.as_bytes());
    ad[32..].copy_from_slice(responder.as_bytes());
    ad
}

/// Reject the all-zero DH output produced by low-order points.
pub fn check_dh(out: &[u8; 32]) -> Result<()> {
    if out.iter().all(|b| *b == 0) {
        return Err(Error::DegenerateDh);
    }
    Ok(())
}

/// Largest possible `dh_concat`: `F || DH1 || DH2 || DH3 || DH4`.
pub const DH_CONCAT_MAX: usize = 32 * 5;

/// Derive `SK` from the concatenated DH outputs.
///
/// `dh_concat` must already contain `F_PREFIX || DH1 || DH2 || DH3 [|| DH4]`.
/// The caller owns the buffer and is responsible for wiping it, which
/// [`Zeroizing`] does on drop.
pub fn derive_sk(dh_concat: &[u8]) -> RootKey {
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), dh_concat);
    let mut sk = [0u8; 32];
    hk.expand(INFO_X3DH, &mut sk)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    let root = RootKey(sk);
    sk.zeroize();
    root
}

/// A pre-sized, self-wiping buffer for the DH concatenation.
fn concat_buffer() -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(DH_CONCAT_MAX));
    buf.extend_from_slice(&F_PREFIX);
    buf
}

/// Initiator side of X3DH.
///
/// Verifies the bundle first (T-4), then computes DH1 to DH3, and DH4 when
/// the bundle carries a one-time prekey.
pub fn initiate(
    identity: &IdentityKeyPair,
    bundle: &PreKeyBundle,
) -> Result<(RootKey, InitialMessage)> {
    bundle.verify()?;
    let ek_a = StaticSecret::random_from_rng(OsRng);

    let mut dh_concat = concat_buffer();
    dh_concat.extend_from_slice(&agree(&identity.dh, &bundle.spk_pub)?[..]);
    dh_concat.extend_from_slice(&agree(&ek_a, &bundle.identity.dh)?[..]);
    dh_concat.extend_from_slice(&agree(&ek_a, &bundle.spk_pub)?[..]);
    if let Some(opk) = &bundle.opk_pub {
        dh_concat.extend_from_slice(&agree(&ek_a, opk)?[..]);
    }
    debug_assert!(
        dh_concat.capacity() == DH_CONCAT_MAX,
        "buffer must not reallocate"
    );

    let sk = derive_sk(&dh_concat);

    Ok((
        sk,
        InitialMessage {
            ek_a: PublicKey::from(&ek_a),
            spk_id: bundle.spk_id,
            opk_id: bundle.opk_id,
        },
    ))
}

/// Responder side of X3DH.
///
/// Reproduces the same DH values from the private counterparts, in the same
/// order. Replay checks on `opk_id` and `ek_a` (PROTOCOL.md 4.2) are the
/// caller's job, because they need persistent state this crate does not hold.
pub fn respond(
    identity: &IdentityKeyPair,
    spk: &SignedPreKey,
    opk: Option<&OneTimePreKey>,
    initiator_ik_dh: &PublicKey,
    initial: &InitialMessage,
) -> Result<RootKey> {
    let mut dh_concat = concat_buffer();
    dh_concat.extend_from_slice(&agree(&spk.secret, initiator_ik_dh)?[..]);
    dh_concat.extend_from_slice(&agree(&identity.dh, &initial.ek_a)?[..]);
    dh_concat.extend_from_slice(&agree(&spk.secret, &initial.ek_a)?[..]);
    if let Some(opk) = opk {
        dh_concat.extend_from_slice(&agree(&opk.secret, &initial.ek_a)?[..]);
    }
    debug_assert!(
        dh_concat.capacity() == DH_CONCAT_MAX,
        "buffer must not reallocate"
    );

    Ok(derive_sk(&dh_concat))
}

/// Perform one X25519 agreement and reject the all-zero output.
///
/// The result is wiped when dropped. `x25519-dalek` already zeroises its own
/// `SharedSecret`, so the only copy left is the one returned here.
pub fn agree(secret: &StaticSecret, public: &PublicKey) -> Result<Zeroizing<[u8; 32]>> {
    let shared = secret.diffie_hellman(public);
    let out = Zeroizing::new(*shared.as_bytes());
    check_dh(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKeyPair;

    #[test]
    fn associated_data_is_order_sensitive() {
        let a = IdentityKeyPair::generate().public().sign;
        let b = IdentityKeyPair::generate().public().sign;
        assert_ne!(associated_data(&a, &b), associated_data(&b, &a));
    }

    #[test]
    fn degenerate_dh_is_rejected() {
        assert!(check_dh(&[0u8; 32]).is_err());
        assert!(check_dh(&[1u8; 32]).is_ok());
    }
}
