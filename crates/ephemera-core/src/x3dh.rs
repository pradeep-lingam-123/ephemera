//! PQXDH key agreement: X3DH plus one ML-KEM-768 encapsulation —
//! PROTOCOL.md section 4.
//!
//! `SK = HKDF(F || DH1 || DH2 || DH3 [|| DH4] || SS)`. An attacker has to
//! break X25519 *and* ML-KEM to recover `SK`, so a recording made today stays
//! sealed against a future quantum computer (THREAT-MODEL.md T-23), and the
//! protocol is never weaker than classical X3DH if ML-KEM falls.
//!
//! Every Diffie-Hellman output and the KEM shared secret are held in
//! [`Zeroizing`] wrappers and wiped when they go out of scope. The
//! concatenation buffer is allocated once at its maximum size so it never
//! reallocates: a reallocation frees the old buffer without wiping it, which
//! would leave partial key material in freed heap memory (T-8,
//! CRYPTO-INVENTORY.md F-1).

use std::collections::{HashSet, VecDeque};

use ed25519_dalek::VerifyingKey;
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::kdf::{RootKey, INFO_PQXDH};
use crate::kem::{self, KemCiphertext};
use crate::keys::{
    IdentityKeyPair, OneTimePreKey, PqKind, PqPreKey, PreKeyBundle, SignedPreKey, OPK_NONE,
};

/// The 32-byte 0xFF prefix that domain-separates X25519 X3DH from other
/// protocols sharing the curve (PROTOCOL.md 4).
pub const F_PREFIX: [u8; 32] = [0xFF; 32];

/// Largest possible key material: `F || DH1 || DH2 || DH3 || DH4 || SS`.
pub const IKM_MAX: usize = 32 * 6;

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
    /// Which ML-KEM prekey was encapsulated to.
    pub pq_id: u32,
    /// The ML-KEM ciphertext.
    pub pq_ct: KemCiphertext,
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

/// Derive `SK` from the concatenated key material.
///
/// `ikm` must already contain `F_PREFIX || DH1 || DH2 || DH3 [|| DH4] || SS`.
/// The caller owns the buffer and is responsible for wiping it, which
/// [`Zeroizing`] does on drop.
pub fn derive_sk(ikm: &[u8]) -> RootKey {
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), ikm);
    let mut sk = [0u8; 32];
    hk.expand(INFO_PQXDH, &mut sk)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    let root = RootKey(sk);
    sk.zeroize();
    root
}

/// A pre-sized, self-wiping buffer for the key material.
fn ikm_buffer() -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(IKM_MAX));
    buf.extend_from_slice(&F_PREFIX);
    buf
}

/// Initiator side of PQXDH.
///
/// Verifies every signature in the bundle first (T-4, T-24), then computes
/// DH1 to DH3, DH4 when the bundle carries a one-time prekey, and finally
/// encapsulates to the bundle's ML-KEM prekey.
pub fn initiate(
    identity: &IdentityKeyPair,
    bundle: &PreKeyBundle,
) -> Result<(RootKey, InitialMessage)> {
    bundle.verify()?;
    let ek_a = StaticSecret::random_from_rng(OsRng);

    let mut ikm = ikm_buffer();
    ikm.extend_from_slice(&agree(&identity.dh, &bundle.spk_pub)?[..]);
    ikm.extend_from_slice(&agree(&ek_a, &bundle.identity.dh)?[..]);
    ikm.extend_from_slice(&agree(&ek_a, &bundle.spk_pub)?[..]);
    if let Some(opk) = &bundle.opk_pub {
        ikm.extend_from_slice(&agree(&ek_a, opk)?[..]);
    }
    let (pq_ct, ss) = kem::encapsulate(&bundle.pq_pub)?;
    ikm.extend_from_slice(&ss[..]);
    debug_assert!(ikm.capacity() == IKM_MAX, "buffer must not reallocate");

    let sk = derive_sk(&ikm);

    Ok((
        sk,
        InitialMessage {
            ek_a: PublicKey::from(&ek_a),
            spk_id: bundle.spk_id,
            opk_id: bundle.opk_id,
            pq_id: bundle.pq_id,
            pq_ct,
        },
    ))
}

/// Responder side of PQXDH.
///
/// Reproduces the same DH values from the private counterparts, in the same
/// order, then decapsulates. Call [`ReplayGuard::admit`] first: the replay
/// checks on `ek_a`, `opk_id` and `pq_id` (PROTOCOL.md 4.2) need state that
/// lives with the caller.
pub fn respond(
    identity: &IdentityKeyPair,
    spk: &SignedPreKey,
    opk: Option<&OneTimePreKey>,
    pq: &PqPreKey,
    initiator_ik_dh: &PublicKey,
    initial: &InitialMessage,
) -> Result<RootKey> {
    if pq.id != initial.pq_id {
        return Err(Error::MalformedKey);
    }
    let mut ikm = ikm_buffer();
    ikm.extend_from_slice(&agree(&spk.secret, initiator_ik_dh)?[..]);
    ikm.extend_from_slice(&agree(&identity.dh, &initial.ek_a)?[..]);
    ikm.extend_from_slice(&agree(&spk.secret, &initial.ek_a)?[..]);
    if let Some(opk) = opk {
        ikm.extend_from_slice(&agree(&opk.secret, &initial.ek_a)?[..]);
    }
    let ss = kem::decapsulate(&pq.secret, &initial.pq_ct);
    ikm.extend_from_slice(&ss[..]);
    debug_assert!(ikm.capacity() == IKM_MAX, "buffer must not reallocate");

    Ok(derive_sk(&ikm))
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

/// How many initiator ephemeral keys the replay guard remembers
/// (PROTOCOL.md 4.2).
pub const REPLAY_WINDOW: usize = 10_000;

/// Responder-side replay defence for initial messages (T-3).
///
/// Rejects a repeated `EK_A` within the last [`REPLAY_WINDOW`] sessions, and
/// any one-time prekey id, classical or post-quantum, that was already
/// consumed. Pure data: the client persists it with the rest of its state.
#[derive(Clone, Default, Debug)]
pub struct ReplayGuard {
    seen_ek: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
    consumed_opk: HashSet<u32>,
    consumed_pq: HashSet<u32>,
}

impl ReplayGuard {
    /// An empty guard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Check an initial message and, if it is fresh, record it.
    ///
    /// Nothing is recorded on rejection. `pq_kind` is the kind of the stored
    /// prekey that `initial.pq_id` names: last-resort keys are reusable by
    /// design, so only one-time ids are tracked.
    pub fn admit(&mut self, initial: &InitialMessage, pq_kind: PqKind) -> Result<()> {
        let ek = *initial.ek_a.as_bytes();
        if self.seen_ek.contains(&ek) {
            return Err(Error::ReplayedInitial);
        }
        let uses_opk = initial.opk_id != OPK_NONE;
        if uses_opk && self.consumed_opk.contains(&initial.opk_id) {
            return Err(Error::PrekeyConsumed);
        }
        if pq_kind == PqKind::OneTime && self.consumed_pq.contains(&initial.pq_id) {
            return Err(Error::PrekeyConsumed);
        }

        self.seen_ek.insert(ek);
        self.order.push_back(ek);
        while self.order.len() > REPLAY_WINDOW {
            if let Some(old) = self.order.pop_front() {
                self.seen_ek.remove(&old);
            }
        }
        if uses_opk {
            self.consumed_opk.insert(initial.opk_id);
        }
        if pq_kind == PqKind::OneTime {
            self.consumed_pq.insert(initial.pq_id);
        }
        Ok(())
    }

    /// Ephemeral keys remembered, oldest first. For persistence.
    pub fn seen_ephemerals(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.order.iter()
    }

    /// Consumed one-time prekey ids, classical then post-quantum, sorted. For
    /// persistence.
    pub fn consumed_ids(&self) -> (Vec<u32>, Vec<u32>) {
        let mut a: Vec<u32> = self.consumed_opk.iter().copied().collect();
        let mut b: Vec<u32> = self.consumed_pq.iter().copied().collect();
        a.sort_unstable();
        b.sort_unstable();
        (a, b)
    }

    /// Rebuild from persisted parts.
    pub fn from_parts(
        ephemerals: Vec<[u8; 32]>,
        consumed_opk: Vec<u32>,
        consumed_pq: Vec<u32>,
    ) -> Self {
        let mut g = ReplayGuard::new();
        for ek in ephemerals {
            if g.seen_ek.insert(ek) {
                g.order.push_back(ek);
            }
        }
        g.consumed_opk = consumed_opk.into_iter().collect();
        g.consumed_pq = consumed_pq.into_iter().collect();
        g
    }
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
