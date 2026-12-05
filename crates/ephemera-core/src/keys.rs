//! Identity keys, prekeys, and the signatures binding them together.
//!
//! PROTOCOL.md sections 1.1 and 3. Split identity keys: Ed25519 for signing,
//! X25519 for agreement, bound by a self-signature. See 1.1 for why this
//! differs from Signal's single-key XEdDSA approach.
//!
//! From protocol v0.4 every bundle also carries one signed ML-KEM-768 prekey
//! (PROTOCOL.md 3.3), so session establishment is hybrid post-quantum.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kem::{self, KemPublicKey, KemSecretKey};

/// 32 bytes from the OS random source, wiped when dropped.
///
/// All key generation goes through here rather than the dalek crates'
/// `random_from_rng` / `generate`, which take whatever `rand_core` version
/// that dalek release was built against. Building a key from 32 random bytes
/// is exactly what those functions do internally (X25519 clamps at use;
/// an Ed25519 secret key is a 32-byte seed), so the keys are identical in
/// distribution and our RNG stays independent of dalek's.
pub(crate) fn random32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(b.as_mut());
    b
}

/// A fresh X25519 secret.
pub(crate) fn random_x25519() -> StaticSecret {
    StaticSecret::from(*random32())
}

/// Domain separation for the identity-DH binding signature.
pub const CTX_IKDH: &[u8] = b"ephemera_ikdh_v1";
/// Domain separation for signed prekey signatures.
pub const CTX_SPK: &[u8] = b"ephemera_spk_v1";
/// Domain separation for ML-KEM prekey signatures (PROTOCOL.md 3.3).
pub const CTX_PQPK: &[u8] = b"ephemera_pqpk_v1";
/// Sentinel meaning no one-time prekey was available.
pub const OPK_NONE: u32 = 0xFFFF_FFFF;

/// Which pool a post-quantum prekey came from. Signed into the prekey's
/// signature so a last-resort key can never be passed off as one-time, or the
/// reverse (PQXDH analysis, key confusion).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PqKind {
    /// Reused until rotated with the signed prekey; served when the one-time
    /// pool is empty.
    LastResort = 0x01,
    /// Served once and deleted.
    OneTime = 0x02,
}

impl PqKind {
    /// Parse the wire byte.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(PqKind::LastResort),
            0x02 => Ok(PqKind::OneTime),
            _ => Err(Error::MalformedKey),
        }
    }
}

fn pq_signed_message(kind: PqKind, id: u32, public: &KemPublicKey) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CTX_PQPK.len() + 1 + 4 + kem::PUBLIC_KEY_LEN);
    msg.extend_from_slice(CTX_PQPK);
    msg.push(kind as u8);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&public.0[..]);
    msg
}

/// A full local identity: the two long-term private keys.
pub struct IdentityKeyPair {
    /// Ed25519 signing key. This is the canonical identity.
    pub sign: SigningKey,
    /// X25519 agreement key, bound to `sign` by [`IdentityKeyPair::bind_dh`].
    pub dh: StaticSecret,
}

/// The public half of an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityPublic {
    /// Ed25519 verifying key.
    pub sign: VerifyingKey,
    /// X25519 public agreement key.
    pub dh: PublicKey,
}

impl IdentityKeyPair {
    /// Generate a fresh identity from the OS random source.
    pub fn generate() -> Self {
        IdentityKeyPair {
            sign: SigningKey::from_bytes(&random32()),
            dh: random_x25519(),
        }
    }

    /// The public half.
    pub fn public(&self) -> IdentityPublic {
        IdentityPublic {
            sign: self.sign.verifying_key(),
            dh: PublicKey::from(&self.dh),
        }
    }

    /// Produce the signature binding the X25519 key to the Ed25519 identity.
    pub fn bind_dh(&self) -> Signature {
        let mut msg = Vec::with_capacity(CTX_IKDH.len() + 32);
        msg.extend_from_slice(CTX_IKDH);
        msg.extend_from_slice(PublicKey::from(&self.dh).as_bytes());
        self.sign.sign(&msg)
    }

    /// Sign a prekey so recipients can verify it came from this identity.
    pub fn sign_prekey(&self, id: u32, prekey: &PublicKey) -> Signature {
        let mut msg = Vec::with_capacity(CTX_SPK.len() + 4 + 32);
        msg.extend_from_slice(CTX_SPK);
        msg.extend_from_slice(&id.to_be_bytes());
        msg.extend_from_slice(prekey.as_bytes());
        self.sign.sign(&msg)
    }

    /// Sign an ML-KEM prekey, binding its kind and id (PROTOCOL.md 3.3).
    pub fn sign_pq_prekey(&self, kind: PqKind, id: u32, prekey: &KemPublicKey) -> Signature {
        self.sign.sign(&pq_signed_message(kind, id, prekey))
    }
}

impl IdentityPublic {
    /// Verify that `dh` is genuinely bound to `sign`.
    ///
    /// Uses `verify_strict`, which rejects small-order ("weak") public keys
    /// and non-canonical signatures. A weak key can produce a signature that
    /// verifies for almost any message, and every key checked here arrives
    /// from the untrusted relay (CRYPTO-INVENTORY.md F-2).
    ///
    /// Clients MUST call this before using `dh` in any agreement. Skipping it
    /// hands a malicious relay a substitution attack (T-1).
    pub fn verify_binding(&self, sig: &Signature) -> Result<()> {
        let mut msg = Vec::with_capacity(CTX_IKDH.len() + 32);
        msg.extend_from_slice(CTX_IKDH);
        msg.extend_from_slice(self.dh.as_bytes());
        self.sign
            .verify_strict(&msg, sig)
            .map_err(|_| Error::BadSignature)
    }

    /// Verify an ML-KEM prekey signature, including its kind and id (T-25).
    pub fn verify_pq_prekey(
        &self,
        kind: PqKind,
        id: u32,
        prekey: &KemPublicKey,
        sig: &Signature,
    ) -> Result<()> {
        self.sign
            .verify_strict(&pq_signed_message(kind, id, prekey), sig)
            .map_err(|_| Error::BadSignature)
    }

    /// Verify a signed prekey against this identity (T-4).
    pub fn verify_prekey(&self, id: u32, prekey: &PublicKey, sig: &Signature) -> Result<()> {
        let mut msg = Vec::with_capacity(CTX_SPK.len() + 4 + 32);
        msg.extend_from_slice(CTX_SPK);
        msg.extend_from_slice(&id.to_be_bytes());
        msg.extend_from_slice(prekey.as_bytes());
        self.sign
            .verify_strict(&msg, sig)
            .map_err(|_| Error::BadSignature)
    }
}

/// A rotated signed prekey with its private half.
pub struct SignedPreKey {
    /// Identifier referenced by initiators.
    pub id: u32,
    /// Private half.
    pub secret: StaticSecret,
    /// Signature over `(CTX_SPK || id || public)`.
    pub signature: Signature,
}

impl SignedPreKey {
    /// Generate and sign a new signed prekey.
    pub fn generate(id: u32, identity: &IdentityKeyPair) -> Self {
        let secret = random_x25519();
        let public = PublicKey::from(&secret);
        let signature = identity.sign_prekey(id, &public);
        SignedPreKey {
            id,
            secret,
            signature,
        }
    }

    /// The public half.
    pub fn public(&self) -> PublicKey {
        PublicKey::from(&self.secret)
    }
}

/// A one-time prekey, deleted on first use.
pub struct OneTimePreKey {
    /// Identifier referenced by initiators.
    pub id: u32,
    /// Private half.
    pub secret: StaticSecret,
}

impl OneTimePreKey {
    /// Generate a batch of one-time prekeys with sequential identifiers.
    pub fn generate_batch(start_id: u32, count: u32) -> Vec<Self> {
        (0..count)
            .map(|i| OneTimePreKey {
                id: start_id + i,
                secret: random_x25519(),
            })
            .collect()
    }

    /// The public half.
    pub fn public(&self) -> PublicKey {
        PublicKey::from(&self.secret)
    }
}

/// A signed ML-KEM-768 prekey with its decapsulation key (PROTOCOL.md 3.3).
pub struct PqPreKey {
    /// Identifier referenced by initiators. Unique across both kinds.
    pub id: u32,
    /// Last-resort or one-time.
    pub kind: PqKind,
    /// Decapsulation key, wiped on drop.
    pub secret: KemSecretKey,
    /// Encapsulation key.
    pub public: KemPublicKey,
    /// Signature over `(CTX_PQPK || kind || id || public)`.
    pub signature: Signature,
}

impl PqPreKey {
    /// Generate and sign one ML-KEM prekey.
    pub fn generate(id: u32, kind: PqKind, identity: &IdentityKeyPair) -> Self {
        let (secret, public) = kem::generate();
        let signature = identity.sign_pq_prekey(kind, id, &public);
        PqPreKey {
            id,
            kind,
            secret,
            public,
            signature,
        }
    }

    /// Generate a batch of one-time ML-KEM prekeys with sequential ids.
    pub fn generate_batch(start_id: u32, count: u32, identity: &IdentityKeyPair) -> Vec<Self> {
        (0..count)
            .map(|i| PqPreKey::generate(start_id + i, PqKind::OneTime, identity))
            .collect()
    }
}

/// The public bundle an initiator fetches from the relay (PROTOCOL.md 3.2).
///
/// Every field here arrives from an untrusted server and must be verified
/// before use.
#[derive(Clone)]
pub struct PreKeyBundle {
    /// Claimed identity of the recipient.
    pub identity: IdentityPublic,
    /// Signature binding `identity.dh` to `identity.sign`.
    pub identity_binding: Signature,
    /// Signed prekey identifier.
    pub spk_id: u32,
    /// Signed prekey public.
    pub spk_pub: PublicKey,
    /// Signature over the signed prekey.
    pub spk_sig: Signature,
    /// One-time prekey identifier, or [`OPK_NONE`].
    pub opk_id: u32,
    /// One-time prekey public, `None` when unavailable.
    pub opk_pub: Option<PublicKey>,
    /// ML-KEM prekey identifier. Always present from v0.4: there is no
    /// classical fallback (T-24).
    pub pq_id: u32,
    /// Whether the ML-KEM prekey is one-time or last-resort.
    pub pq_kind: PqKind,
    /// ML-KEM-768 encapsulation key.
    pub pq_pub: KemPublicKey,
    /// Signature over the ML-KEM prekey.
    pub pq_sig: Signature,
}

impl PreKeyBundle {
    /// Verify every signature in the bundle.
    ///
    /// Returns `Ok(())` only if the identity binding and the signed prekey both
    /// verify. Note this proves the bundle is internally consistent; it proves
    /// nothing about whether `identity` is the person you meant to talk to.
    /// That is what safety numbers are for (PROTOCOL.md 9).
    pub fn verify(&self) -> Result<()> {
        if (self.opk_id == OPK_NONE) != self.opk_pub.is_none() {
            return Err(Error::MalformedKey);
        }
        self.identity.verify_binding(&self.identity_binding)?;
        self.identity
            .verify_prekey(self.spk_id, &self.spk_pub, &self.spk_sig)?;
        self.identity
            .verify_pq_prekey(self.pq_kind, self.pq_id, &self.pq_pub, &self.pq_sig)?;
        Ok(())
    }

    /// Whether this bundle forces the weaker three-DH X3DH variant (T-2).
    ///
    /// Callers MUST surface this to the user interface rather than proceeding
    /// silently.
    pub fn is_reduced_forward_secrecy(&self) -> bool {
        self.opk_id == OPK_NONE || self.opk_pub.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_binding_roundtrips() {
        let id = IdentityKeyPair::generate();
        let sig = id.bind_dh();
        assert!(id.public().verify_binding(&sig).is_ok());
    }

    #[test]
    fn binding_from_another_identity_is_rejected() {
        let a = IdentityKeyPair::generate();
        let b = IdentityKeyPair::generate();
        assert!(a.public().verify_binding(&b.bind_dh()).is_err());
    }

    #[test]
    fn prekey_signature_roundtrips() {
        let id = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(42, &id);
        assert!(id
            .public()
            .verify_prekey(42, &spk.public(), &spk.signature)
            .is_ok());
    }

    #[test]
    fn prekey_signature_is_bound_to_its_id() {
        let id = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(42, &id);
        assert!(
            id.public()
                .verify_prekey(43, &spk.public(), &spk.signature)
                .is_err(),
            "swapping the prekey id must invalidate the signature"
        );
    }

    #[test]
    fn pq_prekey_signature_binds_kind_and_id() {
        let id = IdentityKeyPair::generate();
        let pq = PqPreKey::generate(7, PqKind::OneTime, &id);
        let public = id.public();
        assert!(public
            .verify_pq_prekey(PqKind::OneTime, 7, &pq.public, &pq.signature)
            .is_ok());
        assert!(
            public
                .verify_pq_prekey(PqKind::LastResort, 7, &pq.public, &pq.signature)
                .is_err(),
            "a one-time key must not verify as last-resort"
        );
        assert!(public
            .verify_pq_prekey(PqKind::OneTime, 8, &pq.public, &pq.signature)
            .is_err());
    }

    #[test]
    fn batch_ids_are_sequential_and_keys_distinct() {
        let batch = OneTimePreKey::generate_batch(100, 5);
        assert_eq!(batch.len(), 5);
        assert_eq!(batch[0].id, 100);
        assert_eq!(batch[4].id, 104);
        assert_ne!(batch[0].public().as_bytes(), batch[1].public().as_bytes());
    }
}
