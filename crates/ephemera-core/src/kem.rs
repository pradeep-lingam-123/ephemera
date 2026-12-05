//! ML-KEM-768 (FIPS 203) for the post-quantum half of PQXDH — PROTOCOL.md 4.
//!
//! A thin wrapper around `libcrux-ml-kem`, which is formally verified with
//! hax and F*. Nothing here implements lattice arithmetic. The wrapper only
//! fixes sizes, supplies randomness from the OS, validates public keys as
//! FIPS 203 requires before encapsulation, and keeps secrets in self-wiping
//! storage.
//!
//! Limitation: `libcrux` does not wipe its own key types on drop, so a copy of
//! a decapsulation key built for one call lives on the stack until it is
//! overwritten. Our long-lived copy is always the zeroising one below.

use libcrux_ml_kem::mlkem768;
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// Encapsulation (public) key length.
pub const PUBLIC_KEY_LEN: usize = 1184;
/// Decapsulation (secret) key length.
pub const SECRET_KEY_LEN: usize = 2400;
/// Ciphertext length.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Shared secret length.
pub const SHARED_SECRET_LEN: usize = 32;

/// An ML-KEM-768 encapsulation key.
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey(pub Box<[u8; PUBLIC_KEY_LEN]>);

/// An ML-KEM-768 decapsulation key, wiped on drop. Boxed so the 2,400 bytes
/// live in one heap allocation that is never moved or copied.
pub struct KemSecretKey(Box<[u8; SECRET_KEY_LEN]>);

impl Drop for KemSecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// An ML-KEM-768 ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemCiphertext(pub Box<[u8; CIPHERTEXT_LEN]>);

impl core::fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KemPublicKey({:02x?}..)", &self.0[..8])
    }
}

impl KemPublicKey {
    /// Parse from bytes, rejecting the wrong length and keys that fail the
    /// FIPS 203 encapsulation-key check (coefficients out of range).
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| Error::MalformedKey)?;
        let key = KemPublicKey(Box::new(arr));
        if !mlkem768::validate_public_key(&key.to_libcrux()) {
            return Err(Error::MalformedKey);
        }
        Ok(key)
    }

    fn to_libcrux(&self) -> mlkem768::MlKem768PublicKey {
        mlkem768::MlKem768PublicKey::from(*self.0)
    }
}

impl KemSecretKey {
    /// Raw bytes, for persistence by the client. Handle with care.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    /// Rebuild from persisted bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_LEN {
            return Err(Error::MalformedKey);
        }
        let mut key = KemSecretKey(Box::new([0u8; SECRET_KEY_LEN]));
        key.0.copy_from_slice(bytes);
        Ok(key)
    }
}

impl KemCiphertext {
    /// Parse from bytes, rejecting the wrong length.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; CIPHERTEXT_LEN] = bytes.try_into().map_err(|_| Error::MalformedKey)?;
        Ok(KemCiphertext(Box::new(arr)))
    }
}

/// Generate a keypair from 64 bytes of seed (`d || z` in FIPS 203).
///
/// Deterministic, so tests can pin vectors. Production code calls
/// [`generate`].
pub fn generate_from_seed(seed: &[u8; 64]) -> (KemSecretKey, KemPublicKey) {
    let kp = mlkem768::generate_key_pair(*seed);
    let mut sk = KemSecretKey(Box::new([0u8; SECRET_KEY_LEN]));
    sk.0.copy_from_slice(kp.sk());
    let pk = KemPublicKey(Box::new(*kp.pk()));
    (sk, pk)
}

/// Generate a fresh keypair from the OS random source.
pub fn generate() -> (KemSecretKey, KemPublicKey) {
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut seed[..]);
    generate_from_seed(&seed)
}

/// Encapsulate to `pk` with explicit randomness `m`. Deterministic, for tests.
pub fn encapsulate_with(
    pk: &KemPublicKey,
    m: &[u8; 32],
) -> Result<(KemCiphertext, Zeroizing<[u8; SHARED_SECRET_LEN]>)> {
    let lpk = pk.to_libcrux();
    if !mlkem768::validate_public_key(&lpk) {
        return Err(Error::MalformedKey);
    }
    let (ct, mut ss) = mlkem768::encapsulate(&lpk, *m);
    let out = Zeroizing::new(ss);
    ss.zeroize();
    Ok((KemCiphertext(Box::new(*ct.as_slice())), out))
}

/// Encapsulate to `pk` with fresh randomness.
pub fn encapsulate(
    pk: &KemPublicKey,
) -> Result<(KemCiphertext, Zeroizing<[u8; SHARED_SECRET_LEN]>)> {
    let mut m = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut m[..]);
    encapsulate_with(pk, &m)
}

/// Decapsulate `ct` with `sk`.
///
/// ML-KEM uses implicit rejection: a tampered ciphertext does not error, it
/// yields an unrelated pseudorandom secret. The session's first AEAD then
/// fails, which is where the tamper surfaces (conformance test 16).
pub fn decapsulate(sk: &KemSecretKey, ct: &KemCiphertext) -> Zeroizing<[u8; SHARED_SECRET_LEN]> {
    let lsk = mlkem768::MlKem768PrivateKey::from(*sk.0);
    let lct = mlkem768::MlKem768Ciphertext::from(*ct.0);
    let mut ss = mlkem768::decapsulate(&lsk, &lct);
    let out = Zeroizing::new(ss);
    ss.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let (sk, pk) = generate();
        let (ct, ss_a) = encapsulate(&pk).expect("valid key");
        let ss_b = decapsulate(&sk, &ct);
        assert_eq!(*ss_a, *ss_b);
    }

    #[test]
    fn tampered_ciphertext_gives_a_different_secret() {
        let (sk, pk) = generate();
        let (mut ct, ss_a) = encapsulate(&pk).expect("valid key");
        ct.0[0] ^= 1;
        assert_ne!(*ss_a, *decapsulate(&sk, &ct), "implicit rejection");
    }

    #[test]
    fn wire_and_kem_agree_on_ciphertext_length() {
        assert_eq!(ephemera_wire::PQ_CT_LEN, CIPHERTEXT_LEN);
    }

    #[test]
    fn rejects_out_of_range_public_key() {
        // All-0xFF encodes coefficients of 4095, above q = 3329.
        assert!(KemPublicKey::from_slice(&[0xFF; PUBLIC_KEY_LEN]).is_err());
        assert!(KemPublicKey::from_slice(&[0u8; 10]).is_err());
    }
}
