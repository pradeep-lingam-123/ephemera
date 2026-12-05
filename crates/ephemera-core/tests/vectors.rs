//! Conformance tests 1, 2, 2c and 13 from PROTOCOL.md section 11.
//!
//! These validate that the primitives underneath us behave as the RFCs specify.
//! They should pass on a clean checkout, before any protocol code is written,
//! and unchanged across any upgrade of the crates that provide them.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("test vector is valid hex")
}

fn arr32(s: &str) -> [u8; 32] {
    let v = unhex(s);
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

/// Conformance test 1 — RFC 5869 Test Case 1.
#[test]
fn vector_1_hkdf_sha256_rfc5869_case_1() {
    let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = unhex("000102030405060708090a0b0c");
    let info = unhex("f0f1f2f3f4f5f6f7f8f9");

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 42];
    hk.expand(&info, &mut okm).expect("valid length");

    assert_eq!(
        hex::encode(okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

/// Conformance test 1b — RFC 5869 Test Case 3, empty salt and info.
#[test]
fn vector_1b_hkdf_sha256_rfc5869_case_3() {
    let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");

    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = [0u8; 42];
    hk.expand(&[], &mut okm).expect("valid length");

    assert_eq!(
        hex::encode(okm),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );
}

/// Conformance test 2 — RFC 7748 section 6.1 public key derivation.
#[test]
fn vector_2_x25519_rfc7748_public_keys() {
    let a_priv = StaticSecret::from(arr32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b_priv = StaticSecret::from(arr32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));

    assert_eq!(
        hex::encode(PublicKey::from(&a_priv).as_bytes()),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        hex::encode(PublicKey::from(&b_priv).as_bytes()),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
}

/// Conformance test 2b — RFC 7748 section 6.1 shared secret, both directions.
#[test]
fn vector_2b_x25519_rfc7748_shared_secret() {
    let a_priv = StaticSecret::from(arr32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b_priv = StaticSecret::from(arr32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));

    let ab = a_priv.diffie_hellman(&PublicKey::from(&b_priv));
    let ba = b_priv.diffie_hellman(&PublicKey::from(&a_priv));

    let expected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    assert_eq!(hex::encode(ab.as_bytes()), expected);
    assert_eq!(
        hex::encode(ba.as_bytes()),
        expected,
        "agreement must commute"
    );
}

/// Conformance test 2c — RFC 8032 section 7.1, Ed25519. Each case derives the
/// public key from the secret, signs deterministically to the published
/// signature, and verifies it with the same strict verification the relay
/// and clients use; a one-bit change to the message must fail.
#[test]
fn vector_2c_ed25519_rfc8032() {
    use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
    let cases = [
        (
            "TEST 1",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "TEST 2",
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "TEST 3",
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
        (
            "TEST SHA(abc)",
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
             09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        ),
    ];
    for (name, secret, public, message, signature) in cases {
        let sk = SigningKey::from_bytes(&arr32(secret));
        let vk = sk.verifying_key();
        assert_eq!(vk.to_bytes(), arr32(public), "{name}: public key");
        let msg = unhex(message);
        let sig = sk.sign(&msg);
        assert_eq!(
            sig.to_bytes().to_vec(),
            unhex(signature),
            "{name}: signature"
        );

        let vk = VerifyingKey::from_bytes(&arr32(public)).expect("valid key");
        let published = Signature::from_slice(&unhex(signature)).expect("64 bytes");
        assert!(vk.verify_strict(&msg, &published).is_ok(), "{name}: verify");
        let mut tampered = msg.clone();
        tampered.push(0);
        assert!(
            vk.verify_strict(&tampered, &published).is_err(),
            "{name}: tampered"
        );
    }
}

/// Conformance test 2d — the strict-verification behaviour the protocol
/// relies on (PROTOCOL.md 1.2, CRYPTO-INVENTORY.md F-2). These are the edge
/// cases where Ed25519 implementations disagree (ed25519-speccheck), so they
/// are pinned here rather than assumed to survive an upgrade.
#[test]
fn vector_2d_ed25519_strictness() {
    use ed25519_dalek::{Signature, VerifyingKey};
    let vk = VerifyingKey::from_bytes(&arr32(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    ))
    .expect("RFC 8032 TEST 1 key");

    // Non-canonical S: TEST 1's S plus the group order L. Same group
    // element, second encoding; accepting it makes signatures malleable.
    let malleable = Signature::from_slice(&unhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         4c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b",
    ))
    .expect("64 bytes");
    assert!(
        vk.verify_strict(b"", &malleable).is_err(),
        "S >= L must fail"
    );

    // The identity point is a small-order key. Registration rejects it with
    // is_weak (server auth.rs); verify_strict must also refuse the trivial
    // signature (R = identity, S = 0) that cofactorless verification
    // would otherwise accept for every message.
    let identity = arr32("0100000000000000000000000000000000000000000000000000000000000000");
    let weak = VerifyingKey::from_bytes(&identity).expect("decodes as a point");
    assert!(weak.is_weak(), "small-order key must be flagged");
    assert!(!vk.is_weak());
    let trivial = Signature::from_bytes(&[identity, [0u8; 32]].concat().try_into().unwrap());
    assert!(weak.verify_strict(b"any message", &trivial).is_err());
}

/// Test 13 — ML-KEM-768 known-answer check against a second, independent
/// implementation. `libcrux` (formally verified, used by the protocol) and
/// RustCrypto's `ml-kem` must agree byte for byte on the encapsulation key,
/// the ciphertext and the shared secret for the same seeds.
#[test]
fn t13_ml_kem_768_cross_implementation() {
    use ephemera_core::kem;
    use ml_kem::kem::Decapsulate;
    use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, B32};

    for round in 0u8..8 {
        let d = [round.wrapping_mul(17).wrapping_add(1); 32];
        let z = [round.wrapping_mul(31).wrapping_add(2); 32];
        let m = [round.wrapping_mul(7).wrapping_add(3); 32];

        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);
        let (sk_ours, pk_ours) = kem::generate_from_seed(&seed);
        let (ct_ours, ss_ours) = kem::encapsulate_with(&pk_ours, &m).expect("valid key");

        let (dk_ref, ek_ref) = MlKem768::generate_deterministic(&B32::from(d), &B32::from(z));
        let (ct_ref, ss_ref) = ek_ref
            .encapsulate_deterministic(&B32::from(m))
            .expect("encapsulate");

        assert_eq!(&pk_ours.0[..], &ek_ref.as_bytes()[..], "round {round}: ek");
        assert_eq!(&ct_ours.0[..], &ct_ref[..], "round {round}: ciphertext");
        assert_eq!(&ss_ours[..], &ss_ref[..], "round {round}: shared secret");

        // And each implementation decapsulates the other's ciphertext.
        assert_eq!(&kem::decapsulate(&sk_ours, &ct_ours)[..], &ss_ref[..]);
        let ss_cross = dk_ref.decapsulate(&ct_ref).expect("decapsulate");
        assert_eq!(&ss_cross[..], &ss_ours[..]);
    }
}
