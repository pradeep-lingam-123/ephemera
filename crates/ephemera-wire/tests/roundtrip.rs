//! Envelope encoding tests — PROTOCOL.md section 6.

use ephemera_wire::*;

fn sample_ratchet() -> RatchetMessage {
    RatchetMessage {
        enc_header: [0xAB; ENC_HEADER_LEN],
        ciphertext: vec![1, 2, 3, 4, 5],
    }
}

#[test]
fn ratchet_message_roundtrips() {
    let msg = sample_ratchet();
    let bytes = msg.encode();
    match Envelope::decode(&bytes).expect("decodes") {
        Envelope::Ratchet(got) => assert_eq!(got, msg),
        _ => panic!("wrong variant"),
    }
}

#[test]
fn prekey_envelope_roundtrips() {
    let env = PreKeyEnvelope {
        ek_a: [3; 32],
        spk_id: 9,
        opk_id: OPK_NONE,
        pq_id: 77,
        pq_ct: Box::new([4; PQ_CT_LEN]),
        sealed: Box::new([5; SEALED_LEN]),
        inner: sample_ratchet(),
    };
    let bytes = env.encode();
    match Envelope::decode(&bytes).expect("decodes") {
        Envelope::PreKey(got) => assert_eq!(got, env),
        _ => panic!("wrong variant"),
    }
}

#[test]
fn older_versions_are_rejected() {
    // v1 envelopes carried no ML-KEM ciphertext. Accepting one would let an
    // attacker steer a peer into the classical-only handshake (T-24).
    // v2 first messages carried no identity binding signature (T-27).
    // v3 carried the sender and the ratchet header in clear (PROTOCOL.md 15).
    let mut bytes = sample_ratchet().encode();
    for old in [0x01, 0x02, 0x03] {
        bytes[4] = old;
        assert_eq!(Envelope::decode(&bytes), Err(WireError::BadVersion(old)));
    }
}

#[test]
fn truncated_pq_ciphertext_is_rejected() {
    let env = PreKeyEnvelope {
        ek_a: [3; 32],
        spk_id: 9,
        opk_id: 3,
        pq_id: 77,
        pq_ct: Box::new([4; PQ_CT_LEN]),
        sealed: Box::new([5; SEALED_LEN]),
        inner: sample_ratchet(),
    };
    let bytes = env.encode();
    // Cut inside the ciphertext: header 8 + 44 bytes of fixed fields + 500.
    assert!(Envelope::decode(&bytes[..8 + 44 + 500]).is_err());
    // And inside the sealed block.
    assert!(Envelope::decode(&bytes[..8 + 44 + PQ_CT_LEN + 100]).is_err());
}

#[test]
fn bad_magic_is_rejected() {
    let mut bytes = sample_ratchet().encode();
    bytes[0] = b'X';
    assert_eq!(Envelope::decode(&bytes), Err(WireError::BadMagic));
}

#[test]
fn nonzero_reserved_is_rejected() {
    let mut bytes = sample_ratchet().encode();
    bytes[6] = 0x01;
    assert_eq!(Envelope::decode(&bytes), Err(WireError::ReservedNonZero));
}

#[test]
fn unknown_version_is_rejected() {
    let mut bytes = sample_ratchet().encode();
    bytes[4] = 0x99;
    assert_eq!(Envelope::decode(&bytes), Err(WireError::BadVersion(0x99)));
}

#[test]
fn truncation_is_rejected() {
    let bytes = sample_ratchet().encode();
    for cut in 1..bytes.len() {
        assert!(
            Envelope::decode(&bytes[..cut]).is_err(),
            "truncating to {cut} bytes must fail"
        );
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut bytes = sample_ratchet().encode();
    bytes.push(0x00);
    assert_eq!(Envelope::decode(&bytes), Err(WireError::LengthMismatch));
}

#[test]
fn lying_length_field_is_rejected() {
    let mut bytes = sample_ratchet().encode();
    let len = bytes.len();
    bytes[len - 5 - 4..len - 5].copy_from_slice(&9999u32.to_be_bytes());
    assert!(Envelope::decode(&bytes).is_err());
}

#[test]
fn ad_prefix_excludes_ciphertext_but_covers_header() {
    let msg = sample_ratchet();
    let ad = msg.ad_prefix();
    let full = msg.encode();
    assert_eq!(ad.len(), full.len() - msg.ciphertext.len());
    assert_eq!(&full[..ad.len()], &ad[..]);
}

#[test]
fn sender_certificate_roundtrips_and_bounds_usernames() {
    let c = SenderCertificate {
        expires_at: 1_800_000_000,
        ik_sig: [1; 32],
        ik_dh: [2; 32],
        username: "alice".into(),
    };
    let bytes = c.encode(&[9; 64]);
    let (got, sig, used) = SenderCertificate::decode_prefix(&bytes).expect("decodes");
    assert_eq!((got, sig, used), (c.clone(), [9; 64], bytes.len()));
    assert!(c.signed_message().starts_with(CTX_CERT));

    let longest = SenderCertificate {
        username: "x".repeat(USERNAME_MAX),
        ..c.clone()
    };
    assert_eq!(
        longest.encode(&[0; 64]).len(),
        CERT_MAX,
        "padding target is the maximum"
    );

    for bad in ["", &"x".repeat(USERNAME_MAX + 1)] {
        let b = SenderCertificate {
            username: bad.to_string(),
            ..c.clone()
        }
        .encode(&[0; 64]);
        assert!(
            SenderCertificate::decode_prefix(&b).is_err(),
            "username {:?}",
            bad.len()
        );
    }
    assert!(
        SenderCertificate::decode_prefix(&bytes[..bytes.len() - 1]).is_err(),
        "truncated"
    );
}
