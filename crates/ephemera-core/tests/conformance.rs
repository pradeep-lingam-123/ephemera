//! Conformance tests 3 to 17 — PROTOCOL.md section 11. Test 13, the ML-KEM
//! known-answer check, lives in `vectors.rs`.
//!
//! These are the specification expressed as executable checks. Tests 5 to 9
//! and 11 to 12 are where ratchet implementations actually break.
//!
//! Run just these with:
//!     cargo test --test conformance

use ephemera_core::keys::{
    IdentityKeyPair, OneTimePreKey, PqKind, PqPreKey, PreKeyBundle, SignedPreKey, OPK_NONE,
};
use ephemera_core::ratchet::{SessionState, MAX_SKIP, MAX_STORED_SKIPPED};
use ephemera_core::x3dh::{self, ReplayGuard};
use ephemera_core::Error;

/// Two parties with everything needed to establish a session.
struct Pair {
    alice: IdentityKeyPair,
    bob: IdentityKeyPair,
    bob_spk: SignedPreKey,
    bob_opk: OneTimePreKey,
    /// One-time ML-KEM prekey, id 1000.
    bob_pq_ot: PqPreKey,
    /// Last-resort ML-KEM prekey, id 1.
    bob_pq_lr: PqPreKey,
}

impl Pair {
    fn new() -> Self {
        let bob = IdentityKeyPair::generate();
        let bob_spk = SignedPreKey::generate(1, &bob);
        let bob_opk = OneTimePreKey::generate_batch(1, 1).pop().expect("one key");
        let bob_pq_ot = PqPreKey::generate(1000, PqKind::OneTime, &bob);
        let bob_pq_lr = PqPreKey::generate(1, PqKind::LastResort, &bob);
        Pair {
            alice: IdentityKeyPair::generate(),
            bob,
            bob_spk,
            bob_opk,
            bob_pq_ot,
            bob_pq_lr,
        }
    }

    fn pq(&self, one_time: bool) -> &PqPreKey {
        if one_time {
            &self.bob_pq_ot
        } else {
            &self.bob_pq_lr
        }
    }

    fn bundle(&self, with_opk: bool) -> PreKeyBundle {
        self.bundle_with(with_opk, true)
    }

    fn bundle_with(&self, with_opk: bool, pq_one_time: bool) -> PreKeyBundle {
        let pq = self.pq(pq_one_time);
        PreKeyBundle {
            identity: self.bob.public(),
            identity_binding: self.bob.bind_dh(),
            spk_id: self.bob_spk.id,
            spk_pub: self.bob_spk.public(),
            spk_sig: self.bob_spk.signature,
            opk_id: if with_opk { self.bob_opk.id } else { OPK_NONE },
            opk_pub: if with_opk {
                Some(self.bob_opk.public())
            } else {
                None
            },
            pq_id: pq.id,
            pq_kind: pq.kind,
            pq_pub: pq.public.clone(),
            pq_sig: pq.signature,
        }
    }

    /// Establish both sides. Returns (alice_session, bob_session).
    fn establish(&self, with_opk: bool) -> (SessionState, SessionState) {
        self.establish_with(with_opk, true)
    }

    fn establish_with(&self, with_opk: bool, pq_one_time: bool) -> (SessionState, SessionState) {
        let bundle = self.bundle_with(with_opk, pq_one_time);
        let (sk_a, initial, _) = x3dh::initiate(&self.alice, &bundle).expect("initiate");
        let sk_b = x3dh::respond(
            &self.bob,
            &self.bob_spk,
            if with_opk { Some(&self.bob_opk) } else { None },
            self.pq(pq_one_time),
            &self.alice.public().dh,
            &initial,
        )
        .expect("respond");

        let ad = x3dh::associated_data(&self.alice.public().sign, &self.bob.public().sign);
        let a = SessionState::initiator(sk_a, ad, self.bob.public().sign, self.bob_spk.public())
            .expect("initiator session");
        let b = SessionState::responder(
            sk_b,
            ad,
            self.alice.public().sign,
            x25519_dalek::StaticSecret::from(*self.bob_spk.secret.as_bytes()),
        )
        .expect("responder session");
        (a, b)
    }
}

/// Test 3 — X3DH produces an identical shared secret on both sides.
#[test]
fn t3_x3dh_agreement_four_dh() {
    let p = Pair::new();
    let bundle = p.bundle(true);
    let (sk_a, initial, _) = x3dh::initiate(&p.alice, &bundle).expect("initiate");
    let sk_b = x3dh::respond(
        &p.bob,
        &p.bob_spk,
        Some(&p.bob_opk),
        &p.bob_pq_ot,
        &p.alice.public().dh,
        &initial,
    )
    .expect("respond");
    assert_eq!(sk_a.0, sk_b.0, "both parties must derive the same SK");
}

/// Test 3b — the three-DH variant, when no one-time prekey was available (T-2).
#[test]
fn t3b_x3dh_agreement_three_dh() {
    let p = Pair::new();
    let bundle = p.bundle(false);
    assert!(bundle.is_reduced_forward_secrecy());
    let (sk_a, initial, _) = x3dh::initiate(&p.alice, &bundle).expect("initiate");
    let sk_b = x3dh::respond(
        &p.bob,
        &p.bob_spk,
        None,
        &p.bob_pq_ot,
        &p.alice.public().dh,
        &initial,
    )
    .expect("respond");
    assert_eq!(sk_a.0, sk_b.0);
}

/// Test 4 — 100 messages each direction, alternating.
#[test]
fn t4_ratchet_in_order() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);
    for i in 0..100u32 {
        let msg = format!("a->b {i}");
        let ct = a.encrypt(msg.as_bytes()).expect("encrypt");
        assert_eq!(b.decrypt(&ct).expect("decrypt"), msg.as_bytes());

        let msg = format!("b->a {i}");
        let ct = b.encrypt(msg.as_bytes()).expect("encrypt");
        assert_eq!(a.decrypt(&ct).expect("decrypt"), msg.as_bytes());
    }
}

/// Test 5 — 50 messages delivered in reverse order must all decrypt.
#[test]
fn t5_ratchet_out_of_order() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);
    let sent: Vec<_> = (0..50u32)
        .map(|i| {
            let m = format!("msg {i}");
            (m.clone(), a.encrypt(m.as_bytes()).expect("encrypt"))
        })
        .collect();

    for (plain, ct) in sent.iter().rev() {
        assert_eq!(
            b.decrypt(ct).expect("out-of-order decrypt"),
            plain.as_bytes()
        );
    }
}

/// Test 6 — messages 10..20 dropped; 21 onward must still decrypt.
#[test]
fn t6_ratchet_dropped_messages() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);
    let sent: Vec<_> = (0..30u32)
        .map(|i| {
            let m = format!("msg {i}");
            (m.clone(), a.encrypt(m.as_bytes()).expect("encrypt"))
        })
        .collect();

    for (i, (plain, ct)) in sent.iter().enumerate() {
        if (10..20).contains(&i) {
            continue;
        }
        assert_eq!(b.decrypt(ct).expect("decrypt after gap"), plain.as_bytes());
    }
}

/// Test 7 — exceeding MAX_SKIP errors and leaves session state untouched (T-6).
#[test]
fn t7_skip_limit_is_enforced_atomically() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);

    let mut far = None;
    for i in 0..=MAX_SKIP + 1 {
        let ct = a.encrypt(format!("msg {i}").as_bytes()).expect("encrypt");
        if i == MAX_SKIP + 1 {
            far = Some(ct);
        }
    }
    let skipped_before = b.skipped.len();
    let n_recv_before = b.n_recv;

    assert!(b.decrypt(&far.expect("message")).is_err(), "must refuse");
    assert_eq!(
        b.skipped.len(),
        skipped_before,
        "must not store partial keys"
    );
    assert_eq!(b.n_recv, n_recv_before, "must not advance the chain");
}

/// Test 8 — replaying a decrypted message must fail (T-5).
#[test]
fn t8_replay_is_rejected() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);
    let ct = a.encrypt(b"once").expect("encrypt");
    assert_eq!(b.decrypt(&ct).expect("first delivery"), b"once");
    assert!(b.decrypt(&ct).is_err(), "second delivery must fail");
}

/// Test 9 — changing any byte of the encrypted header or the body fails
/// (T-7). The header's own AEAD catches header changes; the body's
/// associated data covers the encrypted header as sent (PROTOCOL.md 6.3).
#[test]
fn t9_header_tampering_fails_aead() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);

    let base = a.encrypt(b"header integrity").expect("encrypt");
    for i in [0, 12, 23, 24, 40, 63, 64, 79] {
        let mut t = base.clone();
        t.enc_header[i] ^= 1;
        assert!(
            b.decrypt(&t).is_err(),
            "enc_header byte {i} must be authenticated"
        );
    }
    let mut t = base.clone();
    t.ciphertext[0] ^= 1;
    assert!(b.decrypt(&t).is_err(), "body must be authenticated");
    assert_eq!(b.decrypt(&base).unwrap(), b"header integrity");
}

/// Test 10 — a valid envelope from one session must fail against another.
#[test]
fn t10_cross_session_rejection() {
    let p1 = Pair::new();
    let p2 = Pair::new();
    let (mut a1, _b1) = p1.establish(true);
    let (_a2, mut b2) = p2.establish(true);

    let ct = a1.encrypt(b"wrong session").expect("encrypt");
    assert!(b2.decrypt(&ct).is_err(), "AD_ident must bind the session");
}

/// Test 11 — a forged message must not mutate session state (T-22).
///
/// With encrypted headers an attacker cannot write a header, so the
/// strongest case is a genuine one: Alice really encrypts up to message 899,
/// and that header (valid, n = 899) arrives with a forged body. Bob must
/// derive 899 skipped keys to try it, and keep none of them.
#[test]
fn t11_forged_message_leaves_state_untouched() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);
    let real = a.encrypt(b"legit").expect("encrypt");
    b.decrypt(&real).expect("decrypt");

    let mut forged = a.encrypt(b"msg").expect("encrypt");
    for _ in 0..898 {
        forged = a.encrypt(b"msg").expect("encrypt");
    }
    forged.ciphertext = vec![0xAA; forged.ciphertext.len()];

    let rk_before = b.rk.0;
    let n_before = b.n_recv;
    let skipped_before = b.skipped.len();

    assert!(b.decrypt(&forged).is_err());
    assert_eq!(b.rk.0, rk_before);
    assert_eq!(b.n_recv, n_before);
    assert_eq!(b.skipped.len(), skipped_before);

    // A header nobody encrypted opens under no key at all.
    let mut junk = real.clone();
    junk.enc_header = [7u8; 80];
    assert!(matches!(
        b.decrypt(&junk),
        Err(ephemera_core::Error::UnknownHeader)
    ));
    assert_eq!(b.n_recv, n_before);
}

/// Test 12 — the skipped-key map never exceeds `MAX_STORED_SKIPPED`, however
/// many large skips and ratchet steps pile up (T-6).
///
/// Each round Alice sends a full chain of `MAX_SKIP` messages and Bob only
/// receives the last, so Bob stores 999 skipped keys per round. Three rounds
/// would hold 2,997 without the ceiling.
#[test]
fn t12_skipped_map_ceiling() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);
    let first = a.encrypt(b"open").expect("encrypt");
    b.decrypt(&first).expect("decrypt");

    for round in 0..3 {
        let mut last = None;
        for _ in 0..MAX_SKIP {
            last = Some(a.encrypt(b"skipped").expect("encrypt"));
        }
        b.decrypt(&last.expect("at least one message"))
            .expect("last message of the chain decrypts");
        assert!(
            b.skipped.len() <= MAX_STORED_SKIPPED,
            "round {round}: {} stored keys exceeds the ceiling",
            b.skipped.len()
        );

        // Bob replies, so Alice's next messages start a new ratchet chain.
        let reply = b.encrypt(b"ack").expect("encrypt");
        a.decrypt(&reply).expect("decrypt");
    }

    assert_eq!(
        b.skipped.len(),
        MAX_STORED_SKIPPED,
        "the map fills to the ceiling and evicts beyond it"
    );
}

/// Test 14 — PQXDH agreement in all four shapes: with and without a classical
/// one-time prekey, and with a one-time or last-resort ML-KEM prekey. Both
/// sides must derive the same `SK`, proven by a round trip each way.
#[test]
fn t14_pqxdh_agreement_all_variants() {
    for with_opk in [true, false] {
        for pq_one_time in [true, false] {
            let p = Pair::new();
            let (mut a, mut b) = p.establish_with(with_opk, pq_one_time);
            let m = a.encrypt(b"hybrid").expect("encrypt");
            assert_eq!(
                b.decrypt(&m).expect("decrypt"),
                b"hybrid",
                "opk={with_opk} pq_one_time={pq_one_time}"
            );
            let r = b.encrypt(b"reply").expect("encrypt");
            assert_eq!(a.decrypt(&r).expect("decrypt"), b"reply");
        }
    }
}

/// Test 15 — no downgrade. A bundle whose ML-KEM prekey signature is wrong,
/// is for a different kind or id, or belongs to another identity MUST abort
/// session establishment (T-24, T-25).
#[test]
fn t15_bad_pq_prekey_aborts() {
    let p = Pair::new();
    let other = IdentityKeyPair::generate();

    let mut bad_sig = p.bundle(true);
    bad_sig.pq_sig = p.bob_spk.signature;
    assert!(matches!(
        x3dh::initiate(&p.alice, &bad_sig),
        Err(Error::BadSignature)
    ));

    let mut wrong_kind = p.bundle(true);
    wrong_kind.pq_kind = PqKind::LastResort;
    assert!(
        x3dh::initiate(&p.alice, &wrong_kind).is_err(),
        "a one-time key relabelled last-resort must not verify"
    );

    let mut wrong_id = p.bundle(true);
    wrong_id.pq_id += 1;
    assert!(x3dh::initiate(&p.alice, &wrong_id).is_err());

    let stranger = PqPreKey::generate(1000, PqKind::OneTime, &other);
    let mut substituted = p.bundle(true);
    substituted.pq_pub = stranger.public.clone();
    substituted.pq_sig = stranger.signature;
    assert!(
        x3dh::initiate(&p.alice, &substituted).is_err(),
        "an ML-KEM key signed by someone else must be rejected"
    );
}

/// Test 16 — flipping any bit of the ML-KEM ciphertext changes Bob's `SK`
/// (implicit rejection), so the first message MUST fail to decrypt.
#[test]
fn t16_pq_ciphertext_tamper_fails_first_aead() {
    let p = Pair::new();
    let bundle = p.bundle(true);
    let (sk_a, mut initial, _) = x3dh::initiate(&p.alice, &bundle).expect("initiate");
    initial.pq_ct.0[123] ^= 0x40;

    let sk_b = x3dh::respond(
        &p.bob,
        &p.bob_spk,
        Some(&p.bob_opk),
        &p.bob_pq_ot,
        &p.alice.public().dh,
        &initial,
    )
    .expect("decapsulation never errors");
    assert_ne!(sk_a.0, sk_b.0);

    let ad = x3dh::associated_data(&p.alice.public().sign, &p.bob.public().sign);
    let mut a = SessionState::initiator(sk_a, ad, p.bob.public().sign, p.bob_spk.public())
        .expect("initiator");
    let mut b = SessionState::responder(
        sk_b,
        ad,
        p.alice.public().sign,
        x25519_dalek::StaticSecret::from(*p.bob_spk.secret.as_bytes()),
    )
    .expect("responder");
    let m = a.encrypt(b"tampered handshake").expect("encrypt");
    assert!(b.decrypt(&m).is_err());
}

/// Test 17 — replay of an initial message. A repeated `EK_A`, a consumed
/// classical one-time prekey, or a consumed ML-KEM one-time prekey MUST be
/// rejected. A last-resort ML-KEM key may be reused by a fresh initiator.
#[test]
fn t17_initial_message_replay_is_rejected() {
    let p = Pair::new();
    let mut guard = ReplayGuard::new();

    let (_, first, _) = x3dh::initiate(&p.alice, &p.bundle(true)).expect("initiate");
    guard.admit(&first, PqKind::OneTime).expect("fresh");
    assert!(
        matches!(
            guard.admit(&first, PqKind::OneTime),
            Err(Error::ReplayedInitial)
        ),
        "same EK_A twice"
    );

    // A new EK_A that reuses the consumed classical OPK.
    let (_, reuse_opk, _) = x3dh::initiate(&p.alice, &p.bundle(true)).expect("initiate");
    assert!(matches!(
        guard.admit(&reuse_opk, PqKind::OneTime),
        Err(Error::PrekeyConsumed)
    ));

    // A new EK_A, no classical OPK, but the consumed one-time ML-KEM key.
    let (_, reuse_pq, _) = x3dh::initiate(&p.alice, &p.bundle(false)).expect("initiate");
    assert!(matches!(
        guard.admit(&reuse_pq, PqKind::OneTime),
        Err(Error::PrekeyConsumed)
    ));

    // Last-resort keys are reusable by design.
    let (_, lr1, _) = x3dh::initiate(&p.alice, &p.bundle_with(false, false)).expect("initiate");
    let (_, lr2, _) = x3dh::initiate(&p.alice, &p.bundle_with(false, false)).expect("initiate");
    guard.admit(&lr1, PqKind::LastResort).expect("fresh");
    guard
        .admit(&lr2, PqKind::LastResort)
        .expect("fresh EK_A, reusable key");
}

/// Test 23 — headers reveal nothing (PROTOCOL.md 5.8). Across a conversation
/// with several ratchet steps, no encoded message contains either party's
/// ratchet public key, and two headers never repeat. Delivery out of order
/// across a ratchet step still decrypts.
#[test]
fn t23_headers_reveal_nothing() {
    let p = Pair::new();
    let (mut a, mut b) = p.establish(true);
    let contains = |hay: &[u8], needle: &[u8; 32]| hay.windows(32).any(|w| w == needle);
    let mut headers = std::collections::HashSet::new();
    let mut held = Vec::new();

    for round in 0..4 {
        for i in 0..3 {
            let m = a
                .encrypt(format!("a{round}{i}").as_bytes())
                .expect("encrypt");
            let bytes = m.encode();
            assert!(
                !contains(&bytes, a.ratchet_pub.as_bytes()),
                "sender ratchet key in clear"
            );
            assert!(headers.insert(m.enc_header), "header repeated");
            if i == 1 {
                held.push(m); // delivered after the next ratchet step
            } else {
                b.decrypt(&m).expect("in order");
            }
        }
        let r = b.encrypt(format!("b{round}").as_bytes()).expect("reply");
        assert!(!contains(&r.encode(), b.ratchet_pub.as_bytes()));
        assert!(headers.insert(r.enc_header));
        a.decrypt(&r).expect("reply decrypts");
    }
    for (round, m) in held.iter().enumerate() {
        assert_eq!(
            b.decrypt(m).expect("late message from an old chain"),
            format!("a{round}1").as_bytes()
        );
    }
}
