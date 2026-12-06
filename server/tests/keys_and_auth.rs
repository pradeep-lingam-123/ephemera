//! Relay integration tests: registration, tokens, prekey publication and the
//! atomic one-time prekey consume (T-3), driven by real `ephemera-core` keys.
//!
//! Needs Postgres: `DATABASE_URL` must point at a role with CREATEDB.

mod common;

use std::collections::HashSet;

use common::{is_opk_none, parse_bundle, relay, User};
use ephemera_core::keys::PqKind;
use ephemera_core::ratchet::SessionState;
use ephemera_core::x3dh::{self, ReplayGuard};
use serde_json::{json, Value};
use sqlx::PgPool;

#[sqlx::test(migrations = "./migrations")]
async fn register_login_and_token_gate(db: PgPool) {
    let r = relay(db).await;
    let mut alice = User::new(&r, "alice");
    assert_eq!(alice.register().await.status(), 200);
    assert_eq!(alice.register().await.status(), 409, "duplicate username");

    let anon = reqwest::get(format!("{}/v1/keys/count", r.base))
        .await
        .expect("send");
    assert_eq!(anon.status(), 401, "no token");

    let forged = reqwest::Client::new()
        .get(format!("{}/v1/keys/count", r.base))
        .header(
            "Authorization",
            "Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .send()
        .await
        .expect("send");
    assert_eq!(forged.status(), 401, "unknown token");

    alice.login().await;
    let count: Value = alice
        .get("/v1/keys/count")
        .await
        .json()
        .await
        .expect("json");
    assert_eq!(count, json!({ "one_time": 0, "pq_one_time": 0 }));
}

#[sqlx::test(migrations = "./migrations")]
async fn tokens_are_hashed_at_rest_and_expire(db: PgPool) {
    let r = relay(db.clone()).await;
    let mut alice = User::new(&r, "alice");
    alice.register().await;
    alice.login().await;

    // Nothing in the table equals the token we were given (T-19).
    let token = alice.token.clone().expect("token");
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM auth_tokens")
        .fetch_all(&db)
        .await
        .expect("select");
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0], token.as_bytes());

    sqlx::query("UPDATE auth_tokens SET expires_at = now() - interval '1 second'")
        .execute(&db)
        .await
        .expect("expire");
    assert_eq!(alice.get("/v1/keys/count").await.status(), 401);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_tokens")
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(left, 0, "an expired token is deleted on lookup");
}

#[sqlx::test(migrations = "./migrations")]
async fn registration_rejects_reserved_names_and_weak_keys(db: PgPool) {
    let r = relay(db).await;
    for name in ["count", "prekeys", "Al", "has space"] {
        assert_eq!(User::new(&r, name).register().await.status(), 400, "{name}");
    }

    // The Ed25519 identity point is small-order: a "weak" key (F-2).
    let weak = {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    };
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/accounts", r.base))
        .json(&json!({
            "username": "weakling",
            "ik_sig": STANDARD.encode(weak),
            "ik_dh": STANDARD.encode([9u8; 32]),
            "ik_dh_sig": STANDARD.encode([0u8; 64]),
        }))
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 400);
}

/// The whole classical-plus-post-quantum handshake through the relay: Bob
/// publishes, Alice fetches and verifies a bundle, both derive the same SK.
#[sqlx::test(migrations = "./migrations")]
async fn bundle_establishes_a_pqxdh_session(db: PgPool) {
    let r = relay(db).await;
    let mut alice = User::new(&r, "alice");
    let mut bob = User::new(&r, "bob");
    alice.register().await;
    bob.register().await;
    alice.login().await;
    bob.login().await;
    assert_eq!(bob.publish(5).await.status(), 200);

    let v: Value = alice.get("/v1/keys/bob").await.json().await.expect("json");
    assert!(!is_opk_none(&v));
    assert_eq!(v["pq_kind"], 2, "a one-time ML-KEM key while any remain");
    let bundle = parse_bundle(&v);
    let (sk_a, initial, _) = x3dh::initiate(&alice.id, &bundle).expect("bundle verifies");

    let mut guard = ReplayGuard::new();
    let pq = bob.pq(initial.pq_id);
    guard.admit(&initial, pq.kind).expect("fresh");
    let sk_b = x3dh::respond(
        &bob.id,
        &bob.spk,
        bob.opk(initial.opk_id),
        pq,
        &alice.id.public().dh,
        &initial,
    )
    .expect("respond");
    assert_eq!(sk_a.0, sk_b.0);

    let ad = x3dh::associated_data(&alice.id.public().sign, &bob.id.public().sign);
    let mut a = SessionState::initiator(sk_a, ad, bob.id.public().sign, bob.spk.public()).unwrap();
    let mut b = SessionState::responder(
        sk_b,
        ad,
        alice.id.public().sign,
        x25519_dalek::StaticSecret::from(*bob.spk.secret.as_bytes()),
    )
    .unwrap();
    let m = a.encrypt(b"through the relay").unwrap();
    assert_eq!(b.decrypt(&m).unwrap(), b"through the relay");

    let count: Value = bob.get("/v1/keys/count").await.json().await.expect("json");
    assert_eq!(count, json!({ "one_time": 4, "pq_one_time": 4 }));
}

/// T-3 under concurrency: 25 simultaneous fetches against 20 one-time keys of
/// each kind. Every issued id is distinct, and the overflow gets no classical
/// OPK and the last-resort ML-KEM key.
#[sqlx::test(migrations = "./migrations")]
async fn one_time_keys_are_never_issued_twice(db: PgPool) {
    let r = relay(db).await;
    let mut bob = User::new(&r, "bob");
    bob.register().await;
    bob.login().await;
    assert_eq!(bob.publish(20).await.status(), 200);

    let mut alice = User::new(&r, "alice");
    alice.register().await;
    alice.login().await;
    let alice = std::sync::Arc::new(alice);

    let mut tasks = Vec::new();
    for _ in 0..25 {
        let a = alice.clone();
        tasks.push(tokio::spawn(async move {
            a.get("/v1/keys/bob")
                .await
                .json::<Value>()
                .await
                .expect("json")
        }));
    }
    let mut opk_ids = HashSet::new();
    let mut pq_ids = HashSet::new();
    let (mut no_opk, mut last_resort) = (0, 0);
    for t in tasks {
        let v = t.await.expect("join");
        if is_opk_none(&v) {
            no_opk += 1;
        } else {
            assert!(
                opk_ids.insert(v["opk_id"].as_u64().unwrap()),
                "OPK issued twice"
            );
        }
        if v["pq_kind"] == 1 {
            last_resort += 1;
        } else {
            assert!(
                pq_ids.insert(v["pq_id"].as_u64().unwrap()),
                "PQ one-time key issued twice"
            );
        }
    }
    assert_eq!((opk_ids.len(), no_opk), (20, 5));
    assert_eq!((pq_ids.len(), last_resort), (20, 5));
}

#[sqlx::test(migrations = "./migrations")]
async fn no_bundle_without_a_pq_prekey(db: PgPool) {
    let r = relay(db).await;
    let mut bob = User::new(&r, "bob");
    bob.register().await;
    bob.login().await;
    // SPK and classical OPKs only.
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let resp = bob
        .post_json(
            "/v1/keys/prekeys",
            &json!({
                "spk": {
                    "id": bob.spk.id,
                    "pub": STANDARD.encode(bob.spk.public().as_bytes()),
                    "sig": STANDARD.encode(bob.spk.signature.to_bytes()),
                },
            }),
        )
        .await;
    assert_eq!(resp.status(), 200);

    let mut alice = User::new(&r, "alice");
    alice.register().await;
    alice.login().await;
    assert_eq!(
        alice.get("/v1/keys/bob").await.status(),
        404,
        "no classical fallback (T-24)"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn publish_is_all_or_nothing_on_a_bad_signature(db: PgPool) {
    let r = relay(db.clone()).await;
    let mut bob = User::new(&r, "bob");
    bob.register().await;
    bob.login().await;
    // A one-time key signed as last-resort: the signature covers the kind.
    let lr_as_ot = ephemera_core::keys::PqPreKey::generate(5000, PqKind::LastResort, &bob.id);
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let resp = bob
        .post_json(
            "/v1/keys/prekeys",
            &json!({
                "one_time": [{ "id": 1, "pub": STANDARD.encode([7u8; 32]) }],
                "pq_one_time": [{
                    "id": 5000,
                    "pub": STANDARD.encode(&lr_as_ot.public.0[..]),
                    "sig": STANDARD.encode(lr_as_ot.signature.to_bytes()),
                }],
            }),
        )
        .await;
    assert_eq!(resp.status(), 400);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM one_time_prekeys")
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(stored, 0, "the good key in the same request was not stored");
}

#[sqlx::test(migrations = "./migrations")]
async fn bundle_fetches_are_rate_limited(db: PgPool) {
    let r = relay(db).await;
    let mut bob = User::new(&r, "bob");
    bob.register().await;
    bob.login().await;
    bob.publish(1).await;
    let mut alice = User::new(&r, "alice");
    alice.register().await;
    alice.login().await;

    for _ in 0..30 {
        assert_eq!(alice.get("/v1/keys/bob").await.status(), 200);
    }
    assert_eq!(alice.get("/v1/keys/bob").await.status(), 429);
}
