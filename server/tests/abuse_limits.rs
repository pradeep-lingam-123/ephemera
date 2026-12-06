//! What one client or one account can make the relay store or hand out
//! (THREAT-MODEL.md T-31). From the December 2026 audit: each test here
//! failed before its fix.
//!
//! Needs Postgres: `DATABASE_URL` must point at a role with CREATEDB.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{relay, relay_with, Relay, User};
use ephemera_core::keys::SignedPreKey;
use serde_json::json;
use sqlx::PgPool;

async fn challenge(r: &Relay, username: &str, forwarded_for: Option<&str>) -> u16 {
    let mut req = reqwest::Client::new()
        .post(format!("{}/v1/auth/challenge", r.base))
        .json(&json!({ "username": username }));
    if let Some(ip) = forwarded_for {
        req = req.header("x-forwarded-for", ip);
    }
    req.send().await.expect("send").status().as_u16()
}

async fn ready(r: &Relay, name: &str) -> User {
    let mut u = User::new(r, name);
    assert_eq!(u.register().await.status(), 200);
    u.login().await;
    u
}

async fn upload(u: &User, to: &str, len: usize) -> u16 {
    u.http
        .post(u.url("/v1/blobs"))
        .header("Authorization", u.bearer())
        .header("x-ephemera-recipient", to)
        .body(vec![0xA5; len])
        .send()
        .await
        .expect("send")
        .status()
        .as_u16()
}

/// Challenges were stored for any string up to the 1 MiB body limit, by
/// anyone, without an account.
#[sqlx::test(migrations = "./migrations")]
async fn challenges_for_impossible_names_store_nothing(db: PgPool) {
    let r = relay(db.clone()).await;
    for name in [
        "a".repeat(500_000),
        "Alice".into(),
        "x".into(),
        "count".into(),
    ] {
        assert_eq!(challenge(&r, &name, None).await, 400, "{:.20}", name);
    }
    assert_eq!(
        challenge(&r, "nobody_here", None).await,
        200,
        "a possible but unregistered name still gets a challenge (T-21)"
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_challenges")
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(stored, 1);
}

/// Registration had no limit at all, which multiplies every per-account
/// limit by however many accounts a script cares to make.
#[sqlx::test(migrations = "./migrations")]
async fn registration_is_limited_per_address(db: PgPool) {
    let r = relay_with(db, |c| c.register_per_hour = 3).await;
    for i in 0..3 {
        let u = User::new(&r, &format!("user{i}"));
        assert_eq!(u.register().await.status(), 200);
    }
    assert_eq!(User::new(&r, "user3").register().await.status(), 429);
    assert_eq!(
        User::new(&r, "user4")
            .register_via(Some("198.51.100.7"))
            .await
            .status(),
        429,
        "without a trusted proxy, a forged X-Forwarded-For changes nothing"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn behind_a_trusted_proxy_each_client_has_its_own_budget(db: PgPool) {
    let r = relay_with(db, |c| {
        c.register_per_hour = 1;
        c.trust_forwarded_for = true;
    })
    .await;
    let reg = |name: &'static str, ip: &'static str| {
        let u = User::new(&r, name);
        async move { u.register_via(Some(ip)).await.status().as_u16() }
    };
    assert_eq!(reg("v4a", "198.51.100.7").await, 200);
    assert_eq!(reg("v4b", "198.51.100.7").await, 429);
    assert_eq!(reg("v4c", "203.0.113.9").await, 200);
    assert_eq!(
        reg("v4d", "198.51.100.99, 203.0.113.9").await,
        429,
        "the proxy's entry is the last one"
    );
    assert_eq!(reg("v6a", "2001:db8:1:2::1").await, 200);
    assert_eq!(
        reg("v6b", "2001:db8:1:2:ffff::9").await,
        429,
        "IPv6 counts per /64"
    );
    assert_eq!(reg("v6c", "2001:db8:1:3::1").await, 200);
}

#[sqlx::test(migrations = "./migrations")]
async fn login_attempts_are_limited_per_address(db: PgPool) {
    let r = relay_with(db, |c| c.auth_per_minute = 4).await;
    for _ in 0..4 {
        assert_eq!(challenge(&r, "someone", None).await, 200);
    }
    assert_eq!(challenge(&r, "someone", None).await, 429);
    let verify = reqwest::Client::new()
        .post(format!("{}/v1/auth/verify", r.base))
        .json(&json!({ "nonce": STANDARD.encode([0u8; 32]), "signature": STANDARD.encode([0u8; 64]) }))
        .send()
        .await
        .expect("send");
    assert_eq!(verify.status(), 429, "verify shares the budget");
}

/// 60 uploads a minute of up to 25 MiB each, kept 30 days if never
/// fetched, was 1.5 GiB a minute of disk per account.
#[sqlx::test(migrations = "./migrations")]
async fn attachment_bytes_are_budgeted_per_account(db: PgPool) {
    let r = relay_with(db, |c| c.upload_bytes_per_day = 250_000).await;
    let alice = ready(&r, "alice").await;
    let _bob = ready(&r, "bob").await;
    assert_eq!(upload(&alice, "bob", 100_000).await, 200);
    assert_eq!(upload(&alice, "bob", 100_000).await, 200);
    assert_eq!(upload(&alice, "bob", 100_000).await, 429);
    assert_eq!(
        upload(&alice, "bob", 50_000).await,
        200,
        "a refused upload does not use up the budget"
    );
}

/// Each credential allows four TURN allocations and coturn allows 400 in
/// total, so unlimited credentials let one account take every allocation.
#[sqlx::test(migrations = "./migrations")]
async fn turn_credentials_are_rate_limited(db: PgPool) {
    let r = relay(db).await;
    let alice = ready(&r, "alice").await;
    for _ in 0..ephemera_server::routes::turn::CREDENTIALS_PER_HOUR {
        assert_eq!(alice.get("/v1/turn").await.status(), 200);
    }
    assert_eq!(alice.get("/v1/turn").await.status(), 429);
}

/// One-time prekeys were capped at 500 an account; signed prekeys had no
/// cap, and superseded ones are kept for 7 days.
#[sqlx::test(migrations = "./migrations")]
async fn signed_prekeys_are_capped_per_account(db: PgPool) {
    let r = relay(db.clone()).await;
    let alice = ready(&r, "alice").await;
    let max = ephemera_server::routes::keys::MAX_SIGNED_PREKEYS as u32;
    let publish = |id: u32| {
        let spk = SignedPreKey::generate(id, &alice.id);
        let body = json!({ "spk": {
            "id": id,
            "pub": STANDARD.encode(spk.public().as_bytes()),
            "sig": STANDARD.encode(spk.signature.to_bytes()),
        }});
        let alice = &alice;
        async move { alice.post_json("/v1/keys/prekeys", &body).await.status() }
    };
    for id in 1..=max {
        assert_eq!(publish(id).await, 200);
    }
    assert_eq!(publish(max + 1).await, 400);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM signed_prekeys")
        .fetch_one(&db)
        .await
        .expect("count");
    assert_eq!(stored, max as i64, "the refused key was not stored");
}
