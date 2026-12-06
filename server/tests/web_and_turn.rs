//! The relay as a web server: TURN credentials (T-14, T-16), security
//! headers on every response, and the static web client.
//!
//! Needs Postgres: `DATABASE_URL` must point at a role with CREATEDB.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{relay, relay_with, User};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha1::Sha1;
use sqlx::PgPool;

#[sqlx::test(migrations = "./migrations")]
async fn turn_credentials_follow_coturn_rest_scheme(db: PgPool) {
    let r = relay(db).await;
    let anon = reqwest::get(format!("{}/v1/turn", r.base))
        .await
        .expect("send");
    assert_eq!(anon.status(), 401, "TURN credentials need a token");

    let mut alice = User::new(&r, "alice");
    alice.register().await;
    alice.login().await;
    let res = alice.get("/v1/turn").await;
    assert_eq!(res.status(), 200);
    let v: Value = res.json().await.expect("json");

    let username = v["username"].as_str().expect("username");
    let (expiry, opaque) = username.split_once(':').expect("expiry:id");
    let expiry: i64 = expiry.parse().expect("unix time");
    let now = chrono::Utc::now().timestamp();
    assert!(expiry > now && expiry <= now + 600, "ten-minute lifetime");
    assert!(
        !opaque.contains("alice"),
        "TURN must not learn who is calling"
    );

    let mut mac = Hmac::<Sha1>::new_from_slice(b"test-turn-secret").expect("key");
    mac.update(username.as_bytes());
    let expected = STANDARD.encode(mac.finalize().into_bytes());
    assert_eq!(v["credential"], expected.as_str());
    assert_eq!(v["urls"][0], "turn:turn.example.test:3478?transport=udp");

    let second: Value = alice.get("/v1/turn").await.json().await.expect("json");
    assert_ne!(
        second["username"], v["username"],
        "fresh credentials per call"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn no_turn_secret_means_no_calls(db: PgPool) {
    let r = relay_with(db, |c| c.turn_secret = None).await;
    let mut alice = User::new(&r, "alice");
    alice.register().await;
    alice.login().await;
    assert_eq!(alice.get("/v1/turn").await.status(), 404);
}

#[sqlx::test(migrations = "./migrations")]
async fn security_headers_and_static_client(db: PgPool) {
    let dir = std::env::temp_dir().join(format!("ephemera-web-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("index.html"), "<!doctype html><title>t</title>").expect("write");
    std::fs::write(
        dir.join("404.html"),
        "<!doctype html><title>not here</title>",
    )
    .expect("write");
    let web_dir = dir.to_str().expect("utf-8").to_string();
    let r = relay_with(db, move |c| c.web_dir = Some(web_dir)).await;

    for path in ["/", "/index.html", "/v1/keys/count", "/nope.js"] {
        let res = reqwest::get(format!("{}{path}", r.base))
            .await
            .expect("send");
        let h = res.headers();
        let csp = h["content-security-policy"].to_str().expect("ascii");
        assert!(csp.contains("default-src 'none'"), "{path}: {csp}");
        assert!(
            csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
            "{path}"
        );
        assert!(csp.contains("frame-ancestors 'none'"), "{path}");
        assert!(
            csp.contains("font-src 'self'"),
            "{path}: the client's own fonts only"
        );
        assert!(
            !csp.contains("unsafe-inline"),
            "{path}: no inline script or style"
        );
        assert_eq!(h["x-content-type-options"], "nosniff", "{path}");
        assert_eq!(h["referrer-policy"], "no-referrer", "{path}");
        assert!(h.contains_key("permissions-policy"), "{path}");
    }

    let index = reqwest::get(format!("{}/", r.base)).await.expect("send");
    assert_eq!(index.status(), 200);
    assert!(index
        .text()
        .await
        .expect("body")
        .contains("<title>t</title>"));
    let missing = reqwest::get(format!("{}/nope.js", r.base))
        .await
        .expect("send");
    assert_eq!(missing.status(), 404, "the branded page keeps the status");
    assert!(missing
        .text()
        .await
        .expect("body")
        .contains("<title>not here</title>"));
}
