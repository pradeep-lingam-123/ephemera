//! Sealed sender through a real relay (PROTOCOL.md 15): what the relay
//! stores and sends, the certificate key and certificates, and two real
//! clients (`ephemera-web`'s `Account`) talking through it.
//!
//! Needs Postgres: `DATABASE_URL` must point at a role with CREATEDB.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{relay, ws_connect, ws_next, ws_send, Relay};
use ed25519_dalek::{Signature, VerifyingKey};
use ephemera_web::client::Account;
use ephemera_wire::SenderCertificate;
use serde_json::{json, Value};
use sqlx::PgPool;

/// A real client account driven over HTTP the way the browser does it.
struct Client {
    account: Account,
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Client {
    async fn enrol(r: &Relay, name: &str) -> Client {
        let account = Account::create(name);
        let http = reqwest::Client::new();
        let res = http
            .post(format!("{}/v1/accounts", r.base))
            .json(&account.registration())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200, "register {name}");
        let ch: Value = http
            .post(format!("{}/v1/auth/challenge", r.base))
            .json(&json!({ "username": name }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let nonce = ch["nonce"].as_str().unwrap();
        let v: Value = http
            .post(format!("{}/v1/auth/verify", r.base))
            .json(&json!({ "nonce": nonce, "signature": account.sign_challenge(nonce).unwrap() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = v["token"].as_str().unwrap().to_string();
        let mut c = Client {
            account,
            http,
            base: r.base.clone(),
            token,
        };
        let body = c.account.pending_publication().unwrap();
        assert_eq!(c.post("/v1/keys/prekeys", &body).await.status(), 200);
        c.account.mark_published();

        // Pin the relay key, then fetch and check our certificate.
        let key: Value = c
            .http
            .get(format!("{}/v1/relay-key", c.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        c.account
            .pin_relay_key(&STANDARD.decode(key["key"].as_str().unwrap()).unwrap())
            .unwrap();
        let cert: Value = c.get("/v1/certificate").await.json().await.unwrap();
        let bytes = STANDARD
            .decode(cert["certificate"].as_str().unwrap())
            .unwrap();
        c.account
            .set_certificate(&bytes, chrono::Utc::now().timestamp() as u64)
            .unwrap();
        c
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
    }

    async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        self.http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .unwrap()
    }
}

fn text(a: &mut Account, to: &str, s: &str) -> String {
    let (env, _) = a
        .encrypt(to, ephemera_core::content::TYPE_TEXT, 0, 0, s.as_bytes(), 1)
        .unwrap();
    STANDARD.encode(env)
}

/// Alice and Bob, both real clients, through the relay. The frame Bob
/// receives has no sender; Bob works out it is Alice from the envelope.
/// While the envelope waits in the database, its row holds no sender and
/// its bytes hold neither Alice's name nor her keys.
#[sqlx::test(migrations = "./migrations")]
async fn two_clients_through_the_relay_with_no_sender_anywhere(db: PgPool) {
    let r = relay(db.clone()).await;
    let mut alice = Client::enrol(&r, "alice").await;
    let mut bob = Client::enrol(&r, "bob").await;

    let bundle: Value = alice.get("/v1/keys/bob").await.json().await.unwrap();
    alice.account.start_session("bob", &bundle).unwrap();
    let first = text(&mut alice.account, "bob", "hello bob, sealed");

    let mut a = ws_connect(&r, Some(&alice.token)).await.unwrap();
    ws_send(
        &mut a,
        json!({"type": "send", "ref": "1", "to": "bob", "body": first}),
    )
    .await;
    assert_eq!(ws_next(&mut a, 5).await.unwrap()["type"], "sent");

    // At rest: the row has no sender column and the bytes name nobody.
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_name = 'envelopes'",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert!(!columns.iter().any(|c| c.contains("sender")), "{columns:?}");
    let stored: Vec<u8> = sqlx::query_scalar("SELECT body FROM envelopes")
        .fetch_one(&db)
        .await
        .unwrap();
    let reg = alice.account.registration();
    for needle in [
        b"alice".to_vec(),
        STANDARD.decode(reg["ik_sig"].as_str().unwrap()).unwrap(),
        STANDARD.decode(reg["ik_dh"].as_str().unwrap()).unwrap(),
    ] {
        assert!(!stored.windows(needle.len()).any(|w| w == needle.as_slice()));
    }

    // In transit to Bob: no `from`. Bob finds out from the envelope.
    let mut b = ws_connect(&r, Some(&bob.token)).await.unwrap();
    let frame = ws_next(&mut b, 5).await.expect("delivered");
    assert!(
        frame.get("from").is_none(),
        "frame names the sender: {frame}"
    );
    let got = bob
        .account
        .decrypt(&STANDARD.decode(frame["body"].as_str().unwrap()).unwrap())
        .unwrap();
    assert_eq!(got.from, "alice");
    assert_eq!(STANDARD.decode(got.body).unwrap(), b"hello bob, sealed");
    ws_send(&mut b, json!({"type": "ack", "id": frame["id"]})).await;

    // A reply, then an ordinary message: found by header key.
    let reply = text(&mut bob.account, "alice", "hi alice");
    ws_send(
        &mut b,
        json!({"type": "send", "ref": "2", "to": "alice", "body": reply}),
    )
    .await;
    let back = ws_next(&mut a, 5).await.expect("reply");
    let back = if back["type"] == "sent" {
        ws_next(&mut a, 5).await.unwrap()
    } else {
        back
    };
    assert!(back.get("from").is_none());
    let got = alice
        .account
        .decrypt(&STANDARD.decode(back["body"].as_str().unwrap()).unwrap())
        .unwrap();
    assert_eq!(got.from, "bob");

    let blob_columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_name = 'blobs'",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert!(
        !blob_columns.iter().any(|c| c.contains("sender")),
        "{blob_columns:?}"
    );
}

/// The relay key survives restarts (clients pin it), and a certificate
/// certifies exactly the caller's registered name and keys.
#[sqlx::test(migrations = "./migrations")]
async fn relay_key_is_stable_and_certificates_are_the_callers(db: PgPool) {
    let first = ephemera_server::certificates::load_or_create(&db)
        .await
        .unwrap();
    let again = ephemera_server::certificates::load_or_create(&db)
        .await
        .unwrap();
    assert_eq!(
        first.verifying_key(),
        again.verifying_key(),
        "same key after a restart"
    );

    let r = relay(db).await;
    let alice = Client::enrol(&r, "alice").await;
    let key: Value = reqwest::get(format!("{}/v1/relay-key", r.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vk = VerifyingKey::from_bytes(
        &STANDARD
            .decode(key["key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(vk, first.verifying_key());

    let v: Value = alice.get("/v1/certificate").await.json().await.unwrap();
    let bytes = STANDARD.decode(v["certificate"].as_str().unwrap()).unwrap();
    let (cert, sig, used) = SenderCertificate::decode_prefix(&bytes).unwrap();
    assert_eq!(used, bytes.len());
    vk.verify_strict(&cert.signed_message(), &Signature::from_bytes(&sig))
        .unwrap();
    let reg = alice.account.registration();
    assert_eq!(cert.username, "alice");
    assert_eq!(
        cert.ik_sig.to_vec(),
        STANDARD.decode(reg["ik_sig"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        cert.ik_dh.to_vec(),
        STANDARD.decode(reg["ik_dh"].as_str().unwrap()).unwrap()
    );
    let now = chrono::Utc::now().timestamp() as u64;
    assert!(cert.expires_at > now + 6 * 24 * 3600 && cert.expires_at <= now + 7 * 24 * 3600);

    let anon = reqwest::get(format!("{}/v1/certificate", r.base))
        .await
        .unwrap();
    assert_eq!(anon.status(), 401);
}
