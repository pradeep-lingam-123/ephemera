//! Store-and-forward delivery over `/v1/ws` and one-view blobs, end to end.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{parse_bundle, relay, ws_close_code, ws_connect, ws_next, ws_send, User};
use ephemera_core::ratchet::SessionState;
use ephemera_core::x3dh::{self, ReplayGuard};
use ephemera_wire::{Envelope, PreKeyEnvelope};
use serde_json::{json, Value};
use sqlx::PgPool;

async fn pair(r: &common::Relay) -> (User, User) {
    let mut alice = User::new(r, "alice");
    let mut bob = User::new(r, "bob");
    alice.register().await;
    bob.register().await;
    alice.login().await;
    bob.login().await;
    (alice, bob)
}

/// Any structurally valid envelope; the relay cannot tell real ciphertext
/// from noise, and these tests are about routing.
fn some_envelope(n: u32) -> String {
    let m = ephemera_wire::RatchetMessage {
        ratchet_pub: [7; 32],
        pn: 0,
        n,
        ciphertext: vec![0xAB; 48],
    };
    STANDARD.encode(m.encode())
}

async fn queued(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM envelopes")
        .fetch_one(db)
        .await
        .expect("count")
}

#[sqlx::test(migrations = "./migrations")]
async fn queued_while_offline_then_deleted_on_ack(db: PgPool) {
    let r = relay(db.clone()).await;
    let (alice, bob) = pair(&r).await;

    let mut a = ws_connect(&r, alice.token.as_deref())
        .await
        .expect("connect");
    ws_send(
        &mut a,
        json!({"type": "send", "ref": "m1", "to": "bob", "body": some_envelope(0)}),
    )
    .await;
    assert_eq!(
        ws_next(&mut a, 5).await,
        Some(json!({"type": "sent", "ref": "m1"}))
    );
    assert_eq!(queued(&db).await, 1);

    let mut b = ws_connect(&r, bob.token.as_deref()).await.expect("connect");
    let frame = ws_next(&mut b, 5).await.expect("envelope");
    assert_eq!(frame["type"], "envelope");
    assert_eq!(frame["from"], "alice", "the relay says who sent it");
    assert_eq!(frame["body"], some_envelope(0));

    ws_send(&mut b, json!({"type": "ack", "id": frame["id"]})).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(queued(&db).await, 0, "zero retention after ack (T-19)");
}

#[sqlx::test(migrations = "./migrations")]
async fn live_delivery_and_redelivery_until_acked(db: PgPool) {
    let r = relay(db).await;
    let (alice, bob) = pair(&r).await;
    let mut a = ws_connect(&r, alice.token.as_deref())
        .await
        .expect("connect");
    let mut b = ws_connect(&r, bob.token.as_deref()).await.expect("connect");

    ws_send(
        &mut a,
        json!({"type": "send", "ref": "x", "to": "bob", "body": some_envelope(1)}),
    )
    .await;
    let first = ws_next(&mut b, 5).await.expect("live envelope");
    assert_eq!(first["type"], "envelope");

    // Bob drops without acknowledging; on reconnect the same envelope comes back.
    drop(b);
    let mut b2 = ws_connect(&r, bob.token.as_deref())
        .await
        .expect("reconnect");
    let again = ws_next(&mut b2, 5).await.expect("redelivered");
    assert_eq!(again["id"], first["id"]);
}

#[sqlx::test(migrations = "./migrations")]
async fn relay_refuses_what_it_cannot_route(db: PgPool) {
    let r = relay(db).await;
    let (alice, _bob) = pair(&r).await;
    let mut a = ws_connect(&r, alice.token.as_deref())
        .await
        .expect("connect");

    let cases = [
        (
            json!({"type": "send", "ref": "1", "to": "bob", "body": "not base64!"}),
            "bad_envelope",
        ),
        (
            json!({"type": "send", "ref": "2", "to": "bob", "body": STANDARD.encode(b"EPHMjunk")}),
            "bad_envelope",
        ),
        (
            json!({"type": "send", "ref": "3", "to": "nobody", "body": some_envelope(0)}),
            "unknown_recipient",
        ),
        (
            json!({"type": "send", "ref": "4", "to": "alice", "body": some_envelope(0)}),
            "bad_recipient",
        ),
    ];
    for (frame, code) in cases {
        let reference = frame["ref"].clone();
        ws_send(&mut a, frame).await;
        let reply = ws_next(&mut a, 5).await.expect("reply");
        assert_eq!(
            reply,
            json!({"type": "error", "ref": reference, "code": code})
        );
    }
    ws_send(&mut a, json!({"type": "launch_missiles"})).await;
    assert_eq!(
        ws_next(&mut a, 5).await.expect("reply")["code"],
        "bad_frame"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn websocket_needs_a_token_and_closes_when_it_expires(db: PgPool) {
    let r = relay(db.clone()).await;
    let (alice, _bob) = pair(&r).await;

    assert!(ws_connect(&r, None).await.is_err(), "401 before upgrade");
    assert!(ws_connect(&r, Some("bogus")).await.is_err());

    sqlx::query("UPDATE auth_tokens SET expires_at = now() + interval '2 seconds'")
        .execute(&db)
        .await
        .expect("shorten");
    let mut a = ws_connect(&r, alice.token.as_deref())
        .await
        .expect("connect");
    assert_eq!(
        ws_close_code(&mut a, 6).await,
        Some(4001),
        "a connection never outlives its token (PROTOCOL.md 10.2)"
    );
}

/// Everything at once: bundle from the relay, PQXDH, a PreKeyEnvelope over
/// the WebSocket, decryption on the far side, and a reply.
#[sqlx::test(migrations = "./migrations")]
async fn end_to_end_encrypted_message_through_the_relay(db: PgPool) {
    let r = relay(db).await;
    let (alice, mut bob) = pair(&r).await;
    bob.publish(3).await;

    let bundle = parse_bundle(
        &alice
            .get("/v1/keys/bob")
            .await
            .json::<Value>()
            .await
            .unwrap(),
    );
    let (sk_a, initial) = x3dh::initiate(&alice.id, &bundle).expect("initiate");
    let ad = x3dh::associated_data(&alice.id.public().sign, &bob.id.public().sign);
    let mut sa = SessionState::initiator(sk_a, ad, bob.id.public().sign, bundle.spk_pub).unwrap();
    let inner = sa.encrypt(b"hello bob, post-quantum").unwrap();
    let env = PreKeyEnvelope {
        ik_sig_a: *alice.id.public().sign.as_bytes(),
        ik_dh_a: *alice.id.public().dh.as_bytes(),
        ik_dh_sig: alice.id.bind_dh().to_bytes(),
        ek_a: *initial.ek_a.as_bytes(),
        spk_id: initial.spk_id,
        opk_id: initial.opk_id,
        pq_id: initial.pq_id,
        pq_ct: initial.pq_ct.0.clone(),
        inner,
    };

    let mut a = ws_connect(&r, alice.token.as_deref()).await.unwrap();
    let mut b = ws_connect(&r, bob.token.as_deref()).await.unwrap();
    ws_send(
        &mut a,
        json!({"type": "send", "ref": "hello", "to": "bob",
                            "body": STANDARD.encode(env.encode())}),
    )
    .await;
    assert_eq!(ws_next(&mut a, 5).await.unwrap()["type"], "sent");

    let frame = ws_next(&mut b, 5).await.expect("delivered");
    let bytes = STANDARD.decode(frame["body"].as_str().unwrap()).unwrap();
    let Envelope::PreKey(got) = Envelope::decode(&bytes).unwrap() else {
        panic!("expected a PreKeyEnvelope");
    };

    let initial_b = x3dh::InitialMessage {
        ek_a: x25519_dalek::PublicKey::from(got.ek_a),
        spk_id: got.spk_id,
        opk_id: got.opk_id,
        pq_id: got.pq_id,
        pq_ct: ephemera_core::kem::KemCiphertext(got.pq_ct.clone()),
    };
    let pq = bob.pq(got.pq_id);
    ReplayGuard::new().admit(&initial_b, pq.kind).unwrap();
    let sk_b = x3dh::respond(
        &bob.id,
        &bob.spk,
        bob.opk(got.opk_id),
        pq,
        &x25519_dalek::PublicKey::from(got.ik_dh_a),
        &initial_b,
    )
    .unwrap();
    let mut sb = SessionState::responder(
        sk_b,
        ad,
        alice.id.public().sign,
        x25519_dalek::StaticSecret::from(*bob.spk.secret.as_bytes()),
    )
    .unwrap();
    assert_eq!(sb.decrypt(&got.inner).unwrap(), b"hello bob, post-quantum");
    ws_send(&mut b, json!({"type": "ack", "id": frame["id"]})).await;

    let reply = sb.encrypt(b"hi alice").unwrap();
    ws_send(
        &mut b,
        json!({"type": "send", "ref": "r", "to": "alice",
                            "body": STANDARD.encode(reply.encode())}),
    )
    .await;
    assert_eq!(ws_next(&mut b, 5).await.unwrap()["type"], "sent");
    let back = ws_next(&mut a, 5).await.expect("reply delivered");
    let Envelope::Ratchet(m) =
        Envelope::decode(&STANDARD.decode(back["body"].as_str().unwrap()).unwrap()).unwrap()
    else {
        panic!("expected a RatchetMessage");
    };
    assert_eq!(sa.decrypt(&m).unwrap(), b"hi alice");
}

async fn upload(u: &User, to: &str, one_view: bool, bytes: Vec<u8>) -> reqwest::Response {
    u.http
        .post(u.url("/v1/blobs"))
        .header("Authorization", u.bearer())
        .header("x-ephemera-recipient", to)
        .header("x-ephemera-one-view", if one_view { "1" } else { "0" })
        .body(bytes)
        .send()
        .await
        .expect("send")
}

/// T-10: ten simultaneous fetches of a one-view blob. Exactly one succeeds.
#[sqlx::test(migrations = "./migrations")]
async fn one_view_blob_is_retrievable_exactly_once(db: PgPool) {
    let r = relay(db).await;
    let (alice, bob) = pair(&r).await;
    let secret = vec![0x5A; 200_000];
    let resp = upload(&alice, "bob", true, secret.clone()).await;
    assert_eq!(resp.status(), 200);
    let id = resp.json::<Value>().await.unwrap()["blob_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(id.len(), 64, "256-bit id (T-9)");

    assert_eq!(
        alice.get(&format!("/v1/blobs/{id}")).await.status(),
        404,
        "only the recipient"
    );

    let bob = std::sync::Arc::new(bob);
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let (b, id) = (bob.clone(), id.clone());
        tasks.push(tokio::spawn(async move {
            let resp = b.get(&format!("/v1/blobs/{id}")).await;
            (resp.status().as_u16(), resp.bytes().await.unwrap().to_vec())
        }));
    }
    let mut ok = 0;
    let mut gone = 0;
    for t in tasks {
        match t.await.unwrap() {
            (200, body) => {
                assert_eq!(body, secret);
                ok += 1;
            }
            (410, _) => gone += 1,
            (s, _) => panic!("unexpected status {s}"),
        }
    }
    assert_eq!((ok, gone), (1, 9));
}

#[sqlx::test(migrations = "./migrations")]
async fn ordinary_blobs_can_be_fetched_again(db: PgPool) {
    let r = relay(db).await;
    let (alice, bob) = pair(&r).await;
    assert_eq!(
        upload(&alice, "bob", false, vec![]).await.status(),
        400,
        "empty"
    );
    assert_eq!(upload(&alice, "nobody", false, vec![1]).await.status(), 404);
    let too_big = vec![0u8; 4 * 1024 * 1024 + 1];
    assert_eq!(upload(&alice, "bob", false, too_big).await.status(), 413);

    let resp = upload(&alice, "bob", false, vec![1, 2, 3]).await;
    let id = resp.json::<Value>().await.unwrap()["blob_id"]
        .as_str()
        .unwrap()
        .to_string();
    for _ in 0..2 {
        let got = bob.get(&format!("/v1/blobs/{id}")).await;
        assert_eq!(got.status(), 200);
        assert_eq!(got.bytes().await.unwrap().to_vec(), vec![1, 2, 3]);
    }
}
