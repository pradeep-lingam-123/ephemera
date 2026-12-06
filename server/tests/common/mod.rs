//! Test harness: a real relay on a random port over a fresh database, and a
//! client that drives it with real keys from `ephemera-core`.
//!
//! Each `#[sqlx::test]` gets its own database with migrations applied, so
//! tests are isolated and can run in parallel.

#![allow(dead_code)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer};
use ephemera_core::kem::KemPublicKey;
use ephemera_core::keys::{
    IdentityKeyPair, IdentityPublic, OneTimePreKey, PqKind, PqPreKey, PreKeyBundle, SignedPreKey,
    OPK_NONE,
};
use ephemera_server::{app, AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use x25519_dalek::PublicKey;

/// A relay listening on 127.0.0.1 with its own database.
pub struct Relay {
    pub base: String,
    pub ws_base: String,
    pub db: PgPool,
}

pub async fn relay(db: PgPool) -> Relay {
    relay_with(db, |_| {}).await
}

/// A relay with test defaults, then `tweak` applied to its config.
pub async fn relay_with(
    db: PgPool,
    tweak: impl FnOnce(&mut ephemera_server::config::Config),
) -> Relay {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let dir = std::env::temp_dir().join(format!("ephemera-test-{}", uuid::Uuid::new_v4()));
    let blobs = ephemera_server::storage::local(dir.to_str().expect("utf-8")).expect("blob dir");
    let mut config = ephemera_server::config::Config::from_env();
    config.max_blob = 4 * 1024 * 1024;
    config.turn_secret = Some("test-turn-secret".into());
    config.turn_urls = vec!["turn:turn.example.test:3478?transport=udp".into()];
    // Every test client is 127.0.0.1. Tests of the per-address limits set
    // their own values.
    config.register_per_hour = 10_000;
    config.auth_per_minute = 10_000;
    tweak(&mut config);
    let relay_key = ephemera_server::certificates::load_or_create(&db)
        .await
        .expect("relay key");
    let state = AppState::new(db.clone(), blobs, config, relay_key);
    tokio::spawn(async move {
        axum::serve(
            listener,
            app(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .expect("serve");
    });
    Relay {
        base: format!("http://{addr}"),
        ws_base: format!("ws://{addr}"),
        db,
    }
}

/// One user: identity, prekeys, and an HTTP client.
pub struct User {
    pub name: String,
    pub id: IdentityKeyPair,
    pub spk: SignedPreKey,
    pub opks: Vec<OneTimePreKey>,
    pub pq_last_resort: PqPreKey,
    pub pq_one_time: Vec<PqPreKey>,
    pub token: Option<String>,
    pub http: reqwest::Client,
    pub base: String,
}

impl User {
    pub fn new(relay: &Relay, name: &str) -> Self {
        let id = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(1, &id);
        let pq_last_resort = PqPreKey::generate(1, PqKind::LastResort, &id);
        User {
            name: name.to_string(),
            spk,
            opks: Vec::new(),
            pq_last_resort,
            pq_one_time: Vec::new(),
            id,
            token: None,
            http: reqwest::Client::new(),
            base: relay.base.clone(),
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    pub async fn register(&self) -> reqwest::Response {
        self.register_via(None).await
    }

    /// Register, claiming `forwarded_for` in `X-Forwarded-For`.
    pub async fn register_via(&self, forwarded_for: Option<&str>) -> reqwest::Response {
        let public = self.id.public();
        let mut req = self.http.post(self.url("/v1/accounts"));
        if let Some(ip) = forwarded_for {
            req = req.header("x-forwarded-for", ip);
        }
        req.json(&json!({
            "username": self.name,
            "ik_sig": STANDARD.encode(public.sign.as_bytes()),
            "ik_dh": STANDARD.encode(public.dh.as_bytes()),
            "ik_dh_sig": STANDARD.encode(self.id.bind_dh().to_bytes()),
        }))
        .send()
        .await
        .expect("send")
    }

    /// Challenge, sign under `ephemera_auth_v1`, verify, keep the token.
    pub async fn login(&mut self) {
        let ch: Value = self
            .http
            .post(self.url("/v1/auth/challenge"))
            .json(&json!({ "username": self.name }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        let nonce = STANDARD
            .decode(ch["nonce"].as_str().expect("nonce"))
            .expect("b64");
        let mut msg = b"ephemera_auth_v1".to_vec();
        msg.extend_from_slice(&nonce);
        let sig: Signature = self.id.sign.sign(&msg);
        let resp = self
            .http
            .post(self.url("/v1/auth/verify"))
            .json(&json!({
                "nonce": ch["nonce"],
                "signature": STANDARD.encode(sig.to_bytes()),
            }))
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), 200, "verify");
        let body: Value = resp.json().await.expect("json");
        self.token = Some(body["token"].as_str().expect("token").to_string());
    }

    pub fn bearer(&self) -> String {
        format!("Bearer {}", self.token.as_deref().expect("logged in"))
    }

    pub async fn get(&self, path: &str) -> reqwest::Response {
        self.http
            .get(self.url(path))
            .header("Authorization", self.bearer())
            .send()
            .await
            .expect("send")
    }

    pub async fn post_json(&self, path: &str, body: &Value) -> reqwest::Response {
        self.http
            .post(self.url(path))
            .header("Authorization", self.bearer())
            .json(body)
            .send()
            .await
            .expect("send")
    }

    /// Generate `n` classical and `n` ML-KEM one-time prekeys and publish
    /// them, with the SPK and the last-resort key.
    pub async fn publish(&mut self, n: u32) -> reqwest::Response {
        let start = self.opks.len() as u32 + 1;
        let new_opks = OneTimePreKey::generate_batch(start, n);
        // PQ ids are unique across kinds: last-resort is 1, one-time from 1000.
        let pq_start = 1000 + self.pq_one_time.len() as u32;
        let new_pq = PqPreKey::generate_batch(pq_start, n, &self.id);
        let body = json!({
            "spk": {
                "id": self.spk.id,
                "pub": STANDARD.encode(self.spk.public().as_bytes()),
                "sig": STANDARD.encode(self.spk.signature.to_bytes()),
            },
            "one_time": new_opks.iter().map(|k| json!({
                "id": k.id, "pub": STANDARD.encode(k.public().as_bytes())
            })).collect::<Vec<_>>(),
            "pq_last_resort": {
                "id": self.pq_last_resort.id,
                "pub": STANDARD.encode(&self.pq_last_resort.public.0[..]),
                "sig": STANDARD.encode(self.pq_last_resort.signature.to_bytes()),
            },
            "pq_one_time": new_pq.iter().map(|k| json!({
                "id": k.id,
                "pub": STANDARD.encode(&k.public.0[..]),
                "sig": STANDARD.encode(k.signature.to_bytes()),
            })).collect::<Vec<_>>(),
        });
        let resp = self.post_json("/v1/keys/prekeys", &body).await;
        if resp.status() == 200 {
            self.opks.extend(new_opks);
            self.pq_one_time.extend(new_pq);
        }
        resp
    }

    pub fn opk(&self, id: u32) -> Option<&OneTimePreKey> {
        self.opks.iter().find(|k| k.id == id)
    }

    pub fn pq(&self, id: u32) -> &PqPreKey {
        if id == self.pq_last_resort.id {
            &self.pq_last_resort
        } else {
            self.pq_one_time.iter().find(|k| k.id == id).expect("pq id")
        }
    }
}

fn b64(v: &Value, k: &str) -> Vec<u8> {
    STANDARD
        .decode(v[k].as_str().unwrap_or_else(|| panic!("{k}")))
        .expect("b64")
}

fn arr32(v: &Value, k: &str) -> [u8; 32] {
    b64(v, k).as_slice().try_into().expect("32 bytes")
}

/// Parse a bundle the way a client must: every field is untrusted until
/// `PreKeyBundle::verify` passes.
pub fn parse_bundle(v: &Value) -> PreKeyBundle {
    let sig = |k: &str| Signature::from_bytes(&b64(v, k).as_slice().try_into().expect("64 bytes"));
    let opk_id = v["opk_id"].as_u64().expect("opk_id") as u32;
    PreKeyBundle {
        identity: IdentityPublic {
            sign: ed25519_dalek::VerifyingKey::from_bytes(&arr32(v, "ik_sig")).expect("key"),
            dh: PublicKey::from(arr32(v, "ik_dh")),
        },
        identity_binding: sig("ik_dh_sig"),
        spk_id: v["spk_id"].as_u64().expect("spk_id") as u32,
        spk_pub: PublicKey::from(arr32(v, "spk_pub")),
        spk_sig: sig("spk_sig"),
        opk_id,
        opk_pub: if v["opk_pub"].is_null() {
            None
        } else {
            Some(PublicKey::from(arr32(v, "opk_pub")))
        },
        pq_id: v["pq_id"].as_u64().expect("pq_id") as u32,
        pq_kind: PqKind::from_byte(v["pq_kind"].as_u64().expect("pq_kind") as u8).expect("kind"),
        pq_pub: KemPublicKey::from_slice(&b64(v, "pq_pub")).expect("pq key"),
        pq_sig: sig("pq_sig"),
    }
}

pub fn is_opk_none(v: &Value) -> bool {
    v["opk_id"].as_u64() == Some(OPK_NONE as u64) && v["opk_pub"].is_null()
}

// ---------------------------------------------------------------- WebSocket

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

pub type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Open `/v1/ws` the way a browser does: the token rides in a subprotocol.
pub async fn ws_connect(relay: &Relay, token: Option<&str>) -> Result<Ws, String> {
    let mut req = format!("{}/v1/ws", relay.ws_base)
        .into_client_request()
        .expect("request");
    let protocols = match token {
        Some(t) => format!("ephemera.v1, bearer.{t}"),
        None => "ephemera.v1".to_string(),
    };
    req.headers_mut()
        .insert("Sec-WebSocket-Protocol", protocols.parse().expect("header"));
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, resp)) => {
            assert_eq!(
                resp.headers()
                    .get("sec-websocket-protocol")
                    .map(|v| v.to_str().unwrap()),
                Some("ephemera.v1"),
                "server must select the ephemera.v1 subprotocol or browsers abort"
            );
            Ok(ws)
        }
        Err(e) => Err(e.to_string()),
    }
}

pub async fn ws_send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string()))
        .await
        .expect("ws send");
}

/// Next JSON frame, or `None` on close or after `secs`.
pub async fn ws_next(ws: &mut Ws, secs: u64) -> Option<Value> {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(secs), ws.next())
            .await
            .ok()??
            .ok()?;
        match msg {
            Message::Text(t) => return Some(serde_json::from_str(&t).expect("json frame")),
            Message::Close(_) => return None,
            _ => continue,
        }
    }
}

/// Wait for the close frame and return its code.
pub async fn ws_close_code(ws: &mut Ws, secs: u64) -> Option<u16> {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(secs), ws.next())
            .await
            .ok()??;
        match msg {
            Ok(Message::Close(Some(f))) => return Some(f.code.into()),
            Ok(Message::Close(None)) | Err(_) => return None,
            _ => continue,
        }
    }
}
