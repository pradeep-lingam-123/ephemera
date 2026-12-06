//! ephemera's browser client core.
//!
//! The protocol runs in Rust compiled to WebAssembly: the same
//! `ephemera-core` that the conformance suite tests natively. JavaScript only
//! moves bytes (HTTP, WebSocket, IndexedDB) and draws the UI. Nothing in the
//! JavaScript layer touches a key, a ratchet or a plaintext it did not get
//! from here.
//!
//! The exported surface is deliberately small and stringly typed at the edge:
//! JSON strings for structured data, `Uint8Array` for bytes.

#![forbid(unsafe_code)]

pub mod client;

use wasm_bindgen::prelude::*;

use client::{Account, ClientError};

fn js(e: ClientError) -> JsError {
    JsError::new(&e.to_string())
}

fn parse(json: &str) -> Result<serde_json::Value, JsError> {
    serde_json::from_str(json).map_err(|_| JsError::new("malformed"))
}

/// One local account, exported to JavaScript.
#[wasm_bindgen]
pub struct Client {
    inner: Account,
}

#[wasm_bindgen]
impl Client {
    /// A new identity with a full set of prekeys.
    #[wasm_bindgen(constructor)]
    pub fn create(username: &str) -> Client {
        Client {
            inner: Account::create(username),
        }
    }

    /// Restore from `export()` output.
    pub fn import(bytes: &[u8]) -> Result<Client, JsError> {
        Ok(Client {
            inner: Account::import(bytes).map_err(js)?,
        })
    }

    /// Everything, for encrypted persistence. Contains private keys.
    pub fn export(&self) -> Vec<u8> {
        self.inner.export().to_vec()
    }

    /// This account's username.
    pub fn username(&self) -> String {
        self.inner.username().to_string()
    }

    /// JSON body for `POST /v1/accounts`.
    pub fn registration(&self) -> String {
        self.inner.registration().to_string()
    }

    /// Sign a relay challenge nonce (base64) for `/v1/auth/verify`.
    #[wasm_bindgen(js_name = signChallenge)]
    pub fn sign_challenge(&self, nonce_b64: &str) -> Result<String, JsError> {
        self.inner.sign_challenge(nonce_b64).map_err(js)
    }

    /// JSON body for `POST /v1/keys/prekeys`, or `undefined` if nothing is new.
    #[wasm_bindgen(js_name = pendingPublication)]
    pub fn pending_publication(&self) -> Option<String> {
        self.inner.pending_publication().map(|v| v.to_string())
    }

    /// Call after the relay accepted `pendingPublication()`.
    #[wasm_bindgen(js_name = markPublished)]
    pub fn mark_published(&mut self) {
        self.inner.mark_published();
    }

    /// Feed `/v1/keys/count`; true if there are new keys to publish.
    pub fn replenish(&mut self, count_json: &str) -> Result<bool, JsError> {
        Ok(self.inner.replenish(&parse(count_json)?))
    }

    /// Weekly signed and last-resort prekey rotation.
    #[wasm_bindgen(js_name = rotateIfDue)]
    pub fn rotate_if_due(&mut self, now_secs: f64) -> bool {
        self.inner.rotate_if_due(now_secs as u64)
    }

    /// Start a session from a relay bundle. Returns JSON
    /// `{reduced_forward_secrecy, safety_number}`.
    #[wasm_bindgen(js_name = startSession)]
    pub fn start_session(&mut self, peer: &str, bundle_json: &str) -> Result<String, JsError> {
        self.inner
            .start_session(peer, &parse(bundle_json)?)
            .map(|v| v.to_string())
            .map_err(js)
    }

    /// Whether a session with `peer` exists.
    #[wasm_bindgen(js_name = hasSession)]
    pub fn has_session(&self, peer: &str) -> bool {
        self.inner.has_session(peer)
    }

    /// Encrypt a `Content`. Returns JSON `{envelope, message_id}` with the
    /// envelope base64-encoded, ready for a `send` frame.
    pub fn encrypt(
        &mut self,
        peer: &str,
        content_type: u8,
        flags: u8,
        ttl_ms: u32,
        body: &[u8],
        now_ms: f64,
    ) -> Result<String, JsError> {
        use base64::Engine;
        let (env, id) = self
            .inner
            .encrypt(peer, content_type, flags, ttl_ms, body, now_ms as u64)
            .map_err(js)?;
        Ok(serde_json::json!({
            "envelope": base64::engine::general_purpose::STANDARD.encode(env),
            "message_id": hex::encode(id),
        })
        .to_string())
    }

    /// Decrypt an envelope (base64). The result's `from` is worked out from
    /// the envelope itself; the relay does not say who sent it (15.5, 15.6).
    pub fn decrypt(&mut self, envelope_b64: &str) -> Result<String, JsError> {
        use base64::Engine;
        let env = base64::engine::general_purpose::STANDARD
            .decode(envelope_b64)
            .map_err(|_| JsError::new("malformed"))?;
        let r = self.inner.decrypt(&env).map_err(js)?;
        serde_json::to_string(&r).map_err(|_| JsError::new("malformed"))
    }

    /// Pin the relay's certificate key (base64), or confirm it is unchanged.
    #[wasm_bindgen(js_name = pinRelayKey)]
    pub fn pin_relay_key(&mut self, key_b64: &str) -> Result<(), JsError> {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD
            .decode(key_b64)
            .map_err(|_| JsError::new("malformed"))?;
        self.inner.pin_relay_key(&key).map_err(js)
    }

    /// Store our sender certificate (base64) from `/v1/certificate`.
    #[wasm_bindgen(js_name = setCertificate)]
    pub fn set_certificate(&mut self, cert_b64: &str, now_secs: f64) -> Result<(), JsError> {
        use base64::Engine;
        let cert = base64::engine::general_purpose::STANDARD
            .decode(cert_b64)
            .map_err(|_| JsError::new("malformed"))?;
        self.inner
            .set_certificate(&cert, now_secs as u64)
            .map_err(js)
    }

    /// True when a new sender certificate should be fetched.
    #[wasm_bindgen(js_name = needsCertificate)]
    pub fn needs_certificate(&self, now_secs: f64) -> bool {
        self.inner.needs_certificate(now_secs as u64)
    }

    /// Safety number with `peer`.
    #[wasm_bindgen(js_name = safetyNumber)]
    pub fn safety_number(&self, peer: &str) -> Result<String, JsError> {
        self.inner.safety_number(peer).map_err(js)
    }

    /// Mark `peer` verified after an out-of-band comparison.
    #[wasm_bindgen(js_name = markVerified)]
    pub fn mark_verified(&mut self, peer: &str) -> Result<(), JsError> {
        self.inner.mark_verified(peer).map_err(js)
    }

    /// JSON status for `peer`.
    #[wasm_bindgen(js_name = peerStatus)]
    pub fn peer_status(&self, peer: &str) -> String {
        self.inner.peer_status(peer).to_string()
    }

    /// JSON array of peer usernames.
    pub fn peers(&self) -> String {
        serde_json::to_string(&self.inner.peers()).expect("strings serialise")
    }

    /// Forget a peer whose identity changed, after re-verification.
    #[wasm_bindgen(js_name = acceptIdentityChange)]
    pub fn accept_identity_change(&mut self, peer: &str) {
        self.inner.accept_identity_change(peer);
    }
}

/// An attachment sealed under a fresh key, waiting for its blob id.
#[wasm_bindgen]
pub struct SealedAttachment {
    ciphertext: Vec<u8>,
    descriptor: Vec<u8>,
}

#[wasm_bindgen]
impl SealedAttachment {
    /// Ciphertext to upload to `/v1/blobs`.
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }

    /// The `Content` body to send, once the relay has assigned `blob_id`.
    pub fn body(&self, blob_id_hex: &str) -> Result<Vec<u8>, JsError> {
        Ok(client::complete_descriptor(&self.descriptor, blob_id_hex)
            .map_err(js)?
            .to_vec())
    }
}

/// Seal `plaintext` for upload (PROTOCOL.md 7.1).
#[wasm_bindgen(js_name = sealAttachment)]
pub fn seal_attachment(plaintext: &[u8], mime: &str) -> Result<SealedAttachment, JsError> {
    let (ciphertext, descriptor) = client::seal_attachment(plaintext, mime).map_err(js)?;
    Ok(SealedAttachment {
        ciphertext,
        descriptor: descriptor.to_vec(),
    })
}

/// JSON `{blob_id, mime, size}` from a received attachment body.
#[wasm_bindgen(js_name = describeAttachment)]
pub fn describe_attachment(body: &[u8]) -> Result<String, JsError> {
    client::describe_attachment(body)
        .map(|v| v.to_string())
        .map_err(js)
}

/// Verify and decrypt a downloaded attachment.
#[wasm_bindgen(js_name = openAttachment)]
pub fn open_attachment(body: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(client::open_attachment(body, ciphertext)
        .map_err(js)?
        .to_vec())
}

/// Receipt body for a message id (hex) and kind.
#[wasm_bindgen(js_name = receiptBody)]
pub fn receipt_body(message_id_hex: &str, kind: u8) -> Result<Vec<u8>, JsError> {
    let id: [u8; 16] = hex::decode(message_id_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| JsError::new("malformed"))?;
    Ok(ephemera_core::content::receipt(&id, kind))
}

/// JSON `{ref, kind}` from a receipt body.
#[wasm_bindgen(js_name = parseReceipt)]
pub fn parse_receipt(body: &[u8]) -> Result<String, JsError> {
    let (id, kind) =
        ephemera_core::content::parse_receipt(body).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(serde_json::json!({ "ref": hex::encode(id), "kind": kind }).to_string())
}

// ------------------------------------------------------------------ calls

fn random<const N: usize>() -> Vec<u8> {
    use rand_core::{OsRng, RngCore};
    let mut b = vec![0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// A fresh call id (PROTOCOL.md 13.2).
#[wasm_bindgen(js_name = newCallId)]
pub fn new_call_id() -> Vec<u8> {
    random::<{ ephemera_core::sframe::CALL_ID_LEN }>()
}

/// A fresh 32-byte call secret. It leaves this device only inside a
/// ratchet-encrypted call message (T-15).
#[wasm_bindgen(js_name = newCallSecret)]
pub fn new_call_secret() -> Vec<u8> {
    random::<{ ephemera_core::sframe::CALL_SECRET_LEN }>()
}

/// SFrame key material for one sender's track: `key (16) || salt (12)`, and
/// the KID it is used under. The caller imports it into a non-extractable
/// WebCrypto key and wipes this buffer.
#[wasm_bindgen(js_name = sframeKey)]
pub fn sframe_key(
    call_secret: &[u8],
    call_id: &[u8],
    callee: bool,
    video: bool,
) -> Result<SframeKey, JsError> {
    use ephemera_core::sframe;
    let secret: &[u8; sframe::CALL_SECRET_LEN] = call_secret
        .try_into()
        .map_err(|_| JsError::new("malformed"))?;
    let id: &[u8; sframe::CALL_ID_LEN] =
        call_id.try_into().map_err(|_| JsError::new("malformed"))?;
    let kid = sframe::kid(callee, video);
    let base = sframe::base_key(secret, id);
    let (key, salt) = sframe::derive_key_salt(base.as_ref(), kid);
    let mut material = Vec::with_capacity(sframe::KEY_LEN + sframe::NONCE_LEN);
    material.extend_from_slice(key.as_ref());
    material.extend_from_slice(&salt);
    Ok(SframeKey {
        kid: kid as u32,
        material,
    })
}

/// Output of [`sframe_key`].
#[wasm_bindgen]
pub struct SframeKey {
    /// SFrame KID for this sender and track kind.
    pub kid: u32,
    material: Vec<u8>,
}

#[wasm_bindgen]
impl SframeKey {
    /// `key || salt`.
    pub fn material(&self) -> Vec<u8> {
        self.material.clone()
    }
}

impl Drop for SframeKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.material);
    }
}
