//! The client state machine: one account, its prekeys, its sessions.
//!
//! Plain Rust with no browser types, so every flow here is tested natively
//! (`cargo test -p ephemera-web`). `lib.rs` is a thin wasm-bindgen layer over
//! it. All cryptography comes from `ephemera-core`; this file only manages
//! keys and sessions and speaks the relay's JSON.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use ephemera_core::content::{self, AttachmentDescriptor, Content};
use ephemera_core::kem::{KemCiphertext, KemPublicKey};
use ephemera_core::keys::{
    IdentityKeyPair, IdentityPublic, OneTimePreKey, PqKind, PqPreKey, PreKeyBundle, SignedPreKey,
    OPK_NONE,
};
use ephemera_core::persist::{self, Reader, Writer};
use ephemera_core::ratchet::{now_secs, SessionPhase, SessionState};
use ephemera_core::x3dh::{self, InitialMessage, ReplayGuard};
use ephemera_core::{fingerprint, Error as CoreError};
use ephemera_wire::{Envelope, PreKeyEnvelope};
use serde::Serialize;
use serde_json::{json, Value};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Keep at least this many one-time prekeys of each kind on the relay.
pub const TARGET_PREKEYS: u32 = 100;
/// Replenish when the relay reports fewer than this (PROTOCOL.md 3.2).
pub const REPLENISH_BELOW: i64 = 25;
/// Rotate the signed prekey and the last-resort ML-KEM key this often.
pub const ROTATE_SECS: u64 = 7 * 24 * 3600;
/// Keep a superseded signed or last-resort prekey this long (3.2).
pub const RETAIN_PREVIOUS_SECS: u64 = 7 * 24 * 3600;

/// Every way a client operation can fail, as a short code the UI can match.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClientError {
    /// The peer's identity key differs from the pinned one. Sending and
    /// receiving are blocked until the user re-verifies (T-1).
    #[error("identity_changed")]
    IdentityChanged,
    /// No session with this peer.
    #[error("no_session")]
    NoSession,
    /// Input from the relay or the UI was malformed.
    #[error("malformed")]
    Malformed,
    /// The message body is over the largest padding bucket; send it as an
    /// attachment (PROTOCOL.md 7.3).
    #[error("too_large")]
    TooLarge,
    /// A protocol check failed: bad signature, replay, failed AEAD.
    #[error("rejected: {0}")]
    Rejected(String),
}

impl From<CoreError> for ClientError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::IdentityChanged => ClientError::IdentityChanged,
            CoreError::TooLarge => ClientError::TooLarge,
            CoreError::MalformedState | CoreError::Wire(_) | CoreError::MalformedKey => {
                ClientError::Malformed
            }
            other => ClientError::Rejected(other.to_string()),
        }
    }
}

type Result<T> = std::result::Result<T, ClientError>;

/// X3DH parameters an initiator repeats in every `PreKeyEnvelope` until the
/// peer first replies (PROTOCOL.md 5.7).
struct Pending {
    ek_a: [u8; 32],
    spk_id: u32,
    opk_id: u32,
    pq_id: u32,
    pq_ct: KemCiphertext,
}

/// Everything known about one peer.
struct Peer {
    /// Pinned on first contact (T-1).
    identity: VerifyingKey,
    session: SessionState,
    pending: Option<Pending>,
    /// For responder sessions: the `EK_A` that created it, so later
    /// `PreKeyEnvelope`s of the same handshake go to this session rather than
    /// tripping the replay guard.
    initial_ek: Option<[u8; 32]>,
    verified: bool,
    reduced_fs: bool,
}

/// One local account.
pub struct Account {
    username: String,
    identity: IdentityKeyPair,
    spk: SignedPreKey,
    spk_created: u64,
    prev_spk: Option<(SignedPreKey, u64)>,
    opks: BTreeMap<u32, OneTimePreKey>,
    next_opk_id: u32,
    pq_last_resort: PqPreKey,
    prev_pq_last_resort: Option<(PqPreKey, u64)>,
    pq_one_time: BTreeMap<u32, PqPreKey>,
    /// Shared by both ML-KEM kinds: ids are unique across kinds (3.3).
    next_pq_id: u32,
    /// Ids at or above these have not been published yet.
    published_opk_below: u32,
    published_pq_below: u32,
    spk_published: bool,
    pq_last_resort_published: bool,
    guard: ReplayGuard,
    peers: BTreeMap<String, Peer>,
}

/// What `decrypt` hands the UI.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Received {
    /// Sender username.
    pub from: String,
    /// `content::TYPE_*`.
    pub content_type: u8,
    /// `content::FLAG_*`.
    pub flags: u8,
    /// Advisory send time.
    pub sent_at_ms: u64,
    /// Lifetime after local view, ms.
    pub ttl_ms: u32,
    /// Body, base64.
    pub body: String,
    /// Receipt reference for this message, hex.
    pub message_id: String,
    /// True when this message created the session.
    pub new_session: bool,
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    STANDARD.decode(s).map_err(|_| ClientError::Malformed)
}

fn arr<const N: usize>(v: &Value, key: &str) -> Result<[u8; N]> {
    let s = v[key].as_str().ok_or(ClientError::Malformed)?;
    unb64(s)?.try_into().map_err(|_| ClientError::Malformed)
}

fn u32_field(v: &Value, key: &str) -> Result<u32> {
    v[key]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(ClientError::Malformed)
}

/// Parse a bundle from the relay's JSON. Every field is untrusted until
/// `PreKeyBundle::verify` passes, which `x3dh::initiate` calls. A bundle with
/// no ML-KEM prekey fails here: there is no classical fallback (T-24).
pub fn parse_bundle(v: &Value) -> Result<PreKeyBundle> {
    let sig = |k: &str| -> Result<Signature> { Ok(Signature::from_bytes(&arr::<64>(v, k)?)) };
    let opk_pub = match &v["opk_pub"] {
        Value::Null => None,
        _ => Some(PublicKey::from(arr::<32>(v, "opk_pub")?)),
    };
    let pq_pub_bytes = unb64(v["pq_pub"].as_str().ok_or(ClientError::Malformed)?)?;
    Ok(PreKeyBundle {
        identity: IdentityPublic {
            sign: VerifyingKey::from_bytes(&arr::<32>(v, "ik_sig")?)
                .map_err(|_| ClientError::Malformed)?,
            dh: PublicKey::from(arr::<32>(v, "ik_dh")?),
        },
        identity_binding: sig("ik_dh_sig")?,
        spk_id: u32_field(v, "spk_id")?,
        spk_pub: PublicKey::from(arr::<32>(v, "spk_pub")?),
        spk_sig: sig("spk_sig")?,
        opk_id: u32_field(v, "opk_id")?,
        opk_pub,
        pq_id: u32_field(v, "pq_id")?,
        pq_kind: PqKind::from_byte(u32_field(v, "pq_kind")? as u8)?,
        pq_pub: KemPublicKey::from_slice(&pq_pub_bytes)?,
        pq_sig: sig("pq_sig")?,
    })
}

impl Account {
    /// A brand-new identity with a full set of prekeys.
    pub fn create(username: &str) -> Self {
        let identity = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(1, &identity);
        let pq_last_resort = PqPreKey::generate(1, PqKind::LastResort, &identity);
        let mut a = Account {
            username: username.to_string(),
            spk,
            spk_created: now_secs(),
            prev_spk: None,
            opks: BTreeMap::new(),
            next_opk_id: 1,
            pq_last_resort,
            prev_pq_last_resort: None,
            pq_one_time: BTreeMap::new(),
            next_pq_id: 2,
            published_opk_below: 1,
            published_pq_below: 2,
            spk_published: false,
            pq_last_resort_published: false,
            guard: ReplayGuard::new(),
            peers: BTreeMap::new(),
            identity,
        };
        a.top_up(TARGET_PREKEYS, TARGET_PREKEYS);
        a
    }

    /// This account's username.
    pub fn username(&self) -> &str {
        &self.username
    }

    fn top_up(&mut self, opk_count: u32, pq_count: u32) {
        for k in OneTimePreKey::generate_batch(self.next_opk_id, opk_count) {
            self.opks.insert(k.id, k);
        }
        self.next_opk_id += opk_count;
        for k in PqPreKey::generate_batch(self.next_pq_id, pq_count, &self.identity) {
            self.pq_one_time.insert(k.id, k);
        }
        self.next_pq_id += pq_count;
    }

    /// Body for `POST /v1/accounts` (PROTOCOL.md 3.1).
    pub fn registration(&self) -> Value {
        let p = self.identity.public();
        json!({
            "username": self.username,
            "ik_sig": b64(p.sign.as_bytes()),
            "ik_dh": b64(p.dh.as_bytes()),
            "ik_dh_sig": b64(&self.identity.bind_dh().to_bytes()),
        })
    }

    /// Sign a relay challenge: `Ed25519(IK_sig, "ephemera_auth_v1" || nonce)`.
    pub fn sign_challenge(&self, nonce_b64: &str) -> Result<String> {
        let nonce = unb64(nonce_b64)?;
        if nonce.len() != 32 {
            return Err(ClientError::Malformed);
        }
        let mut msg = b"ephemera_auth_v1".to_vec();
        msg.extend_from_slice(&nonce);
        Ok(b64(&self.identity.sign.sign(&msg).to_bytes()))
    }

    /// Body for `POST /v1/keys/prekeys` with everything not yet published,
    /// or `None` if there is nothing new.
    pub fn pending_publication(&self) -> Option<Value> {
        let one_time: Vec<Value> = self
            .opks
            .range(self.published_opk_below..)
            .map(|(id, k)| json!({ "id": id, "pub": b64(k.public().as_bytes()) }))
            .collect();
        let pq_one_time: Vec<Value> = self
            .pq_one_time
            .range(self.published_pq_below..)
            .map(|(id, k)| json!({ "id": id, "pub": b64(&k.public.0[..]), "sig": b64(&k.signature.to_bytes()) }))
            .collect();
        if one_time.is_empty()
            && pq_one_time.is_empty()
            && self.spk_published
            && self.pq_last_resort_published
        {
            return None;
        }
        let mut body = json!({ "one_time": one_time, "pq_one_time": pq_one_time });
        if !self.spk_published {
            body["spk"] = json!({
                "id": self.spk.id,
                "pub": b64(self.spk.public().as_bytes()),
                "sig": b64(&self.spk.signature.to_bytes()),
            });
        }
        if !self.pq_last_resort_published {
            let k = &self.pq_last_resort;
            body["pq_last_resort"] = json!({ "id": k.id, "pub": b64(&k.public.0[..]), "sig": b64(&k.signature.to_bytes()) });
        }
        Some(body)
    }

    /// Record that `pending_publication` was accepted by the relay.
    pub fn mark_published(&mut self) {
        self.published_opk_below = self.next_opk_id;
        self.published_pq_below = self.next_pq_id;
        self.spk_published = true;
        self.pq_last_resort_published = true;
    }

    /// Given the relay's `/v1/keys/count`, generate new one-time prekeys if
    /// either pool is below the threshold. Returns true if there is now
    /// something to publish.
    pub fn replenish(&mut self, count: &Value) -> bool {
        let otk = count["one_time"].as_i64().unwrap_or(0);
        let pq = count["pq_one_time"].as_i64().unwrap_or(0);
        let need = |have: i64| {
            if have < REPLENISH_BELOW {
                (i64::from(TARGET_PREKEYS) - have).max(0) as u32
            } else {
                0
            }
        };
        let (a, b) = (need(otk), need(pq));
        if a > 0 || b > 0 {
            self.top_up(a, b);
        }
        self.pending_publication().is_some()
    }

    /// Rotate the signed prekey and the last-resort ML-KEM key weekly,
    /// keeping the previous generation for 7 days for in-flight bundles.
    pub fn rotate_if_due(&mut self, now: u64) -> bool {
        if let Some((_, retired)) = &self.prev_spk {
            if now.saturating_sub(*retired) > RETAIN_PREVIOUS_SECS {
                self.prev_spk = None;
                self.prev_pq_last_resort = None;
            }
        }
        if now.saturating_sub(self.spk_created) < ROTATE_SECS {
            return false;
        }
        let spk = SignedPreKey::generate(self.spk.id + 1, &self.identity);
        let pq = PqPreKey::generate(self.next_pq_id, PqKind::LastResort, &self.identity);
        self.next_pq_id += 1;
        self.prev_spk = Some((std::mem::replace(&mut self.spk, spk), now));
        self.prev_pq_last_resort = Some((std::mem::replace(&mut self.pq_last_resort, pq), now));
        self.spk_created = now;
        self.spk_published = false;
        self.pq_last_resort_published = false;
        true
    }

    fn safety_number_for(&self, peer: &str, identity: &VerifyingKey) -> String {
        fingerprint::display(&fingerprint::safety_number(
            (&self.identity.public().sign, &self.username),
            (identity, peer),
        ))
    }

    /// Start a session from a bundle the relay returned for `peer`.
    pub fn start_session(&mut self, peer: &str, bundle_json: &Value) -> Result<Value> {
        let bundle = parse_bundle(bundle_json)?;
        if let Some(existing) = self.peers.get(peer) {
            if existing.identity != bundle.identity.sign {
                return Err(ClientError::IdentityChanged);
            }
        }
        let (sk, initial) = x3dh::initiate(&self.identity, &bundle)?;
        let ad = x3dh::associated_data(&self.identity.public().sign, &bundle.identity.sign);
        let session = SessionState::initiator(sk, ad, bundle.identity.sign, bundle.spk_pub)?;
        let reduced = bundle.is_reduced_forward_secrecy();
        let verified = self.peers.get(peer).map(|p| p.verified).unwrap_or(false);
        self.peers.insert(
            peer.to_string(),
            Peer {
                identity: bundle.identity.sign,
                session,
                pending: Some(Pending {
                    ek_a: *initial.ek_a.as_bytes(),
                    spk_id: initial.spk_id,
                    opk_id: initial.opk_id,
                    pq_id: initial.pq_id,
                    pq_ct: initial.pq_ct,
                }),
                initial_ek: None,
                verified,
                reduced_fs: reduced,
            },
        );
        Ok(json!({
            "reduced_forward_secrecy": reduced,
            "safety_number": self.safety_number_for(peer, &bundle.identity.sign),
        }))
    }

    /// Whether a session with `peer` exists.
    pub fn has_session(&self, peer: &str) -> bool {
        self.peers.contains_key(peer)
    }

    /// Encrypt one `Content` for `peer`. Returns the envelope and its
    /// message id.
    pub fn encrypt(
        &mut self,
        peer: &str,
        content_type: u8,
        flags: u8,
        ttl_ms: u32,
        body: &[u8],
        now_ms: u64,
    ) -> Result<(Vec<u8>, [u8; 16])> {
        let my_ik = self.identity.public();
        let p = self.peers.get_mut(peer).ok_or(ClientError::NoSession)?;
        let plaintext = Content {
            content_type,
            flags,
            sent_at_ms: now_ms,
            ttl_ms,
            body: body.to_vec(),
        }
        // Padded to its bucket (7.3). Fails before the ratchet moves.
        .encode()?;
        let msg = p.session.encrypt(&plaintext)?;
        let envelope = match (&p.pending, p.session.phase) {
            (Some(pending), SessionPhase::PendingInitial) => PreKeyEnvelope {
                ik_sig_a: *my_ik.sign.as_bytes(),
                ik_dh_a: *my_ik.dh.as_bytes(),
                ik_dh_sig: self.identity.bind_dh().to_bytes(),
                ek_a: pending.ek_a,
                spk_id: pending.spk_id,
                opk_id: pending.opk_id,
                pq_id: pending.pq_id,
                pq_ct: pending.pq_ct.0.clone(),
                inner: msg,
            }
            .encode(),
            _ => msg.encode(),
        };
        let id = content::message_id(&envelope);
        Ok((envelope, id))
    }

    /// Decrypt an envelope the relay says came from `from`.
    pub fn decrypt(&mut self, from: &str, envelope: &[u8]) -> Result<Received> {
        let message_id = content::message_id(envelope);
        let (plaintext, new_session) = match Envelope::decode(envelope).map_err(CoreError::from)? {
            Envelope::Ratchet(m) => {
                let p = self.peers.get_mut(from).ok_or(ClientError::NoSession)?;
                if p.session.phase == SessionPhase::IdentityChanged {
                    return Err(ClientError::IdentityChanged);
                }
                let pt = Zeroizing::new(p.session.decrypt(&m)?);
                if p.session.phase == SessionPhase::Established {
                    p.pending = None;
                }
                (pt, false)
            }
            Envelope::PreKey(env) => self.receive_prekey(from, &env)?,
        };
        let c = Content::decode(&plaintext)?;
        Ok(Received {
            from: from.to_string(),
            content_type: c.content_type,
            flags: c.flags,
            sent_at_ms: c.sent_at_ms,
            ttl_ms: c.ttl_ms,
            body: b64(&c.body),
            message_id: hex::encode(message_id),
            new_session,
        })
    }

    fn receive_prekey(
        &mut self,
        from: &str,
        env: &PreKeyEnvelope,
    ) -> Result<(Zeroizing<Vec<u8>>, bool)> {
        let claimed =
            VerifyingKey::from_bytes(&env.ik_sig_a).map_err(|_| ClientError::Malformed)?;
        // The agreement key must be signed by the identity we are about to
        // pin. Without this, a relay pairs someone else's signing key with
        // its own X25519 key, completes PQXDH, and the safety number still
        // matches the genuine identity (T-27). Checked before anything else
        // looks at the envelope.
        IdentityPublic {
            sign: claimed,
            dh: PublicKey::from(env.ik_dh_a),
        }
        .verify_binding(&Signature::from_bytes(&env.ik_dh_sig))
        .map_err(|_| ClientError::Rejected("identity binding signature invalid".into()))?;
        if let Some(p) = self.peers.get_mut(from) {
            if p.identity != claimed {
                // A different key for a known name: the relay may be
                // substituting identities. Block until the user re-verifies.
                p.session.phase = SessionPhase::IdentityChanged;
                return Err(ClientError::IdentityChanged);
            }
            // Further messages of a handshake we already completed.
            if p.initial_ek == Some(env.ek_a) {
                let pt = p.session.decrypt(&env.inner)?;
                return Ok((Zeroizing::new(pt), false));
            }
        }

        let initial = InitialMessage {
            ek_a: PublicKey::from(env.ek_a),
            spk_id: env.spk_id,
            opk_id: env.opk_id,
            pq_id: env.pq_id,
            pq_ct: KemCiphertext(env.pq_ct.clone()),
        };
        let spk = if env.spk_id == self.spk.id {
            &self.spk
        } else {
            match &self.prev_spk {
                Some((k, _)) if k.id == env.spk_id => k,
                _ => return Err(ClientError::Rejected("unknown signed prekey".into())),
            }
        };
        let opk = if env.opk_id == OPK_NONE {
            None
        } else {
            Some(
                self.opks
                    .get(&env.opk_id)
                    .ok_or_else(|| ClientError::Rejected(CoreError::PrekeyConsumed.to_string()))?,
            )
        };
        let pq = if env.pq_id == self.pq_last_resort.id {
            &self.pq_last_resort
        } else if let Some(k) = self.pq_one_time.get(&env.pq_id) {
            k
        } else {
            match &self.prev_pq_last_resort {
                Some((k, _)) if k.id == env.pq_id => k,
                _ => return Err(ClientError::Rejected(CoreError::PrekeyConsumed.to_string())),
            }
        };

        // Work on copies; commit only after the first message authenticates
        // (the same rule as T-22, applied to session creation).
        let mut guard = self.guard.clone();
        guard.admit(&initial, pq.kind)?;
        let sk = x3dh::respond(
            &self.identity,
            spk,
            opk,
            pq,
            &PublicKey::from(env.ik_dh_a),
            &initial,
        )?;
        let ad = x3dh::associated_data(&claimed, &self.identity.public().sign);
        let mut session =
            SessionState::responder(sk, ad, claimed, StaticSecret::from(spk.secret.to_bytes()))?;
        let pt = session.decrypt(&env.inner)?;

        // Authenticated: commit. One-time keys are deleted now (4.2).
        self.guard = guard;
        let pq_kind = pq.kind;
        if env.opk_id != OPK_NONE {
            self.opks.remove(&env.opk_id);
        }
        if pq_kind == PqKind::OneTime {
            self.pq_one_time.remove(&env.pq_id);
        }
        let verified = self.peers.get(from).map(|p| p.verified).unwrap_or(false);
        self.peers.insert(
            from.to_string(),
            Peer {
                identity: claimed,
                session,
                pending: None,
                initial_ek: Some(env.ek_a),
                verified,
                reduced_fs: env.opk_id == OPK_NONE,
            },
        );
        Ok((Zeroizing::new(pt), true))
    }

    /// Safety number with `peer`, twelve groups of five digits.
    pub fn safety_number(&self, peer: &str) -> Result<String> {
        let p = self.peers.get(peer).ok_or(ClientError::NoSession)?;
        Ok(self.safety_number_for(peer, &p.identity))
    }

    /// Record that the user compared safety numbers out of band.
    pub fn mark_verified(&mut self, peer: &str) -> Result<()> {
        self.peers
            .get_mut(peer)
            .ok_or(ClientError::NoSession)?
            .verified = true;
        Ok(())
    }

    /// Peer status for the UI.
    pub fn peer_status(&self, peer: &str) -> Value {
        match self.peers.get(peer) {
            None => json!({ "exists": false }),
            Some(p) => json!({
                "exists": true,
                "verified": p.verified,
                "reduced_forward_secrecy": p.reduced_fs,
                "identity_changed": p.session.phase == SessionPhase::IdentityChanged,
                "pending_initial": p.session.phase == SessionPhase::PendingInitial,
            }),
        }
    }

    /// Known peers, for the contact list.
    pub fn peers(&self) -> Vec<String> {
        self.peers.keys().cloned().collect()
    }

    /// After the user has re-verified a changed identity out of band, forget
    /// the old one. The next bundle or message pins the new key. Verified
    /// status is reset: the new key has not been compared.
    pub fn accept_identity_change(&mut self, peer: &str) {
        self.peers.remove(peer);
    }

    /// Persist everything. The result holds private keys: the caller MUST
    /// encrypt it at rest (TA-2).
    pub fn export(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.bytes(self.username.as_bytes());
        persist::put_identity(&mut w, &self.identity);
        persist::put_spk(&mut w, &self.spk);
        w.u64(self.spk_created);
        match &self.prev_spk {
            Some((k, t)) => {
                w.u8(1);
                persist::put_spk(&mut w, k);
                w.u64(*t);
            }
            None => w.u8(0),
        }
        w.u32(self.opks.len() as u32);
        for k in self.opks.values() {
            persist::put_opk(&mut w, k);
        }
        w.u32(self.next_opk_id);
        persist::put_pq(&mut w, &self.pq_last_resort);
        match &self.prev_pq_last_resort {
            Some((k, t)) => {
                w.u8(1);
                persist::put_pq(&mut w, k);
                w.u64(*t);
            }
            None => w.u8(0),
        }
        w.u32(self.pq_one_time.len() as u32);
        for k in self.pq_one_time.values() {
            persist::put_pq(&mut w, k);
        }
        w.u32(self.next_pq_id);
        w.u32(self.published_opk_below);
        w.u32(self.published_pq_below);
        w.u8(self.spk_published as u8);
        w.u8(self.pq_last_resort_published as u8);
        persist::put_guard(&mut w, &self.guard);
        w.u32(self.peers.len() as u32);
        for (name, p) in &self.peers {
            w.bytes(name.as_bytes());
            w.raw(p.identity.as_bytes());
            w.u8(p.verified as u8);
            w.u8(p.reduced_fs as u8);
            w.opt32(p.initial_ek.as_ref());
            match &p.pending {
                Some(pd) => {
                    w.u8(1);
                    w.raw(&pd.ek_a);
                    w.u32(pd.spk_id);
                    w.u32(pd.opk_id);
                    w.u32(pd.pq_id);
                    w.raw(&pd.pq_ct.0[..]);
                }
                None => w.u8(0),
            }
            w.bytes(&persist::encode_session(&p.session));
        }
        w.finish()
    }

    /// Restore from [`Account::export`].
    pub fn import(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes)?;
        let username =
            String::from_utf8(r.bytes()?.to_vec()).map_err(|_| ClientError::Malformed)?;
        let identity = persist::get_identity(&mut r)?;
        let spk = persist::get_spk(&mut r)?;
        let spk_created = r.u64()?;
        let prev_spk = match r.u8()? {
            1 => Some((persist::get_spk(&mut r)?, r.u64()?)),
            _ => None,
        };
        let mut opks = BTreeMap::new();
        for _ in 0..r.u32()? {
            let k = persist::get_opk(&mut r)?;
            opks.insert(k.id, k);
        }
        let next_opk_id = r.u32()?;
        let pq_last_resort = persist::get_pq(&mut r)?;
        let prev_pq_last_resort = match r.u8()? {
            1 => Some((persist::get_pq(&mut r)?, r.u64()?)),
            _ => None,
        };
        let mut pq_one_time = BTreeMap::new();
        for _ in 0..r.u32()? {
            let k = persist::get_pq(&mut r)?;
            pq_one_time.insert(k.id, k);
        }
        let next_pq_id = r.u32()?;
        let published_opk_below = r.u32()?;
        let published_pq_below = r.u32()?;
        let spk_published = r.u8()? == 1;
        let pq_last_resort_published = r.u8()? == 1;
        let guard = persist::get_guard(&mut r)?;
        let mut peers = BTreeMap::new();
        for _ in 0..r.u32()? {
            let name =
                String::from_utf8(r.bytes()?.to_vec()).map_err(|_| ClientError::Malformed)?;
            let identity =
                VerifyingKey::from_bytes(&r.arr()?).map_err(|_| ClientError::Malformed)?;
            let verified = r.u8()? == 1;
            let reduced_fs = r.u8()? == 1;
            let initial_ek = r.opt32()?;
            let pending = match r.u8()? {
                1 => Some(Pending {
                    ek_a: r.arr()?,
                    spk_id: r.u32()?,
                    opk_id: r.u32()?,
                    pq_id: r.u32()?,
                    pq_ct: KemCiphertext(Box::new(r.arr()?)),
                }),
                _ => None,
            };
            let session = persist::decode_session(r.bytes()?)?;
            peers.insert(
                name,
                Peer {
                    identity,
                    session,
                    pending,
                    initial_ek,
                    verified,
                    reduced_fs,
                },
            );
        }
        r.done()?;
        Ok(Account {
            username,
            identity,
            spk,
            spk_created,
            prev_spk,
            opks,
            next_opk_id,
            pq_last_resort,
            prev_pq_last_resort,
            pq_one_time,
            next_pq_id,
            published_opk_below,
            published_pq_below,
            spk_published,
            pq_last_resort_published,
            guard,
            peers,
        })
    }
}

/// Seal an attachment. Returns the ciphertext to upload and the descriptor
/// (with a zero blob id) to complete once the relay assigns one.
pub fn seal_attachment(plaintext: &[u8], mime: &str) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let sealed = content::seal_attachment(plaintext, mime)?;
    Ok((sealed.ciphertext.clone(), sealed.descriptor.encode()))
}

/// Fill in the relay's blob id, producing the `Content` body to send.
pub fn complete_descriptor(descriptor: &[u8], blob_id_hex: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut d = AttachmentDescriptor::decode(descriptor)?;
    d.blob_id = hex::decode(blob_id_hex)
        .map_err(|_| ClientError::Malformed)?
        .try_into()
        .map_err(|_| ClientError::Malformed)?;
    Ok(d.encode())
}

/// Read the public parts of a received descriptor.
pub fn describe_attachment(body: &[u8]) -> Result<Value> {
    let d = AttachmentDescriptor::decode(body)?;
    Ok(json!({
        "blob_id": hex::encode(d.blob_id),
        "mime": d.mime,
        "size": d.plaintext_len,
    }))
}

/// Decrypt a downloaded attachment, digest first.
pub fn open_attachment(body: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = AttachmentDescriptor::decode(body)?;
    Ok(content::open_attachment(&d, ciphertext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simulates the relay: turns Bob's published keys into the bundle JSON
    /// the server would return, consuming one-time keys as it goes.
    struct FakeRelay {
        published: Value,
        identity: Value,
        opk_cursor: usize,
        pq_cursor: usize,
    }

    impl FakeRelay {
        fn new(bob: &mut Account) -> Self {
            let published = bob.pending_publication().unwrap();
            bob.mark_published();
            FakeRelay {
                identity: bob.registration(),
                published,
                opk_cursor: 0,
                pq_cursor: 0,
            }
        }

        fn bundle(&mut self) -> Value {
            let otk = self.published["one_time"]
                .as_array()
                .unwrap()
                .get(self.opk_cursor)
                .cloned();
            let pq_ot = self.published["pq_one_time"]
                .as_array()
                .unwrap()
                .get(self.pq_cursor)
                .cloned();
            self.opk_cursor += 1;
            self.pq_cursor += 1;
            let (pq, kind) = match pq_ot {
                Some(k) => (k, 2),
                None => (self.published["pq_last_resort"].clone(), 1),
            };
            json!({
                "ik_sig": self.identity["ik_sig"], "ik_dh": self.identity["ik_dh"],
                "ik_dh_sig": self.identity["ik_dh_sig"],
                "spk_id": self.published["spk"]["id"], "spk_pub": self.published["spk"]["pub"],
                "spk_sig": self.published["spk"]["sig"],
                "opk_id": otk.as_ref().map(|k| k["id"].clone()).unwrap_or(json!(OPK_NONE)),
                "opk_pub": otk.map(|k| k["pub"].clone()).unwrap_or(Value::Null),
                "pq_id": pq["id"], "pq_kind": kind, "pq_pub": pq["pub"], "pq_sig": pq["sig"],
            })
        }
    }

    fn text(a: &mut Account, to: &str, s: &str) -> Vec<u8> {
        a.encrypt(to, content::TYPE_TEXT, 0, 0, s.as_bytes(), 1)
            .unwrap()
            .0
    }

    fn read(b: &mut Account, from: &str, env: &[u8]) -> String {
        let r = b.decrypt(from, env).unwrap();
        String::from_utf8(STANDARD.decode(r.body).unwrap()).unwrap()
    }

    #[test]
    fn conversation_with_prekey_envelopes_until_first_reply() {
        let mut alice = Account::create("alice");
        let mut bob = Account::create("bob");
        let mut relay = FakeRelay::new(&mut bob);

        let info = alice.start_session("bob", &relay.bundle()).unwrap();
        assert_eq!(info["reduced_forward_secrecy"], false);

        // Three messages before Bob replies: all PreKeyEnvelopes of the same
        // handshake. Out of order on purpose.
        let m1 = text(&mut alice, "bob", "one");
        let m2 = text(&mut alice, "bob", "two");
        let m3 = text(&mut alice, "bob", "three");
        assert!(matches!(
            Envelope::decode(&m2).unwrap(),
            Envelope::PreKey(_)
        ));
        assert_eq!(read(&mut bob, "alice", &m2), "two");
        assert_eq!(read(&mut bob, "alice", &m1), "one");
        assert_eq!(read(&mut bob, "alice", &m3), "three");

        let r = text(&mut bob, "alice", "hi alice");
        assert_eq!(read(&mut alice, "bob", &r), "hi alice");
        let m4 = text(&mut alice, "bob", "four");
        assert!(
            matches!(Envelope::decode(&m4).unwrap(), Envelope::Ratchet(_)),
            "established"
        );
        assert_eq!(read(&mut bob, "alice", &m4), "four");

        assert_eq!(
            alice.safety_number("bob").unwrap(),
            bob.safety_number("alice").unwrap()
        );
        assert_eq!(bob.opks.len(), 99, "the used OPK is deleted");
        assert_eq!(bob.pq_one_time.len(), 99, "the used ML-KEM key is deleted");
    }

    /// A malicious relay pairs Alice's real Ed25519 key with an X25519 key of
    /// its own and opens a session with Bob as "alice". It can run PQXDH,
    /// because only `ik_dh` enters the key agreement. Without the binding
    /// signature, Bob would pin Alice's genuine signing key, so the safety
    /// number would match the real Alice's and verification would not
    /// detect the impostor (T-1, keys::IdentityPublic::verify_binding).
    #[test]
    fn relay_cannot_pair_alices_signing_key_with_its_own_dh_key() {
        let alice = Account::create("alice");
        let mut bob = Account::create("bob");
        let mut relay = FakeRelay::new(&mut bob);
        let bundle = parse_bundle(&relay.bundle()).unwrap();

        // The relay's own identity: it holds this X25519 private key.
        let relay_id = IdentityKeyPair::generate();
        let (sk, initial) = x3dh::initiate(&relay_id, &bundle).unwrap();
        let alice_sig = alice.identity.public().sign;
        let ad = x3dh::associated_data(&alice_sig, &bundle.identity.sign);
        let mut session =
            SessionState::initiator(sk, ad, bundle.identity.sign, bundle.spk_pub).unwrap();
        let body = Content {
            content_type: content::TYPE_TEXT,
            flags: 0,
            sent_at_ms: 1,
            ttl_ms: 0,
            body: b"hi bob, it's alice".to_vec(),
        }
        .encode()
        .unwrap();
        let forged = Envelope::PreKey(PreKeyEnvelope {
            ik_sig_a: *alice_sig.as_bytes(),
            ik_dh_a: *relay_id.public().dh.as_bytes(),
            ik_dh_sig: relay_id.bind_dh().to_bytes(), // the relay cannot sign as Alice
            ek_a: *initial.ek_a.as_bytes(),
            spk_id: initial.spk_id,
            opk_id: initial.opk_id,
            pq_id: initial.pq_id,
            pq_ct: initial.pq_ct.0.clone(),
            inner: session.encrypt(&body).unwrap(),
        })
        .encode();

        let before = bob.export();
        assert!(bob.decrypt("alice", &forged).is_err(), "impostor accepted");
        assert_eq!(*bob.export(), *before, "nothing pinned, no key consumed");
    }

    /// Conformance item 21 end to end (PROTOCOL.md 7.3, 11).
    #[test]
    fn padding_hides_lengths_and_refuses_oversize_before_the_ratchet_moves() {
        let mut alice = Account::create("alice");
        let mut bob = Account::create("bob");
        let mut relay = FakeRelay::new(&mut bob);
        alice.start_session("bob", &relay.bundle()).unwrap();

        // The largest message fits the wire limit even as a PreKeyEnvelope,
        // the envelope with the most overhead.
        let biggest = "x".repeat(content::MAX_BODY);
        let first = text(&mut alice, "bob", &biggest);
        assert!(matches!(
            Envelope::decode(&first).unwrap(),
            Envelope::PreKey(_)
        ));
        assert!(
            first.len() <= ephemera_wire::MAX_ENVELOPE,
            "{} bytes",
            first.len()
        );
        assert_eq!(read(&mut bob, "alice", &first), biggest);

        // One byte more is refused, and the session is untouched: the next
        // message still decrypts in order.
        let too_big = vec![b'x'; content::MAX_BODY + 1];
        let before = alice.export();
        assert_eq!(
            alice.encrypt("bob", content::TYPE_TEXT, 0, 0, &too_big, 1),
            Err(ClientError::TooLarge)
        );
        assert_eq!(
            *alice.export(),
            *before,
            "no state changed, not even a chain step"
        );
        let reply = text(&mut bob, "alice", "got it");
        assert_eq!(read(&mut alice, "bob", &reply), "got it");

        // Established: "ok", a 200-character text and a receipt are all the
        // same length on the wire.
        let ok = text(&mut alice, "bob", "ok");
        let long = text(&mut alice, "bob", &"y".repeat(200));
        let id = content::message_id(&ok);
        let (rcpt, _) = bob
            .encrypt(
                "alice",
                content::TYPE_RECEIPT,
                0,
                0,
                &content::receipt(&id, 1),
                1,
            )
            .unwrap();
        assert_eq!(ok.len(), long.len());
        assert_eq!(ok.len(), rcpt.len());
        assert_eq!(read(&mut bob, "alice", &ok), "ok");
        assert_eq!(read(&mut bob, "alice", &long), "y".repeat(200));
    }

    #[test]
    fn replayed_handshake_from_a_new_ephemeral_is_rejected_after_consumption() {
        let mut alice = Account::create("alice");
        let mut bob = Account::create("bob");
        let mut relay = FakeRelay::new(&mut bob);
        let bundle = relay.bundle();
        alice.start_session("bob", &bundle).unwrap();
        let m = text(&mut alice, "bob", "first");
        read(&mut bob, "alice", &m);

        // Mallory reuses the same bundle with a fresh EK_A: the OPK is gone.
        let mut mallory = Account::create("alice");
        mallory.start_session("bob", &bundle).unwrap();
        let forged = text(&mut mallory, "bob", "evil");
        assert!(bob.decrypt("alice", &forged).is_err());
    }

    #[test]
    fn changed_identity_blocks_until_accepted() {
        let mut alice = Account::create("alice");
        let mut bob = Account::create("bob");
        let mut relay = FakeRelay::new(&mut bob);
        alice.start_session("bob", &relay.bundle()).unwrap();
        let m = text(&mut alice, "bob", "hello");
        read(&mut bob, "alice", &m);

        // A different "alice" (a substituted key) writes to Bob.
        let mut imposter = Account::create("alice");
        imposter.start_session("bob", &relay.bundle()).unwrap();
        let evil = text(&mut imposter, "bob", "it's me, honest");
        assert_eq!(
            bob.decrypt("alice", &evil),
            Err(ClientError::IdentityChanged)
        );
        assert_eq!(bob.peer_status("alice")["identity_changed"], true);
        assert!(
            bob.encrypt("alice", content::TYPE_TEXT, 0, 0, b"x", 1)
                .is_err(),
            "sending blocked"
        );

        // Only after the user re-verifies out of band.
        bob.accept_identity_change("alice");
        assert_eq!(read(&mut bob, "alice", &evil), "it's me, honest");
        assert_eq!(bob.peer_status("alice")["verified"], false);
    }

    #[test]
    fn export_and_import_preserve_everything() {
        let mut alice = Account::create("alice");
        let mut bob = Account::create("bob");
        let mut relay = FakeRelay::new(&mut bob);
        alice.start_session("bob", &relay.bundle()).unwrap();
        let m1 = text(&mut alice, "bob", "before restart");

        let mut alice = Account::import(&alice.export()).unwrap();
        let mut bob = Account::import(&bob.export()).unwrap();
        assert_eq!(read(&mut bob, "alice", &m1), "before restart");
        let mut bob = Account::import(&bob.export()).unwrap();
        let r = text(&mut bob, "alice", "after restart");
        assert_eq!(read(&mut alice, "bob", &r), "after restart");
        assert!(
            bob.pending_publication().is_none(),
            "publication state survives"
        );
    }

    #[test]
    fn replenish_and_rotation() {
        let mut bob = Account::create("bob");
        bob.pending_publication().unwrap();
        bob.mark_published();
        assert!(!bob.replenish(&json!({ "one_time": 60, "pq_one_time": 60 })));
        assert!(bob.replenish(&json!({ "one_time": 10, "pq_one_time": 30 })));
        let p = bob.pending_publication().unwrap();
        assert_eq!(p["one_time"].as_array().unwrap().len(), 90);
        assert_eq!(p["pq_one_time"].as_array().unwrap().len(), 0);

        let now = bob.spk_created;
        assert!(!bob.rotate_if_due(now + 60));
        assert!(bob.rotate_if_due(now + ROTATE_SECS + 1));
        assert_eq!(bob.spk.id, 2);
        assert!(bob.prev_spk.is_some(), "kept for in-flight bundles");
        let p = bob.pending_publication().unwrap();
        assert!(p.get("spk").is_some() && p.get("pq_last_resort").is_some());
        // A week later: generation 1 has aged out, and generation 2 is now
        // the retained previous key.
        bob.rotate_if_due(now + ROTATE_SECS + RETAIN_PREVIOUS_SECS + 10);
        assert_eq!(bob.prev_spk.as_ref().map(|(k, _)| k.id), Some(2));
        assert_eq!(bob.spk.id, 3);
    }

    #[test]
    fn bundle_without_ml_kem_key_is_refused() {
        let mut alice = Account::create("alice");
        let mut bob = Account::create("bob");
        let mut relay = FakeRelay::new(&mut bob);
        let mut b = relay.bundle();
        b.as_object_mut().unwrap().remove("pq_pub");
        assert_eq!(alice.start_session("bob", &b), Err(ClientError::Malformed));
    }

    #[test]
    fn attachments_round_trip_through_descriptors() {
        let (ct, descriptor) = seal_attachment(b"voice note", "audio/webm").unwrap();
        let body = complete_descriptor(&descriptor, &"ab".repeat(32)).unwrap();
        let info = describe_attachment(&body).unwrap();
        assert_eq!(info["mime"], "audio/webm");
        assert_eq!(info["size"], 10);
        assert_eq!(&open_attachment(&body, &ct).unwrap()[..], b"voice note");
    }
}
