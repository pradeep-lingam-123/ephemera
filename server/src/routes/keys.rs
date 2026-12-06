//! Prekey publication and retrieval (PROTOCOL.md 3.2, 3.3).
//!
//! The two atomic statements in this file carry T-3. Handing out a one-time
//! prekey, classical or post-quantum, is a single `DELETE … RETURNING`, never a
//! SELECT followed by a DELETE: two concurrent fetches must never receive the
//! same key, and getting this wrong produces no error, only a guarantee that
//! quietly stops being true.

use std::time::Duration;

use axum::extract::{Path, State};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::auth::{self, Caller};
use crate::error::{ApiError, ApiResult};
use crate::routes::accounts::decode_fixed;
use crate::AppState;

/// Domain separation for signed prekey signatures. Must match
/// `ephemera_core::keys::CTX_SPK`.
pub const CTX_SPK: &[u8] = b"ephemera_spk_v1";
/// Domain separation for ML-KEM prekey signatures. Must match
/// `ephemera_core::keys::CTX_PQPK`.
pub const CTX_PQPK: &[u8] = b"ephemera_pqpk_v1";
/// Sentinel `opk_id` meaning no one-time prekey was available.
pub const OPK_NONE: u32 = 0xFFFF_FFFF;
/// ML-KEM-768 encapsulation key length.
pub const PQ_PUB_LEN: usize = 1184;
/// `kind` for a last-resort ML-KEM prekey.
pub const PQ_LAST_RESORT: i16 = 1;
/// `kind` for a one-time ML-KEM prekey.
pub const PQ_ONE_TIME: i16 = 2;

/// Most one-time prekeys of each kind an account may hold on the relay.
pub const MAX_STORED: i64 = 500;
/// Most one-time prekeys of each kind accepted in one request.
pub const MAX_PER_REQUEST: usize = 200;
/// Bundle fetches allowed per caller per minute (T-2).
pub const BUNDLE_FETCHES_PER_MINUTE: u32 = 30;

/// Signed prekeys stored per account. A client rotates weekly and the
/// sweeper drops superseded keys after 7 days, so a real client holds two or
/// three.
pub const MAX_SIGNED_PREKEYS: i64 = 10;

/// A signed prekey, base64.
#[derive(Debug, Deserialize)]
pub struct SignedPreKeyJson {
    /// Identifier.
    pub id: u32,
    /// X25519 public key.
    #[serde(rename = "pub")]
    pub public: String,
    /// Ed25519 signature.
    pub sig: String,
}

/// A classical one-time prekey, base64. Unsigned by design (PROTOCOL.md 2).
#[derive(Debug, Deserialize)]
pub struct OneTimePreKeyJson {
    /// Identifier.
    pub id: u32,
    /// X25519 public key.
    #[serde(rename = "pub")]
    pub public: String,
}

/// An ML-KEM prekey, base64.
#[derive(Debug, Deserialize)]
pub struct PqPreKeyJson {
    /// Identifier, unique across both kinds.
    pub id: u32,
    /// ML-KEM-768 encapsulation key.
    #[serde(rename = "pub")]
    pub public: String,
    /// Ed25519 signature over `CTX_PQPK || kind || id || pub`.
    pub sig: String,
}

/// Prekeys to publish. Every field is optional so a client can replenish one
/// pool without touching the others.
#[derive(Debug, Deserialize, Default)]
pub struct PublishRequest {
    /// A new signed prekey. The previous one is kept for 7 days (3.2).
    #[serde(default)]
    pub spk: Option<SignedPreKeyJson>,
    /// Classical one-time prekeys to add.
    #[serde(default)]
    pub one_time: Vec<OneTimePreKeyJson>,
    /// A new last-resort ML-KEM prekey, replacing the current one (3.3).
    #[serde(default)]
    pub pq_last_resort: Option<PqPreKeyJson>,
    /// One-time ML-KEM prekeys to add.
    #[serde(default)]
    pub pq_one_time: Vec<PqPreKeyJson>,
}

/// A prekey bundle handed to an initiator.
#[derive(Debug, Serialize)]
pub struct BundleResponse {
    /// Recipient identity, Ed25519.
    pub ik_sig: String,
    /// Recipient identity, X25519.
    pub ik_dh: String,
    /// Binding signature.
    pub ik_dh_sig: String,
    /// Signed prekey identifier.
    pub spk_id: u32,
    /// Signed prekey public.
    pub spk_pub: String,
    /// Signature over the signed prekey.
    pub spk_sig: String,
    /// One-time prekey identifier, `0xFFFFFFFF` when none was available.
    pub opk_id: u32,
    /// One-time prekey public, `null` when none was available (3.2).
    pub opk_pub: Option<String>,
    /// ML-KEM prekey identifier.
    pub pq_id: u32,
    /// 1 = last-resort, 2 = one-time.
    pub pq_kind: u8,
    /// ML-KEM-768 encapsulation key.
    pub pq_pub: String,
    /// Signature over the ML-KEM prekey.
    pub pq_sig: String,
}

/// How many one-time prekeys of each kind the caller has left.
#[derive(Debug, Serialize)]
pub struct CountResponse {
    /// Classical one-time prekeys.
    pub one_time: i64,
    /// ML-KEM one-time prekeys.
    pub pq_one_time: i64,
}

fn signature(b64: &str) -> ApiResult<Signature> {
    let bytes: [u8; 64] = decode_fixed(b64, 64)?
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest)?;
    Ok(Signature::from_bytes(&bytes))
}

fn check_spk(vk: &VerifyingKey, spk: &SignedPreKeyJson) -> ApiResult<(Vec<u8>, Vec<u8>)> {
    let public = decode_fixed(&spk.public, 32)?;
    let sig = signature(&spk.sig)?;
    let mut msg = Vec::with_capacity(CTX_SPK.len() + 36);
    msg.extend_from_slice(CTX_SPK);
    msg.extend_from_slice(&spk.id.to_be_bytes());
    msg.extend_from_slice(&public);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| ApiError::BadRequest)?;
    Ok((public, sig.to_bytes().to_vec()))
}

fn check_pq(vk: &VerifyingKey, kind: i16, pq: &PqPreKeyJson) -> ApiResult<(Vec<u8>, Vec<u8>)> {
    let public = decode_fixed(&pq.public, PQ_PUB_LEN)?;
    let sig = signature(&pq.sig)?;
    let mut msg = Vec::with_capacity(CTX_PQPK.len() + 5 + PQ_PUB_LEN);
    msg.extend_from_slice(CTX_PQPK);
    msg.push(kind as u8);
    msg.extend_from_slice(&pq.id.to_be_bytes());
    msg.extend_from_slice(&public);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| ApiError::BadRequest)?;
    Ok((public, sig.to_bytes().to_vec()))
}

async fn caller_identity(state: &AppState, account_id: Uuid) -> ApiResult<VerifyingKey> {
    let row = sqlx::query("SELECT ik_sig FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::Unauthorised)?;
    auth::parse_verifying_key(&row.get::<Vec<u8>, _>("ik_sig"))
}

/// Publish prekeys.
///
/// Every signature is verified against the caller's registered `ik_sig`
/// before anything is stored. Like the check at registration, this keeps
/// unusable rows out of the database; clients still verify everything
/// themselves because the relay is untrusted (T-1, T-4). The whole request
/// lands in one transaction or not at all.
pub async fn publish(
    State(state): State<AppState>,
    caller: Caller,
    Json(req): Json<PublishRequest>,
) -> ApiResult<()> {
    if req.one_time.len() > MAX_PER_REQUEST || req.pq_one_time.len() > MAX_PER_REQUEST {
        return Err(ApiError::BadRequest);
    }
    let vk = caller_identity(&state, caller.account_id).await?;

    // Verify everything first, so a bad key anywhere rejects the batch.
    let spk = req.spk.as_ref().map(|s| check_spk(&vk, s)).transpose()?;
    let mut otks = Vec::with_capacity(req.one_time.len());
    for k in &req.one_time {
        if k.id == OPK_NONE {
            return Err(ApiError::BadRequest);
        }
        otks.push((k.id, decode_fixed(&k.public, 32)?));
    }
    let pq_lr = req
        .pq_last_resort
        .as_ref()
        .map(|k| check_pq(&vk, PQ_LAST_RESORT, k))
        .transpose()?;
    let mut pq_ot = Vec::with_capacity(req.pq_one_time.len());
    for k in &req.pq_one_time {
        pq_ot.push((k.id, check_pq(&vk, PQ_ONE_TIME, k)?));
    }

    let mut tx = state.db.begin().await?;

    if let (Some(s), Some((public, sig))) = (&req.spk, spk) {
        sqlx::query(
            "INSERT INTO signed_prekeys (account_id, spk_id, spk_pub, spk_sig)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(caller.account_id)
        .bind(s.id as i64)
        .bind(public)
        .bind(sig)
        .execute(&mut *tx)
        .await
        .map_err(conflict_or_internal)?;
    }

    for (id, public) in otks {
        sqlx::query(
            "INSERT INTO one_time_prekeys (account_id, opk_id, opk_pub) VALUES ($1, $2, $3)",
        )
        .bind(caller.account_id)
        .bind(id as i64)
        .bind(public)
        .execute(&mut *tx)
        .await
        .map_err(conflict_or_internal)?;
    }

    if let (Some(k), Some((public, sig))) = (&req.pq_last_resort, pq_lr) {
        sqlx::query("DELETE FROM pq_prekeys WHERE account_id = $1 AND kind = 1")
            .bind(caller.account_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO pq_prekeys (account_id, pq_id, kind, pq_pub, pq_sig)
             VALUES ($1, $2, 1, $3, $4)",
        )
        .bind(caller.account_id)
        .bind(k.id as i64)
        .bind(public)
        .bind(sig)
        .execute(&mut *tx)
        .await
        .map_err(conflict_or_internal)?;
    }

    for (id, (public, sig)) in pq_ot {
        sqlx::query(
            "INSERT INTO pq_prekeys (account_id, pq_id, kind, pq_pub, pq_sig)
             VALUES ($1, $2, 2, $3, $4)",
        )
        .bind(caller.account_id)
        .bind(id as i64)
        .bind(public)
        .bind(sig)
        .execute(&mut *tx)
        .await
        .map_err(conflict_or_internal)?;
    }

    // Enforce the per-account ceiling inside the transaction, so a client
    // cannot fill the database one batch at a time.
    let counts = sqlx::query(
        "SELECT (SELECT count(*) FROM one_time_prekeys WHERE account_id = $1) AS otk,
                (SELECT count(*) FROM pq_prekeys WHERE account_id = $1 AND kind = 2) AS pq,
                (SELECT count(*) FROM signed_prekeys WHERE account_id = $1) AS spk",
    )
    .bind(caller.account_id)
    .fetch_one(&mut *tx)
    .await?;
    if counts.get::<i64, _>("otk") > MAX_STORED
        || counts.get::<i64, _>("pq") > MAX_STORED
        || counts.get::<i64, _>("spk") > MAX_SIGNED_PREKEYS
    {
        return Err(ApiError::BadRequest);
    }

    tx.commit().await?;
    Ok(())
}

fn conflict_or_internal(e: sqlx::Error) -> ApiError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => ApiError::Conflict,
        _ => e.into(),
    }
}

/// Fetch a prekey bundle, consuming one classical and one ML-KEM one-time
/// prekey where available.
///
/// Requires authentication and is rate-limited per caller, so draining
/// someone's one-time pool costs an attacker an account and time (T-2). An
/// unknown username and an account that has not published both answer 404
/// (T-21).
pub async fn bundle(
    State(state): State<AppState>,
    caller: Caller,
    Path(username): Path<String>,
) -> ApiResult<Json<BundleResponse>> {
    if !state.limits.allow(
        caller.account_id,
        "bundle",
        BUNDLE_FETCHES_PER_MINUTE,
        Duration::from_secs(60),
    ) {
        return Err(ApiError::RateLimited);
    }

    let account =
        sqlx::query("SELECT id, ik_sig, ik_dh, ik_dh_sig FROM accounts WHERE username = $1")
            .bind(&username)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound)?;
    let account_id: Uuid = account.get("id");

    let spk = sqlx::query(
        "SELECT spk_id, spk_pub, spk_sig FROM signed_prekeys
          WHERE account_id = $1
          ORDER BY created_at DESC, spk_id DESC
          LIMIT 1",
    )
    .bind(account_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    // T-3: one statement. SKIP LOCKED means two concurrent fetches take two
    // different rows instead of waiting on, and then both deleting, one.
    let opk = sqlx::query(
        "DELETE FROM one_time_prekeys
          WHERE (account_id, opk_id) IN (
                SELECT account_id, opk_id FROM one_time_prekeys
                 WHERE account_id = $1
                 ORDER BY opk_id
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1)
      RETURNING opk_id, opk_pub",
    )
    .bind(account_id)
    .fetch_optional(&state.db)
    .await?;

    // Same rule for ML-KEM one-time keys; fall back to the last-resort key,
    // which is never consumed.
    let pq = sqlx::query(
        "DELETE FROM pq_prekeys
          WHERE (account_id, pq_id) IN (
                SELECT account_id, pq_id FROM pq_prekeys
                 WHERE account_id = $1 AND kind = 2
                 ORDER BY pq_id
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1)
      RETURNING pq_id, kind, pq_pub, pq_sig",
    )
    .bind(account_id)
    .fetch_optional(&state.db)
    .await?;
    let pq = match pq {
        Some(row) => row,
        None => sqlx::query(
            "SELECT pq_id, kind, pq_pub, pq_sig FROM pq_prekeys
              WHERE account_id = $1 AND kind = 1",
        )
        .bind(account_id)
        .fetch_optional(&state.db)
        .await?
        // No ML-KEM key at all: the account cannot be reached until it
        // publishes one. There is no classical fallback (T-24).
        .ok_or(ApiError::NotFound)?,
    };

    let b64 = |row: &sqlx::postgres::PgRow, col: &str| STANDARD.encode(row.get::<Vec<u8>, _>(col));
    Ok(Json(BundleResponse {
        ik_sig: b64(&account, "ik_sig"),
        ik_dh: b64(&account, "ik_dh"),
        ik_dh_sig: b64(&account, "ik_dh_sig"),
        spk_id: spk.get::<i64, _>("spk_id") as u32,
        spk_pub: b64(&spk, "spk_pub"),
        spk_sig: b64(&spk, "spk_sig"),
        opk_id: opk
            .as_ref()
            .map(|r| r.get::<i64, _>("opk_id") as u32)
            .unwrap_or(OPK_NONE),
        opk_pub: opk.as_ref().map(|r| b64(r, "opk_pub")),
        pq_id: pq.get::<i64, _>("pq_id") as u32,
        pq_kind: pq.get::<i16, _>("kind") as u8,
        pq_pub: b64(&pq, "pq_pub"),
        pq_sig: b64(&pq, "pq_sig"),
    }))
}

/// Remaining one-time prekeys for the caller, so it knows when to replenish
/// (PROTOCOL.md 3.2: below 25).
pub async fn count(
    State(state): State<AppState>,
    caller: Caller,
) -> ApiResult<Json<CountResponse>> {
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM one_time_prekeys WHERE account_id = $1) AS otk,
                (SELECT count(*) FROM pq_prekeys WHERE account_id = $1 AND kind = 2) AS pq",
    )
    .bind(caller.account_id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(CountResponse {
        one_time: row.get("otk"),
        pq_one_time: row.get("pq"),
    }))
}
