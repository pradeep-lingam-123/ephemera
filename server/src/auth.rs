//! Challenge-response authentication (PROTOCOL.md 10.1).
//!
//! A client proves control of its Ed25519 identity key by signing a
//! server-issued nonce under the `ephemera_auth_v1` context string. There is
//! no password and no recoverable credential anywhere in the system.
//!
//! The server verifies signatures. It never holds a private key.
//!
//! A successful verification returns a short-lived opaque session token
//! (PROTOCOL.md 10.2). Only its SHA-256 is stored. Protected routes take a
//! [`Caller`] argument, which axum fills from the `Authorization: Bearer`
//! header, or for WebSockets from a `bearer.<token>` subprotocol, because
//! browsers cannot set headers on a WebSocket and a query string would end up
//! in access logs (T-19).

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::AppState;

/// Domain separation for authentication challenges (PROTOCOL.md 10.1).
/// Distinct from every other context string in the system so a signature
/// harvested here cannot be replayed as a prekey signature or an identity
/// binding.
pub const CTX_AUTH: &[u8] = b"ephemera_auth_v1";

/// Domain separation for the identity binding signature (PROTOCOL.md 3.1).
/// Must match `ephemera_core::keys::CTX_IKDH`. Duplicated, not imported,
/// because this crate deliberately has no dependency on the core.
pub const CTX_IKDH: &[u8] = b"ephemera_ikdh_v1";

/// How long an issued challenge remains valid.
pub const CHALLENGE_TTL_SECS: i64 = 60;

/// How long a session token remains valid. There is no refresh: the client
/// signs a fresh challenge (PROTOCOL.md 10.2).
pub const TOKEN_TTL_SECS: i64 = 15 * 60;

/// Prefix of the WebSocket subprotocol that carries a token.
pub const WS_BEARER_PREFIX: &str = "bearer.";

/// The WebSocket subprotocol the server agrees to.
pub const WS_PROTOCOL: &str = "ephemera.v1";

/// An authenticated caller.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    /// The authenticated account.
    pub account_id: Uuid,
    /// When the presenting token expires. A WebSocket closes at this instant,
    /// so a connection never outlives its token (PROTOCOL.md 10.2).
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// A freshly issued session token.
pub struct IssuedToken {
    /// The token to hand to the client, base64url without padding.
    pub token: String,
    /// Seconds until expiry.
    pub expires_in: i64,
}

/// Issue a session token for `account_id`. The plaintext token is returned
/// once and never stored.
pub async fn issue_token(state: &AppState, account_id: Uuid) -> ApiResult<IssuedToken> {
    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    let hash = Sha256::digest(token);

    sqlx::query(
        "INSERT INTO auth_tokens (token_hash, account_id, expires_at)
         VALUES ($1, $2, now() + make_interval(secs => $3))",
    )
    .bind(&hash[..])
    .bind(account_id)
    .bind(TOKEN_TTL_SECS as f64)
    .execute(&state.db)
    .await?;

    Ok(IssuedToken {
        token: URL_SAFE_NO_PAD.encode(token),
        expires_in: TOKEN_TTL_SECS,
    })
}

/// Look up a presented token. Hashes it and finds the row by hash: there is
/// no way to recover a token from the table, which is the point.
///
/// An expired row is deleted on lookup, as well as by the sweeper.
pub async fn verify_token(state: &AppState, presented: &str) -> ApiResult<Caller> {
    let raw = URL_SAFE_NO_PAD
        .decode(presented)
        .map_err(|_| ApiError::Unauthorised)?;
    if raw.len() != 32 {
        return Err(ApiError::Unauthorised);
    }
    let hash = Sha256::digest(&raw);

    sqlx::query("DELETE FROM auth_tokens WHERE token_hash = $1 AND expires_at <= now()")
        .bind(&hash[..])
        .execute(&state.db)
        .await?;

    let row = sqlx::query(
        "SELECT account_id, expires_at FROM auth_tokens
          WHERE token_hash = $1 AND expires_at > now()",
    )
    .bind(&hash[..])
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorised)?;

    Ok(Caller {
        account_id: row.get("account_id"),
        expires_at: row.get("expires_at"),
    })
}

/// Extract a bearer token from the `Authorization` header, or failing that
/// from a `bearer.<token>` entry in `Sec-WebSocket-Protocol`.
pub fn bearer_token(parts: &Parts) -> Option<String> {
    if let Some(v) = parts.headers.get(axum::http::header::AUTHORIZATION) {
        let v = v.to_str().ok()?;
        return v.strip_prefix("Bearer ").map(|t| t.trim().to_string());
    }
    let protocols = parts
        .headers
        .get(axum::http::header::SEC_WEBSOCKET_PROTOCOL)?;
    protocols
        .to_str()
        .ok()?
        .split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix(WS_BEARER_PREFIX))
        .map(str::to_string)
}

#[axum::async_trait]
impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        let token = bearer_token(parts).ok_or(ApiError::Unauthorised)?;
        verify_token(state, &token).await
    }
}

/// Issue a fresh challenge for `username`.
///
/// A challenge is issued whether or not the username exists, and takes the
/// same path either way. Returning 404 here would tell an attacker which
/// usernames are registered (T-21). Expired rows are removed by the sweeper.
pub async fn issue_challenge(state: &AppState, username: &str) -> ApiResult<[u8; 32]> {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);

    sqlx::query(
        "INSERT INTO auth_challenges (nonce, username, expires_at)
         VALUES ($1, $2, now() + make_interval(secs => $3))",
    )
    .bind(&nonce[..])
    .bind(username)
    .bind(CHALLENGE_TTL_SECS as f64)
    .execute(&state.db)
    .await?;

    Ok(nonce)
}

/// Verify a signed challenge and return the authenticated caller.
///
/// The nonce row is deleted in the same statement that looks it up, before
/// the signature is checked. A challenge is single-use whether or not the
/// signature verifies, so an attacker gets one guess per nonce.
pub async fn verify_challenge(
    state: &AppState,
    nonce: &[u8; 32],
    signature: &Signature,
) -> ApiResult<Caller> {
    let row = sqlx::query(
        "DELETE FROM auth_challenges
          WHERE nonce = $1 AND expires_at > now()
      RETURNING username",
    )
    .bind(&nonce[..])
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorised)?;

    let username: String = row.get("username");

    let account = sqlx::query("SELECT id, ik_sig FROM accounts WHERE username = $1")
        .bind(&username)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::Unauthorised)?;

    let account_id: Uuid = account.get("id");
    let ik_sig: Vec<u8> = account.get("ik_sig");

    let vk = parse_verifying_key(&ik_sig)?;

    let mut msg = Vec::with_capacity(CTX_AUTH.len() + 32);
    msg.extend_from_slice(CTX_AUTH);
    msg.extend_from_slice(nonce);

    vk.verify_strict(&msg, signature)
        .map_err(|_| ApiError::Unauthorised)?;

    Ok(Caller {
        account_id,
        expires_at: chrono::Utc::now(),
    })
}

/// Parse a 32-byte Ed25519 public key, rejecting small-order ("weak") keys.
///
/// A weak key can produce a signature that verifies for almost any message,
/// so an account registered with one would authenticate to anybody
/// (CRYPTO-INVENTORY.md F-2).
pub fn parse_verifying_key(bytes: &[u8]) -> ApiResult<VerifyingKey> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| ApiError::BadRequest)?;
    let vk = VerifyingKey::from_bytes(&arr).map_err(|_| ApiError::BadRequest)?;
    if vk.is_weak() {
        return Err(ApiError::BadRequest);
    }
    Ok(vk)
}
