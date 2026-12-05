//! Challenge-response authentication (PROTOCOL.md 10.1).
//!
//! A client proves control of its Ed25519 identity key by signing a
//! server-issued nonce under the `ephemera_auth_v1` context string. There is
//! no password and no recoverable credential anywhere in the system.
//!
//! The server verifies signatures. It never holds a private key.

use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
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

/// An authenticated caller.
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    /// The authenticated account.
    pub account_id: Uuid,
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

    Ok(Caller { account_id })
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
