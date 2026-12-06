//! Per-call TURN credentials: `GET /v1/turn` (T-14, T-16).
//!
//! Calls run with `iceTransportPolicy: "relay"`, so media always goes through
//! TURN and neither peer learns the other's IP address (T-14). Credentials
//! use coturn's `use-auth-secret` scheme: the username is an expiry
//! timestamp plus an opaque id, and the password is
//! `base64(HMAC-SHA1(secret, username))`. The relay and coturn share the
//! secret; nothing is stored, and a stolen credential dies in minutes (T-16).
//!
//! TURN only ever carries DTLS-SRTP packets whose payloads are additionally
//! SFrame-encrypted under keys from the ratchet (T-15), so the TURN operator
//! cannot read media either.

use std::time::Duration;

use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha1::Sha1;

use crate::auth::Caller;
use crate::error::{ApiError, ApiResult};
use crate::AppState;

/// Credential lifetime. Long enough to set up a call, short enough that a
/// leaked credential is useless soon after.
pub const TURN_TTL_SECS: i64 = 10 * 60;

/// Credentials one account may fetch per hour. Each allows `user-quota`
/// (4) allocations for its 10 minutes, and coturn's `total-quota` is shared
/// by everyone, so without this one account could take every allocation.
pub const CREDENTIALS_PER_HOUR: u32 = 30;

/// Credentials for one call.
#[derive(Debug, Serialize)]
pub struct TurnCredentials {
    /// TURN URLs.
    pub urls: Vec<String>,
    /// `expiry:opaque-id`.
    pub username: String,
    /// HMAC-derived password.
    pub credential: String,
    /// Seconds until expiry.
    pub ttl: i64,
}

/// Issue short-lived TURN credentials to an authenticated caller.
pub async fn credentials(
    State(state): State<AppState>,
    caller: Caller,
) -> ApiResult<Json<TurnCredentials>> {
    if !state.limits.allow(
        caller.account_id,
        "turn",
        CREDENTIALS_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        return Err(ApiError::RateLimited);
    }
    let secret = state
        .config
        .turn_secret
        .as_ref()
        .ok_or(ApiError::NotFound)?;
    let expiry = chrono::Utc::now().timestamp() + TURN_TTL_SECS;
    // An opaque id instead of the account id: coturn logs usernames, and the
    // TURN server has no business knowing who is calling (T-19).
    let username = format!("{expiry}:{}", uuid::Uuid::new_v4().simple());
    let mut mac =
        Hmac::<Sha1>::new_from_slice(secret.as_bytes()).map_err(|_| ApiError::Internal)?;
    mac.update(username.as_bytes());
    let credential = STANDARD.encode(mac.finalize().into_bytes());
    Ok(Json(TurnCredentials {
        urls: state.config.turn_urls.clone(),
        username,
        credential,
        ttl: TURN_TTL_SECS,
    }))
}
