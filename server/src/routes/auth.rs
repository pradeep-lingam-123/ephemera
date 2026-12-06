//! Challenge–response authentication endpoints.

use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};

use std::time::Duration;

use crate::auth;
use crate::error::{ApiError, ApiResult};
use crate::limits::ClientIp;
use crate::routes::accounts::valid_username;
use crate::AppState;

/// Spend one of the client network's challenges-plus-verifications for this
/// minute (T-31). Authentication itself cannot be guessed (one signature per
/// single-use 32-byte nonce); this bounds what the routes cost to serve.
fn auth_budget(state: &AppState, ip: ClientIp) -> ApiResult<()> {
    let max = state.config.auth_per_minute as u64;
    if state
        .limits
        .spend(ip.subject(), "auth", 1, max, Duration::from_secs(60))
    {
        Ok(())
    } else {
        Err(ApiError::RateLimited)
    }
}

/// Request a challenge.
#[derive(Deserialize)]
pub struct ChallengeRequest {
    /// Account to authenticate as.
    pub username: String,
}

/// An issued challenge.
#[derive(Serialize)]
pub struct ChallengeResponse {
    /// Base64 nonce to sign.
    pub nonce: String,
}

/// A signed challenge.
#[derive(Deserialize)]
pub struct VerifyRequest {
    /// The nonce that was issued.
    pub nonce: String,
    /// Signature over `"ephemera_auth_v1" || nonce`.
    pub signature: String,
}

/// The authenticated account and its session token.
#[derive(Serialize)]
pub struct VerifyResponse {
    /// Account identifier.
    pub account_id: String,
    /// Opaque session token for `Authorization: Bearer` (PROTOCOL.md 10.2).
    pub token: String,
    /// Seconds until the token expires.
    pub expires_in: i64,
}

/// Issue a challenge. Succeeds whether or not the username exists (T-21).
/// A name that could never be registered is refused: that reveals nothing
/// about who exists, and keeps arbitrary strings out of the database.
pub async fn challenge(
    State(state): State<AppState>,
    ip: ClientIp,
    Json(req): Json<ChallengeRequest>,
) -> ApiResult<Json<ChallengeResponse>> {
    auth_budget(&state, ip)?;
    if !valid_username(&req.username) {
        return Err(ApiError::BadRequest);
    }
    let nonce = auth::issue_challenge(&state, &req.username).await?;
    Ok(Json(ChallengeResponse {
        nonce: STANDARD.encode(nonce),
    }))
}

/// Exchange a signed challenge for a session token.
pub async fn verify(
    State(state): State<AppState>,
    ip: ClientIp,
    Json(req): Json<VerifyRequest>,
) -> ApiResult<Json<VerifyResponse>> {
    auth_budget(&state, ip)?;
    let nonce: [u8; 32] = STANDARD
        .decode(&req.nonce)
        .map_err(|_| ApiError::BadRequest)?
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest)?;

    let sig_bytes: [u8; 64] = STANDARD
        .decode(&req.signature)
        .map_err(|_| ApiError::BadRequest)?
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest)?;

    let caller = auth::verify_challenge(&state, &nonce, &Signature::from_bytes(&sig_bytes)).await?;
    let issued = auth::issue_token(&state, caller.account_id).await?;

    Ok(Json(VerifyResponse {
        account_id: caller.account_id.to_string(),
        token: issued.token,
        expires_in: issued.expires_in,
    }))
}
