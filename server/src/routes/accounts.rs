//! Registration: `POST /v1/accounts` (PROTOCOL.md 3.1).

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
use crate::AppState;

/// Usernames that collide with static routes under `/v1/keys/`. Registering
/// `count` would make an account permanently unreachable for bundle fetches,
/// because `/v1/keys/count` is matched first, with no error anywhere.
pub const RESERVED_USERNAMES: &[&str] = &["count", "prekeys"];

/// Whether `name` is an acceptable username: 3 to 32 bytes of `[a-z0-9_.-]`
/// and not reserved. Checked here so a bad name is a 400, not a database
/// constraint violation surfacing as a 500.
pub fn valid_username(name: &str) -> bool {
    (3..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        && !RESERVED_USERNAMES.contains(&name)
}

/// Registration request body. Keys are base64-encoded.
#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    /// Desired username, 3–32 chars, `[a-z0-9_.-]`.
    pub username: String,
    /// Ed25519 identity key.
    pub ik_sig: String,
    /// X25519 agreement key.
    pub ik_dh: String,
    /// Signature binding `ik_dh` to `ik_sig`.
    pub ik_dh_sig: String,
}

/// Registration response.
#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    /// Assigned account identifier.
    pub account_id: String,
}

/// Decode a base64 field and check it is exactly `expected` bytes.
pub fn decode_fixed(s: &str, expected: usize) -> ApiResult<Vec<u8>> {
    let bytes = STANDARD.decode(s).map_err(|_| ApiError::BadRequest)?;
    if bytes.len() != expected {
        return Err(ApiError::BadRequest);
    }
    Ok(bytes)
}
/// Register a new account.
///
/// Verifies `ik_dh_sig` over `"ephemera_ikdh_v1" || ik_dh`. This is a
/// courtesy check that keeps unusable rows out of the database. Clients MUST
/// NOT rely on it, because the server is untrusted (T-1). A duplicate
/// username is 409, not 500.
///
/// Each client network may register `register_per_hour` accounts (T-31):
/// every per-account limit is only as strong as the cost of another account.
pub async fn register(
    State(state): State<AppState>,
    ip: ClientIp,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<Json<RegisterResponse>> {
    let max = state.config.register_per_hour as u64;
    if !state
        .limits
        .spend(ip.subject(), "register", 1, max, Duration::from_secs(3600))
    {
        return Err(ApiError::RateLimited);
    }
    if !valid_username(&req.username) {
        return Err(ApiError::BadRequest);
    }
    let ik_sig = decode_fixed(&req.ik_sig, 32)?;
    let ik_dh = decode_fixed(&req.ik_dh, 32)?;
    let ik_dh_sig = decode_fixed(&req.ik_dh_sig, 64)?;

    let vk = auth::parse_verifying_key(&ik_sig)?;

    let mut msg = Vec::with_capacity(auth::CTX_IKDH.len() + 32);
    msg.extend_from_slice(auth::CTX_IKDH);
    msg.extend_from_slice(&ik_dh);

    let sig_bytes: [u8; 64] = ik_dh_sig
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::BadRequest)?;
    vk.verify_strict(&msg, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| ApiError::BadRequest)?;

    let account_id = uuid::Uuid::new_v4();

    let result = sqlx::query(
        "INSERT INTO accounts (id, username, ik_sig, ik_dh, ik_dh_sig)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(account_id)
    .bind(&req.username)
    .bind(&ik_sig)
    .bind(&ik_dh)
    .bind(&ik_dh_sig)
    .execute(&state.db)
    .await;

    match result {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => return Err(ApiError::Conflict),
        Err(e) => return Err(e.into()),
    }

    Ok(Json(RegisterResponse {
        account_id: account_id.to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        assert!(valid_username("alice"));
        assert!(valid_username("bob.smith_99-x"));
        assert!(!valid_username("al"), "too short");
        assert!(!valid_username(&"a".repeat(33)), "too long");
        assert!(!valid_username("Alice"), "uppercase");
        assert!(!valid_username("al ice"), "space");
        assert!(!valid_username("count"), "reserved: shadows /v1/keys/count");
        assert!(
            !valid_username("prekeys"),
            "reserved: shadows /v1/keys/prekeys"
        );
    }
}
