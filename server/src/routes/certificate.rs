//! `GET /v1/relay-key` and `GET /v1/certificate` (PROTOCOL.md 15.2, 15.3).

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::Caller;
use crate::certificates;
use crate::AppState;

/// The relay's certificate key. Public: clients pin it before they have an
/// account.
pub async fn relay_key(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "key": STANDARD.encode(state.relay_key.verifying_key().as_bytes()) }))
}

/// A sender certificate for the caller's own registered keys.
pub async fn certificate(
    State(state): State<AppState>,
    caller: Caller,
) -> Result<Json<Value>, StatusCode> {
    let row = sqlx::query("SELECT username, ik_sig, ik_dh FROM accounts WHERE id = $1")
        .bind(caller.account_id)
        .fetch_one(&state.db)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let key = |name: &str| -> Result<[u8; 32], StatusCode> {
        row.get::<Vec<u8>, _>(name)
            .try_into()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    };
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let (cert, expires_at) = certificates::issue(
        &state.relay_key,
        &row.get::<String, _>("username"),
        key("ik_sig")?,
        key("ik_dh")?,
        now,
    );
    Ok(Json(json!({
        "certificate": STANDARD.encode(cert),
        "expires_at": expires_at,
    })))
}
