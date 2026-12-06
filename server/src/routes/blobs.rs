//! Attachment upload and retrieval (PROTOCOL.md 7.1, 8.1, 10.4).
//!
//! The body is opaque ciphertext. The relay does not know the plaintext
//! length, the MIME type or the content key: all three live inside the
//! attachment descriptor in the ratcheted envelope (7.1).
//!
//! The recipient and the one-view flag travel in headers, not the query
//! string, so they never reach an access log (T-19).

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use crate::auth::Caller;
use crate::error::{ApiError, ApiResult};
use crate::limits::Subject;
use crate::storage;
use crate::AppState;

/// Header naming the recipient username.
pub const H_RECIPIENT: &str = "x-ephemera-recipient";
/// Header marking one-view content: `1` or `0`.
pub const H_ONE_VIEW: &str = "x-ephemera-one-view";
/// Uploads allowed per sender per minute.
pub const UPLOADS_PER_MINUTE: u32 = 60;

/// Response to a successful upload.
#[derive(Debug, Serialize)]
pub struct UploadResponse {
    /// Hex-encoded 256-bit blob identifier (T-9).
    pub blob_id: String,
}

/// Upload attachment ciphertext for one recipient.
pub async fn upload(
    State(state): State<AppState>,
    caller: Caller,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<UploadResponse>> {
    if !state.limits.allow(
        caller.account_id,
        "upload",
        UPLOADS_PER_MINUTE,
        Duration::from_secs(60),
    ) {
        return Err(ApiError::RateLimited);
    }
    if body.is_empty() || body.len() > state.config.max_blob {
        return Err(ApiError::BadRequest);
    }
    // Bytes, not just requests: 60 uploads of 25 MiB a minute, kept 30 days
    // if never fetched, would fill a disk from one account (T-31).
    if !state.limits.spend(
        Subject::Account(caller.account_id),
        "upload_bytes",
        body.len() as u64,
        state.config.upload_bytes_per_day,
        Duration::from_secs(86_400),
    ) {
        return Err(ApiError::RateLimited);
    }
    let to = headers
        .get(H_RECIPIENT)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::BadRequest)?;
    let one_view = match headers.get(H_ONE_VIEW).and_then(|v| v.to_str().ok()) {
        Some("1") => true,
        Some("0") | None => false,
        Some(_) => return Err(ApiError::BadRequest),
    };
    let recipient: Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE username = $1")
        .bind(to)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound)?;

    let mut blob_id = [0u8; 32];
    OsRng.fill_bytes(&mut blob_id);
    // The storage key is the id itself: unguessable, and the store is
    // untrusted anyway.
    let key = hex::encode(blob_id);
    let size = body.len() as i64;

    storage::put(&state.blobs, &key, body).await.map_err(|e| {
        tracing::error!(error = %e, "blob write failed");
        ApiError::Internal
    })?;

    sqlx::query(
        "INSERT INTO blobs (blob_id, recipient_id, storage_key, one_view, size_bytes)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&blob_id[..])
    .bind(recipient)
    .bind(&key)
    .bind(one_view)
    .bind(size)
    .execute(&state.db)
    .await?;

    Ok(Json(UploadResponse { blob_id: key }))
}

/// Retrieve a blob. Only its recipient may fetch it (T-9). For one-view
/// blobs the state transition is one atomic statement (8.1, T-10):
///
/// ```sql
/// UPDATE blobs SET state = 'consumed', consumed_at = now()
///  WHERE blob_id = $1 AND recipient_id = $2 AND one_view AND state = 'unread'
/// RETURNING storage_key;
/// ```
///
/// Zero rows means already consumed, and the answer is 410 Gone. A
/// read-then-update sequence would let two concurrent requests both succeed,
/// and the single-view guarantee would be false under exactly the conditions
/// an attacker would arrange.
pub async fn fetch(
    State(state): State<AppState>,
    caller: Caller,
    Path(blob_id): Path<String>,
) -> ApiResult<Response> {
    let id = hex::decode(&blob_id).map_err(|_| ApiError::NotFound)?;
    if id.len() != 32 {
        return Err(ApiError::NotFound);
    }

    let row = sqlx::query(
        "SELECT one_view, state::text AS state, storage_key FROM blobs
          WHERE blob_id = $1 AND recipient_id = $2 AND expires_at > now()",
    )
    .bind(&id)
    .bind(caller.account_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound)?;

    let one_view: bool = row.get("one_view");
    let key: String = if one_view {
        let consumed: Option<String> = sqlx::query_scalar(
            "UPDATE blobs SET state = 'consumed', consumed_at = now()
              WHERE blob_id = $1 AND recipient_id = $2 AND one_view AND state = 'unread'
          RETURNING storage_key",
        )
        .bind(&id)
        .bind(caller.account_id)
        .fetch_optional(&state.db)
        .await?;
        consumed.ok_or(ApiError::Gone)?
    } else {
        row.get("storage_key")
    };

    let bytes = storage::get(&state.blobs, &key).await.map_err(|e| {
        tracing::error!(error = %e, "blob read failed");
        ApiError::NotFound
    })?;

    if one_view {
        // The state flag already enforces single retrieval; deleting the
        // object now just shortens how long ciphertext sits in the store.
        // The sweeper catches anything this misses within 60 seconds.
        let store = state.blobs.clone();
        tokio::spawn(async move {
            let _ = storage::delete(&store, &key).await;
        });
    }

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        bytes,
    )
        .into_response())
}
