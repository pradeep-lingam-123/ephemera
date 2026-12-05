//! ephemera relay.
//!
//! A store-and-forward queue for ciphertext it cannot read. See
//! `docs/THREAT-MODEL.md` §2 for what this component is and is not trusted
//! with. The short version: a full compromise of this process and its
//! database discloses metadata, and no message content whatsoever.
//!
//! The crate is a library plus a thin binary so that integration tests and
//! the dev examples can reach the same code the binary runs.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod config;
pub mod error;
pub mod limits;
pub mod routes;
pub mod sweep;

use axum::routing::{get, post};
use axum::Router;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

use std::sync::Arc;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    /// Postgres connection pool.
    pub db: sqlx::PgPool,
    /// Per-account rate limits.
    pub limits: Arc<limits::RateLimiter>,
}

impl AppState {
    /// State over a connection pool, with fresh in-memory limiters.
    pub fn new(db: sqlx::PgPool) -> Self {
        AppState {
            db,
            limits: Arc::new(limits::RateLimiter::default()),
        }
    }
}

/// Build the relay's router. Kept separate from `main` so tests can drive the
/// exact same routes in-process.
pub fn app(state: AppState, max_body: usize) -> Router {
    Router::new()
        .route("/health/live", get(routes::health::live))
        .route("/health/ready", get(routes::health::ready))
        .route("/v1/auth/challenge", post(routes::auth::challenge))
        .route("/v1/auth/verify", post(routes::auth::verify))
        .route("/v1/accounts", post(routes::accounts::register))
        .route("/v1/keys/prekeys", post(routes::keys::publish))
        .route("/v1/keys/count", get(routes::keys::count))
        .route("/v1/keys/:username", get(routes::keys::bundle))
        .route("/v1/blobs", post(routes::blobs::upload))
        .route("/v1/blobs/:blob_id", get(routes::blobs::fetch))
        .route("/v1/ws", get(routes::ws::handler))
        .layer(RequestBodyLimitLayer::new(max_body))
        // TraceLayer logs method, path, and status. It MUST NOT be configured
        // to log bodies or headers: that would defeat T-19 in one line.
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
