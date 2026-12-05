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
pub mod hub;
pub mod limits;
pub mod routes;
pub mod storage;
pub mod sweep;

use axum::extract::DefaultBodyLimit;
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
    /// Live-delivery wake-ups.
    pub hub: Arc<hub::Hub>,
    /// Attachment ciphertext storage.
    pub blobs: storage::BlobStore,
    /// Runtime configuration.
    pub config: Arc<config::Config>,
}

impl AppState {
    /// Build state and start the Postgres listener that drives live delivery.
    /// Must be called inside a Tokio runtime.
    pub fn new(db: sqlx::PgPool, blobs: storage::BlobStore, config: config::Config) -> Self {
        let hub = Arc::new(hub::Hub::default());
        hub::spawn_listener(db.clone(), hub.clone());
        AppState {
            db,
            limits: Arc::new(limits::RateLimiter::default()),
            hub,
            blobs,
            config: Arc::new(config),
        }
    }
}

/// Build the relay's router. Kept separate from `main` so tests can drive the
/// exact same routes in-process.
pub fn app(state: AppState) -> Router {
    let max_body = state.config.max_body;
    let max_blob = state.config.max_blob;
    // Attachments get their own, larger body limit; everything else keeps
    // the 1 MiB ceiling.
    let blobs = Router::new()
        .route("/v1/blobs", post(routes::blobs::upload))
        .layer(DefaultBodyLimit::disable())
        .layer(RequestBodyLimitLayer::new(max_blob));
    Router::new()
        .route("/health/live", get(routes::health::live))
        .route("/health/ready", get(routes::health::ready))
        .route("/v1/auth/challenge", post(routes::auth::challenge))
        .route("/v1/auth/verify", post(routes::auth::verify))
        .route("/v1/accounts", post(routes::accounts::register))
        .route("/v1/keys/prekeys", post(routes::keys::publish))
        .route("/v1/keys/count", get(routes::keys::count))
        .route("/v1/keys/:username", get(routes::keys::bundle))
        .route("/v1/blobs/:blob_id", get(routes::blobs::fetch))
        .route("/v1/ws", get(routes::ws::handler))
        .layer(RequestBodyLimitLayer::new(max_body))
        .merge(blobs)
        // TraceLayer logs method, path, and status. It MUST NOT be configured
        // to log bodies or headers: that would defeat T-19 in one line.
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
