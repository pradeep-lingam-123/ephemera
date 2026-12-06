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
pub mod certificates;
pub mod config;
pub mod error;
pub mod hub;
pub mod limits;
pub mod routes;
pub mod storage;
pub mod sweep;

use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderValue};
use axum::routing::{get, post};
use axum::Router;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

/// Content-Security-Policy for the web client. An XSS in an end-to-end
/// encrypted web app hands the attacker every key, so the policy allows only
/// same-origin scripts, WebAssembly compilation, same-origin connections and
/// `blob:` media for decrypted attachments, and the client's own fonts. No
/// inline script, no eval, no third-party anything, and the app cannot be
/// framed.
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
    worker-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' blob:; media-src 'self' blob:; \
    connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'";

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
    /// Certificate key (PROTOCOL.md 15.2), from [`certificates::load_or_create`].
    pub relay_key: Arc<ed25519_dalek::SigningKey>,
}

impl AppState {
    /// Build state and start the Postgres listener that drives live delivery.
    /// Must be called inside a Tokio runtime.
    pub fn new(
        db: sqlx::PgPool,
        blobs: storage::BlobStore,
        config: config::Config,
        relay_key: ed25519_dalek::SigningKey,
    ) -> Self {
        let hub = Arc::new(hub::Hub::default());
        hub::spawn_listener(db.clone(), hub.clone());
        AppState {
            db,
            limits: Arc::new(limits::RateLimiter::default()),
            hub,
            blobs,
            config: Arc::new(config),
            relay_key: Arc::new(relay_key),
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
    let mut router = Router::new()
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
        .route("/v1/turn", get(routes::turn::credentials))
        .route("/v1/relay-key", get(routes::certificate::relay_key))
        .route("/v1/certificate", get(routes::certificate::certificate))
        .layer(RequestBodyLimitLayer::new(max_body))
        .merge(blobs);
    if let Some(dir) = &state.config.web_dir {
        // Unknown paths get the client's own 404 page, still with status 404.
        let not_found = ServeFile::new(std::path::Path::new(dir).join("404.html"));
        router = router.fallback_service(ServeDir::new(dir).not_found_service(not_found));
    }
    router
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(self), microphone=(self), geolocation=()"),
        ))
        // TraceLayer logs method, path, and status. It MUST NOT be configured
        // to log bodies or headers: that would defeat T-19 in one line.
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
