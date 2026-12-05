//! Runtime configuration, read from the environment.

/// Server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Postgres connection string.
    pub database_url: String,
    /// Address to bind, e.g. `0.0.0.0:8080`.
    pub bind: String,
    /// Maximum accepted request body, in bytes.
    pub max_body: usize,
    /// Maximum attachment ciphertext, in bytes.
    pub max_blob: usize,
    /// `fs` (default) or `s3`.
    pub blob_backend: String,
    /// Directory for the `fs` backend.
    pub blob_dir: String,
    /// TURN shared secret for issuing per-call credentials (T-16). Unset
    /// disables `/v1/turn`.
    pub turn_secret: Option<String>,
    /// TURN URLs handed to clients, comma-separated.
    pub turn_urls: Vec<String>,
    /// Directory of static web-client files to serve at `/`, if any.
    pub web_dir: Option<String>,
}

impl Config {
    /// Read configuration from the environment, applying defaults.
    pub fn from_env() -> Self {
        Config {
            database_url: std::env::var("DATABASE_URL").unwrap_or_else(|_| {
                "postgres://ephemera:devonly@127.0.0.1:5432/ephemera".to_string()
            }),
            bind: std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string()),
            max_body: 1024 * 1024,
            max_blob: std::env::var("MAX_BLOB_BYTES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(25 * 1024 * 1024),
            blob_backend: std::env::var("BLOB_BACKEND").unwrap_or_else(|_| "fs".to_string()),
            blob_dir: std::env::var("BLOB_DIR").unwrap_or_else(|_| "./blobdata".to_string()),
            turn_secret: std::env::var("TURN_SECRET").ok().filter(|s| !s.is_empty()),
            turn_urls: std::env::var("TURN_URLS")
                .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default(),
            web_dir: std::env::var("WEB_DIR").ok().filter(|s| !s.is_empty()),
        }
    }
}
