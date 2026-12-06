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
    /// Take the client address from the last `X-Forwarded-For` entry. Set
    /// only when every request arrives through a proxy that overwrites the
    /// header (Caddy does, `deploy/stack.yml` sets it); otherwise clients
    /// could name any address they like.
    pub trust_forwarded_for: bool,
    /// Accounts one address may register per hour (T-31).
    pub register_per_hour: u32,
    /// Challenges plus verifications one address may request per minute.
    pub auth_per_minute: u32,
    /// Attachment bytes one account may upload per day.
    pub upload_bytes_per_day: u64,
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
            trust_forwarded_for: std::env::var("TRUST_FORWARDED_FOR").is_ok_and(|v| v == "1"),
            register_per_hour: env_or("REGISTER_PER_HOUR", 10),
            auth_per_minute: env_or("AUTH_PER_MINUTE", 60),
            upload_bytes_per_day: env_or("UPLOAD_BYTES_PER_DAY", 1024 * 1024 * 1024),
        }
    }
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
