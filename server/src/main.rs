//! ephemera relay binary. All logic lives in the library crate.

#![forbid(unsafe_code)]

use ephemera_server::config::Config;
use ephemera_server::{app, storage, sweep, AppState};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ephemera_server=debug,tower_http=debug".into()),
        )
        .init();

    let cfg = Config::from_env();

    let db = PgPoolOptions::new()
        .max_connections(16)
        .connect(&cfg.database_url)
        .await?;

    sqlx::migrate!("./migrations").run(&db).await?;
    tracing::info!("migrations applied");

    let blobs = match cfg.blob_backend.as_str() {
        "s3" => storage::s3_from_env()?,
        _ => storage::local(&cfg.blob_dir)?,
    };
    let bind = cfg.bind.clone();
    let relay_key = ephemera_server::certificates::load_or_create(&db).await?;
    let state = AppState::new(db, blobs, cfg, relay_key);
    sweep::spawn(state.clone());

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(bind = %bind, "relay listening");

    // Peer addresses feed the per-network limits (limits::ClientIp).
    axum::serve(
        listener,
        app(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
