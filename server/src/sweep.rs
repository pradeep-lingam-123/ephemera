//! Periodic deletion of expired rows.
//!
//! Every table that holds short-lived state gets swept here. Without a sweep,
//! anything an unauthenticated caller can insert grows without bound: an
//! attacker can request challenges for random usernames all day, and only a
//! successful `verify` would ever delete them (NEXT.md, open item).

use std::time::Duration;

use crate::AppState;

/// How often the sweeper runs.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Delete every expired row once. Returns the number of rows removed.
pub async fn run_once(state: &AppState) -> Result<u64, sqlx::Error> {
    let challenges = sqlx::query("DELETE FROM auth_challenges WHERE expires_at <= now()")
        .execute(&state.db)
        .await?
        .rows_affected();
    Ok(challenges)
}

/// Start the sweeper as a background task.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        loop {
            tick.tick().await;
            match run_once(&state).await {
                Ok(n) if n > 0 => tracing::debug!(rows = n, "swept expired rows"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "sweep failed"),
            }
        }
    });
}
