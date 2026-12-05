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
    let mut removed = 0;
    for sql in [
        "DELETE FROM auth_challenges WHERE expires_at <= now()",
        "DELETE FROM auth_tokens WHERE expires_at <= now()",
        // Signed prekeys: keep the newest, plus any superseded one for 7 days
        // so in-flight bundles still work (PROTOCOL.md 3.2).
        "DELETE FROM signed_prekeys s
          WHERE s.created_at < now() - interval '7 days'
            AND EXISTS (SELECT 1 FROM signed_prekeys n
                         WHERE n.account_id = s.account_id
                           AND n.created_at > s.created_at)",
    ] {
        removed += sqlx::query(sql).execute(&state.db).await?.rows_affected();
    }
    Ok(removed)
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
