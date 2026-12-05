//! Wake-ups for live delivery.
//!
//! When an envelope is queued, the sender's request runs
//! `pg_notify('ephemera_envelopes', recipient_id)`. One listener per relay
//! process turns those notifications into in-process wake-ups for any
//! WebSocket the recipient has open. Postgres carries the signal between
//! processes, so several relays can share one database.
//!
//! A wake-up carries no data, only "check your queue". The queue in Postgres
//! stays the single source of truth.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sqlx::postgres::PgListener;
use tokio::sync::Notify;
use uuid::Uuid;

/// The channel name used with `pg_notify`.
pub const CHANNEL: &str = "ephemera_envelopes";

/// Per-account wake-up handles.
#[derive(Default)]
pub struct Hub {
    waiters: Mutex<HashMap<Uuid, Arc<Notify>>>,
}

impl Hub {
    /// The handle a connection for `account` waits on.
    pub fn subscribe(&self, account: Uuid) -> Arc<Notify> {
        self.waiters
            .lock()
            .expect("hub lock poisoned")
            .entry(account)
            .or_default()
            .clone()
    }

    /// Wake any connection for `account`.
    pub fn wake(&self, account: Uuid) {
        if let Some(n) = self
            .waiters
            .lock()
            .expect("hub lock poisoned")
            .get(&account)
        {
            n.notify_waiters();
            n.notify_one();
        }
    }

    /// Drop the handle for `account` once nothing else holds it.
    pub fn release(&self, account: Uuid) {
        let mut map = self.waiters.lock().expect("hub lock poisoned");
        if let Some(n) = map.get(&account) {
            if Arc::strong_count(n) == 1 {
                map.remove(&account);
            }
        }
    }
}

/// Listen for notifications and fan them out. Reconnects on failure.
pub fn spawn_listener(db: sqlx::PgPool, hub: Arc<Hub>) {
    tokio::spawn(async move {
        loop {
            match PgListener::connect_with(&db).await {
                Ok(mut listener) => {
                    if let Err(e) = listener.listen(CHANNEL).await {
                        tracing::error!(error = %e, "LISTEN failed");
                    } else {
                        while let Ok(n) = listener.recv().await {
                            if let Ok(id) = n.payload().parse::<Uuid>() {
                                hub.wake(id);
                            }
                        }
                    }
                }
                Err(e) => tracing::error!(error = %e, "listener connect failed"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
}
