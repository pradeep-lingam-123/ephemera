//! Envelope stream: `WS /v1/ws` (PROTOCOL.md 10.3).
//!
//! The relay is a mailbox. Envelopes are validated only far enough to route
//! them: base64, the 64 KiB ceiling, and `Envelope::decode` for structural
//! sanity. The ciphertext is never inspected because it cannot be.
//!
//! Delivery is at-least-once. An envelope stays queued until the recipient
//! acknowledges it, and is then deleted: retention past acknowledgement is
//! zero (T-19). Redelivered duplicates are harmless because the ratchet
//! rejects replays (T-5).
//!
//! A connection never outlives the token that opened it. It is closed with
//! code 4001 at the token's expiry, and the client signs a new challenge and
//! reconnects. That keeps the 15-minute bound in PROTOCOL.md 10.2 true for
//! long-lived connections, not just for the moment of connecting.

use std::collections::HashSet;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ephemera_wire::{Envelope, MAX_ENVELOPE};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::auth::{Caller, WS_PROTOCOL};
use crate::hub::CHANNEL;
use crate::AppState;

/// Largest WebSocket message accepted: a 64 KiB envelope in base64 plus the
/// JSON around it.
pub const MAX_FRAME: usize = 96 * 1024;
/// Envelopes delivered per batch before waiting for acknowledgements.
pub const BATCH: i64 = 200;
/// Undelivered envelopes one account may hold. Beyond this, sends to it fail.
pub const MAILBOX_LIMIT: i64 = 10_000;
/// Envelopes one account may send per minute.
pub const SENDS_PER_MINUTE: u32 = 600;
/// Close code sent when the authenticating token expires.
pub const CLOSE_TOKEN_EXPIRED: u16 = 4001;

/// Frames a client sends.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    /// Queue an envelope for `to`.
    Send {
        /// Client's reference, echoed in the reply.
        #[serde(rename = "ref")]
        reference: String,
        /// Recipient username.
        to: String,
        /// Base64 envelope.
        body: String,
    },
    /// Acknowledge receipt; the relay deletes the envelope.
    Ack {
        /// Envelope id from an `envelope` frame.
        id: Uuid,
    },
}

/// Frames the relay sends.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    /// A queued envelope.
    Envelope {
        /// Relay-assigned id, for `ack`.
        id: Uuid,
        /// Sender username, as the relay authenticated it. Untrusted for
        /// content: the AEAD binds both identities, so a lying relay cannot
        /// make a message decrypt under the wrong session (T-7).
        from: String,
        /// Base64 envelope.
        body: String,
    },
    /// The envelope with this reference was queued.
    Sent {
        /// The client's reference.
        #[serde(rename = "ref")]
        reference: String,
    },
    /// The frame with this reference was refused.
    Error {
        /// The client's reference, when there was one.
        #[serde(rename = "ref")]
        reference: Option<String>,
        /// Machine-readable reason.
        code: &'static str,
    },
}

type Tx = SplitSink<WebSocket, Message>;

/// Authenticate, then upgrade. A missing or expired token is a 401 before any
/// WebSocket exists.
pub async fn handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    caller: Caller,
) -> Response {
    ws.protocols([WS_PROTOCOL])
        .max_message_size(MAX_FRAME)
        .on_upgrade(move |socket| session(socket, state, caller))
}

async fn session(socket: WebSocket, state: AppState, caller: Caller) {
    let account = caller.account_id;
    let notify = state.hub.subscribe(account);
    let (mut tx, mut rx) = socket.split();
    let mut inflight: HashSet<Uuid> = HashSet::new();

    let remaining = (caller.expires_at - chrono::Utc::now())
        .to_std()
        .unwrap_or(Duration::ZERO);
    let deadline = tokio::time::Instant::now() + remaining;

    if drain(&state, account, &mut tx, &mut inflight)
        .await
        .is_err()
    {
        state.hub.release(account);
        return;
    }

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                let _ = tx.send(Message::Close(Some(CloseFrame {
                    code: CLOSE_TOKEN_EXPIRED,
                    reason: "token expired".into(),
                }))).await;
                break;
            }
            _ = notify.notified() => {
                if drain(&state, account, &mut tx, &mut inflight).await.is_err() {
                    break;
                }
            }
            msg = rx.next() => {
                let text = match msg {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => continue,
                };
                let reply = match serde_json::from_str::<ClientFrame>(&text) {
                    Ok(ClientFrame::Send { reference, to, body }) => {
                        Some(send(&state, account, reference, &to, &body).await)
                    }
                    Ok(ClientFrame::Ack { id }) => {
                        let deleted = sqlx::query(
                            "DELETE FROM envelopes WHERE id = $1 AND recipient_id = $2",
                        )
                        .bind(id)
                        .bind(account)
                        .execute(&state.db)
                        .await;
                        if deleted.is_err() {
                            break;
                        }
                        inflight.remove(&id);
                        if inflight.is_empty()
                            && drain(&state, account, &mut tx, &mut inflight).await.is_err()
                        {
                            break;
                        }
                        None
                    }
                    Err(_) => Some(ServerFrame::Error { reference: None, code: "bad_frame" }),
                };
                if let Some(frame) = reply {
                    if send_frame(&mut tx, &frame).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
    drop(notify);
    state.hub.release(account);
}

async fn send_frame(tx: &mut Tx, frame: &ServerFrame) -> Result<(), axum::Error> {
    let text = serde_json::to_string(frame).expect("frames always serialise");
    tx.send(Message::Text(text)).await
}

/// Deliver queued envelopes not already in flight on this connection.
async fn drain(
    state: &AppState,
    account: Uuid,
    tx: &mut Tx,
    inflight: &mut HashSet<Uuid>,
) -> Result<(), ()> {
    let skip: Vec<Uuid> = inflight.iter().copied().collect();
    let rows = sqlx::query(
        "SELECT e.id, a.username, e.body
           FROM envelopes e JOIN accounts a ON a.id = e.sender_id
          WHERE e.recipient_id = $1 AND NOT (e.id = ANY($2))
          ORDER BY e.created_at, e.id
          LIMIT $3",
    )
    .bind(account)
    .bind(&skip)
    .bind(BATCH)
    .fetch_all(&state.db)
    .await
    .map_err(|e| tracing::error!(error = %e, "drain failed"))?;

    for row in rows {
        let id: Uuid = row.get("id");
        let frame = ServerFrame::Envelope {
            id,
            from: row.get("username"),
            body: STANDARD.encode(row.get::<Vec<u8>, _>("body")),
        };
        send_frame(tx, &frame).await.map_err(|_| ())?;
        inflight.insert(id);
    }
    Ok(())
}

/// Validate and queue one envelope.
async fn send(
    state: &AppState,
    sender: Uuid,
    reference: String,
    to: &str,
    body: &str,
) -> ServerFrame {
    let refuse = |code| ServerFrame::Error {
        reference: Some(reference.clone()),
        code,
    };
    if reference.len() > 64 {
        return refuse("bad_frame");
    }
    if !state
        .limits
        .allow(sender, "send", SENDS_PER_MINUTE, Duration::from_secs(60))
    {
        return refuse("rate_limited");
    }
    let bytes = match STANDARD.decode(body) {
        Ok(b) if b.len() <= MAX_ENVELOPE => b,
        _ => return refuse("bad_envelope"),
    };
    if Envelope::decode(&bytes).is_err() {
        return refuse("bad_envelope");
    }

    let result: Result<Option<&'static str>, sqlx::Error> = async {
        let mut db = state.db.begin().await?;
        let recipient: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM accounts WHERE username = $1")
                .bind(to)
                .fetch_optional(&mut *db)
                .await?;
        let Some(recipient) = recipient else {
            return Ok(Some("unknown_recipient"));
        };
        if recipient == sender {
            return Ok(Some("bad_recipient"));
        }
        let queued: i64 =
            sqlx::query_scalar("SELECT count(*) FROM envelopes WHERE recipient_id = $1")
                .bind(recipient)
                .fetch_one(&mut *db)
                .await?;
        if queued >= MAILBOX_LIMIT {
            return Ok(Some("mailbox_full"));
        }
        sqlx::query(
            "INSERT INTO envelopes (id, recipient_id, sender_id, body) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::new_v4())
        .bind(recipient)
        .bind(sender)
        .bind(&bytes)
        .execute(&mut *db)
        .await?;
        // Delivered on commit, so the recipient never wakes before the row
        // is visible.
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANNEL)
            .bind(recipient.to_string())
            .execute(&mut *db)
            .await?;
        db.commit().await?;
        Ok(None)
    }
    .await;

    match result {
        Ok(None) => ServerFrame::Sent { reference },
        Ok(Some(code)) => refuse(code),
        Err(e) => {
            tracing::error!(error = %e, "queueing failed");
            refuse("internal")
        }
    }
}
