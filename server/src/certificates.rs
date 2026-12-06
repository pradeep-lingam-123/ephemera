//! The relay's certificate key and sender certificates (PROTOCOL.md 15.2,
//! 15.3).
//!
//! A certificate says "this username registered these identity keys", the
//! same claim the relay's `from` field used to make on every delivery. It
//! travels inside the sealed block of a first message, so the relay can stop
//! storing and sending who sent what. It is no stronger than that claim:
//! recipients also require the sender's own binding signature (T-28).

use ed25519_dalek::{Signer, SigningKey};
use ephemera_wire::SenderCertificate;
use rand_core::{OsRng, RngCore};
use sqlx::PgPool;
use zeroize::Zeroizing;

/// Certificates are valid this long (PROTOCOL.md 15.3).
pub const CERT_VALIDITY_SECS: u64 = 7 * 24 * 3600;

/// Load the relay key, creating it on first start. Safe with several relay
/// instances starting at once: one insert wins and all read the same row.
pub async fn load_or_create(db: &PgPool) -> Result<SigningKey, sqlx::Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    sqlx::query("INSERT INTO relay_keys (id, seed) VALUES (1, $1) ON CONFLICT (id) DO NOTHING")
        .bind(&seed[..])
        .execute(db)
        .await?;
    let stored: Zeroizing<Vec<u8>> = Zeroizing::new(
        sqlx::query_scalar("SELECT seed FROM relay_keys WHERE id = 1")
            .fetch_one(db)
            .await?,
    );
    let bytes: [u8; 32] = stored
        .as_slice()
        .try_into()
        .map_err(|_| sqlx::Error::Protocol("relay key seed is not 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Issue a certificate for a registered account's keys.
pub fn issue(
    key: &SigningKey,
    username: &str,
    ik_sig: [u8; 32],
    ik_dh: [u8; 32],
    now: u64,
) -> (Vec<u8>, u64) {
    let cert = SenderCertificate {
        expires_at: now + CERT_VALIDITY_SECS,
        ik_sig,
        ik_dh,
        username: username.to_string(),
    };
    let sig = key.sign(&cert.signed_message());
    (cert.encode(&sig.to_bytes()), cert.expires_at)
}
