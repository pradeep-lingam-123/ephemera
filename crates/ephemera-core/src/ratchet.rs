//! Double Ratchet with header encryption — PROTOCOL.md sections 5 and 5.8.
//!
//! Every DH ratchet output goes through [`crate::x3dh::agree`], so a peer's
//! low-order ratchet key is rejected the same way as in X3DH. Headers are
//! encrypted under per-chain header keys, which is also how a recipient
//! recognises which session a sealed message belongs to (PROTOCOL.md 15.6).

use crate::error::{Error, Result};
use crate::kdf::{
    expand_message_key, initial_header_keys, kdf_ck, kdf_rk, ChainKey, HeaderKey, MessageKey,
    RootKey,
};
use crate::x3dh::agree;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::VerifyingKey;
use ephemera_wire::{RatchetMessage, ENC_HEADER_LEN};
use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, HashSet};
use web_time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Maximum messages that may be skipped within a single chain (T-6).
pub const MAX_SKIP: u32 = 1000;
/// Maximum skipped keys retained across the whole session (T-6).
pub const MAX_STORED_SKIPPED: usize = 2000;

/// Key identifying a stored skipped message key: the header key of its chain
/// and its message number (PROTOCOL.md 5.5).
pub type SkipId = (HeaderKey, u32);

/// A decrypted ratchet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Sender's ratchet public key.
    pub ratchet_pub: [u8; 32],
    /// Length of the sender's previous sending chain.
    pub pn: u32,
    /// Message number in the current chain.
    pub n: u32,
}

/// Encrypt a header: `nonce || XChaCha20-Poly1305(hk, nonce, AD_ident, header)`.
/// The nonce is random because one header key covers a whole chain.
pub fn seal_header(hk: &HeaderKey, ad_ident: &[u8; 64], h: &Header) -> [u8; ENC_HEADER_LEN] {
    let mut plain = [0u8; 40];
    plain[..32].copy_from_slice(&h.ratchet_pub);
    plain[32..36].copy_from_slice(&h.pn.to_be_bytes());
    plain[36..].copy_from_slice(&h.n.to_be_bytes());
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = XChaCha20Poly1305::new((&hk.0).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: ad_ident,
            },
        )
        .expect("XChaCha20-Poly1305 encryption is infallible for 40 bytes");
    let mut out = [0u8; ENC_HEADER_LEN];
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&ct);
    out
}

/// Try to open a header under `hk`. `None` means not this key.
pub fn open_header(
    hk: &HeaderKey,
    ad_ident: &[u8; 64],
    enc: &[u8; ENC_HEADER_LEN],
) -> Option<Header> {
    let plain = XChaCha20Poly1305::new((&hk.0).into())
        .decrypt(
            XNonce::from_slice(&enc[..24]),
            Payload {
                msg: &enc[24..],
                aad: ad_ident,
            },
        )
        .ok()?;
    let mut ratchet_pub = [0u8; 32];
    ratchet_pub.copy_from_slice(&plain[..32]);
    Some(Header {
        ratchet_pub,
        pn: u32::from_be_bytes(plain[32..36].try_into().ok()?),
        n: u32::from_be_bytes(plain[36..40].try_into().ok()?),
    })
}

/// How long a skipped message key is kept (PROTOCOL.md 5.5).
pub const SKIPPED_KEY_TTL_SECS: u64 = 7 * 24 * 3600;

/// Wall-clock seconds since the Unix epoch.
///
/// Skipped keys are stamped with wall-clock time rather than a monotonic
/// `Instant` so the stamp survives being persisted and restored, and because
/// `Instant` does not exist on `wasm32-unknown-unknown`. A user who moves
/// their own clock can only change how long their own skipped keys live.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lifecycle of a session — PROTOCOL.md 5.7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionPhase {
    /// Initiator has sent but not yet received; outbound messages must be
    /// wrapped as `PreKeyEnvelope`.
    PendingInitial,
    /// Both directions active.
    Established,
    /// Peer identity key changed. Terminal until the user re-verifies. Sending
    /// MUST be blocked (T-1).
    IdentityChanged,
}

/// A live Double Ratchet session with exactly one peer.
#[derive(Clone)]
pub struct SessionState {
    /// `AD_ident`, fixed for the session lifetime.
    pub ad_ident: [u8; 64],
    /// Peer's Ed25519 identity, pinned on first contact.
    pub peer_identity: VerifyingKey,
    /// Current lifecycle phase.
    pub phase: SessionPhase,
    /// Root key.
    pub rk: RootKey,
    /// Our current ratchet private key.
    pub ratchet_priv: Option<StaticSecret>,
    /// Our current ratchet public key.
    pub ratchet_pub: PublicKey,
    /// Peer's most recently seen ratchet public key.
    pub remote_ratchet_pub: Option<PublicKey>,
    /// Sending chain key.
    pub ck_send: Option<ChainKey>,
    /// Receiving chain key.
    pub ck_recv: Option<ChainKey>,
    /// Header key for our current sending chain.
    pub hk_send: Option<HeaderKey>,
    /// Header key for our next sending chain, after the peer's next reply.
    pub nhk_send: Option<HeaderKey>,
    /// Header key for the peer's current sending chain.
    pub hk_recv: Option<HeaderKey>,
    /// Header key for the peer's next sending chain.
    pub nhk_recv: Option<HeaderKey>,
    /// Messages sent in the current sending chain.
    pub n_send: u32,
    /// Messages received in the current receiving chain.
    pub n_recv: u32,
    /// Length of the previous sending chain.
    pub pn: u32,
    /// Message keys derived but not yet consumed, for out-of-order delivery,
    /// keyed by their chain's header key and each with the wall-clock
    /// second it was stored.
    pub skipped: HashMap<SkipId, (MessageKey, u64)>,
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.ad_ident.zeroize();
        self.skipped.clear();
    }
}

impl SessionState {
    /// Build the initiator's session immediately after X3DH.
    ///
    /// Per PROTOCOL.md 5.1: generate a ratchet keypair, DH against the peer's
    /// signed prekey, and derive the first sending chain. Phase starts as
    /// `PendingInitial`.
    pub fn initiator(
        rk: RootKey,
        ad_ident: [u8; 64],
        peer_identity: VerifyingKey,
        peer_spk: PublicKey,
    ) -> Result<Self> {
        let (hk_a, nhk_b) = initial_header_keys(&rk);
        let ratchet_priv = crate::keys::random_x25519();
        let dh_out = agree(&ratchet_priv, &peer_spk)?;
        let (rk, ck_send, nhk_send) = kdf_rk(&rk, &dh_out);
        Ok(SessionState {
            ad_ident,
            peer_identity,
            phase: SessionPhase::PendingInitial,
            rk,
            ratchet_pub: PublicKey::from(&ratchet_priv),
            ratchet_priv: Some(ratchet_priv),
            remote_ratchet_pub: Some(peer_spk),
            ck_send: Some(ck_send),
            ck_recv: None,
            hk_send: Some(hk_a),
            nhk_send: Some(nhk_send),
            hk_recv: None,
            nhk_recv: Some(nhk_b),
            n_send: 0,
            n_recv: 0,
            pn: 0,
            skipped: HashMap::new(),
        })
    }

    /// Build the responder's session immediately after X3DH.
    ///
    /// The responder's initial ratchet keypair *is* the signed prekey pair, and
    /// both chains start empty. The first DH ratchet happens on first receive.
    pub fn responder(
        rk: RootKey,
        ad_ident: [u8; 64],
        peer_identity: VerifyingKey,
        spk_secret: StaticSecret,
    ) -> Result<Self> {
        let (hk_a, nhk_b) = initial_header_keys(&rk);
        Ok(SessionState {
            ad_ident,
            peer_identity,
            phase: SessionPhase::Established,
            rk,
            ratchet_pub: PublicKey::from(&spk_secret),
            ratchet_priv: Some(spk_secret),
            remote_ratchet_pub: None,
            ck_send: None,
            ck_recv: None,
            hk_send: None,
            nhk_send: Some(nhk_b),
            hk_recv: None,
            nhk_recv: Some(hk_a),
            n_send: 0,
            n_recv: 0,
            pn: 0,
            skipped: HashMap::new(),
        })
    }
    /// Encrypt one message, advancing the sending chain.
    ///
    /// Refuses while the peer's identity is unverified after a change (T-1).
    /// The message key is wiped when it drops at the end of this call.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetMessage> {
        if self.phase == SessionPhase::IdentityChanged {
            return Err(Error::IdentityChanged);
        }

        let ck = self.ck_send.as_ref().ok_or(Error::NotEstablished)?;
        let hk = self.hk_send.as_ref().ok_or(Error::NotEstablished)?;
        let (next_ck, mk) = kdf_ck(ck);
        let params = expand_message_key(&mk);
        let header = Header {
            ratchet_pub: *self.ratchet_pub.as_bytes(),
            pn: self.pn,
            n: self.n_send,
        };
        let mut ad_msg = RatchetMessage {
            enc_header: seal_header(hk, &self.ad_ident, &header),
            ciphertext: Vec::new(),
        };

        let mut ad = ad_msg.ad_prefix_for(plaintext.len() + 16);
        ad.extend_from_slice(&self.ad_ident);

        let cipher = XChaCha20Poly1305::new((&params.key).into());
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&params.nonce),
                Payload {
                    msg: plaintext,
                    aad: &ad,
                },
            )
            .map_err(|_| Error::DecryptFailed)?;

        ad_msg.ciphertext = ciphertext;

        self.ck_send = Some(next_ck);
        self.n_send += 1;

        Ok(ad_msg)
    }
    /// Advance the receiving chain to `target`, storing intermediate message
    /// keys for out-of-order delivery. Refuses past `MAX_SKIP` before mutating
    /// anything (T-6), then expires and bounds the map.
    fn skip_to(&mut self, hk: &HeaderKey, target: u32) -> Result<()> {
        let ck = match self.ck_recv.as_ref() {
            Some(ck) => ck,
            None => return Ok(()),
        };

        if target < self.n_recv {
            return Ok(());
        }

        let needed = target - self.n_recv;
        if needed > MAX_SKIP {
            return Err(Error::SkipLimitExceeded(needed));
        }

        let now = now_secs();
        let mut chain = ck.clone();
        for n in self.n_recv..target {
            let (next, mk) = kdf_ck(&chain);
            self.skipped.insert((hk.clone(), n), (mk, now));
            chain = next;
        }

        self.ck_recv = Some(chain);
        self.n_recv = target;
        self.skipped
            .retain(|_, (_, t)| now.saturating_sub(*t) < SKIPPED_KEY_TTL_SECS);

        while self.skipped.len() > MAX_STORED_SKIPPED {
            let oldest = self
                .skipped
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.skipped.remove(&k);
                }
                None => break,
            }
        }
        Ok(())
    }

    /// Decrypt one message. State changes commit only on success (T-6, T-7).
    ///
    /// All work happens on a clone; the session is replaced only after the
    /// AEAD verifies. A forged or replayed message therefore cannot advance
    /// the receiving chain or populate the skipped-key map.
    pub fn decrypt(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        let mut next = self.clone();
        let plaintext = next.decrypt_inner(msg)?;
        *self = next;
        Ok(plaintext)
    }
    /// True if one of this session's header keys opens `msg`'s header:
    /// the message belongs to this session (PROTOCOL.md 15.6). Read-only and
    /// cheap: one 80-byte AEAD trial per candidate key, no body decryption.
    pub fn recognises(&self, msg: &RatchetMessage) -> bool {
        self.header_candidates()
            .iter()
            .chain(self.hk_recv.iter())
            .chain(self.nhk_recv.iter())
            .any(|hk| open_header(hk, &self.ad_ident, &msg.enc_header).is_some())
    }

    /// Distinct header keys among the stored skipped keys.
    fn header_candidates(&self) -> Vec<HeaderKey> {
        let set: HashSet<&HeaderKey> = self.skipped.keys().map(|(hk, _)| hk).collect();
        set.into_iter().cloned().collect()
    }

    fn open_body(&self, mk: &MessageKey, msg: &RatchetMessage) -> Result<Vec<u8>> {
        let params = expand_message_key(mk);
        let mut ad = msg.ad_prefix();
        ad.extend_from_slice(&self.ad_ident);
        XChaCha20Poly1305::new((&params.key).into())
            .decrypt(
                XNonce::from_slice(&params.nonce),
                Payload {
                    msg: &msg.ciphertext,
                    aad: &ad,
                },
            )
            .map_err(|_| Error::DecryptFailed)
    }

    fn decrypt_inner(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        // 1. A skipped key: only if (HK, n) is actually stored. A header can
        //    open under a skipped key's HK and still be a new message,
        //    because the current chain's skipped keys use the current HK.
        for hk in self.header_candidates() {
            if let Some(h) = open_header(&hk, &self.ad_ident, &msg.enc_header) {
                if let Some((mk, _)) = self.skipped.remove(&(hk, h.n)) {
                    return self.open_body(&mk, msg);
                }
            }
        }

        // 2. The current receiving chain.
        let current = self
            .hk_recv
            .as_ref()
            .and_then(|hk| open_header(hk, &self.ad_ident, &msg.enc_header));
        let header = match current {
            Some(h) => {
                if self.remote_ratchet_pub.map(|k| *k.as_bytes()) != Some(h.ratchet_pub) {
                    return Err(Error::MalformedState);
                }
                h
            }
            None => {
                // 3. The peer's next chain: a DH ratchet step.
                let nhk = self.nhk_recv.clone().ok_or(Error::UnknownHeader)?;
                let h = open_header(&nhk, &self.ad_ident, &msg.enc_header)
                    .ok_or(Error::UnknownHeader)?;
                if let Some(hk_old) = self.hk_recv.clone() {
                    self.skip_to(&hk_old, h.pn)?;
                }
                self.pn = self.n_send;
                self.n_send = 0;
                self.n_recv = 0;
                self.hk_send = self.nhk_send.take();
                self.hk_recv = Some(nhk);

                let incoming = PublicKey::from(h.ratchet_pub);
                let priv_key = self.ratchet_priv.as_ref().ok_or(Error::NotEstablished)?;
                let dh_recv = agree(priv_key, &incoming)?;
                let (rk1, ck_recv, nhk_recv) = kdf_rk(&self.rk, &dh_recv);

                let new_priv = crate::keys::random_x25519();
                let dh_send = agree(&new_priv, &incoming)?;
                let (rk2, ck_send, nhk_send) = kdf_rk(&rk1, &dh_send);

                self.rk = rk2;
                self.ratchet_pub = PublicKey::from(&new_priv);
                self.ratchet_priv = Some(new_priv);
                self.remote_ratchet_pub = Some(incoming);
                self.ck_recv = Some(ck_recv);
                self.ck_send = Some(ck_send);
                self.nhk_recv = Some(nhk_recv);
                self.nhk_send = Some(nhk_send);
                self.phase = SessionPhase::Established;
                h
            }
        };

        let hk = self.hk_recv.clone().ok_or(Error::NotEstablished)?;
        self.skip_to(&hk, header.n)?;
        let ck = self.ck_recv.as_ref().ok_or(Error::NotEstablished)?;
        let (next_ck, mk) = kdf_ck(ck);
        let plaintext = self.open_body(&mk, msg)?;
        self.ck_recv = Some(next_ck);
        self.n_recv += 1;
        Ok(plaintext)
    }
}
