//! Versioned binary encoding of client state, so a client can persist and
//! restore sessions and keys.
//!
//! The core still does no I/O: these functions turn state into bytes and back.
//! Where those bytes go is the client's business, and the client MUST encrypt
//! them at rest under a key the platform keystore protects (TA-2). The web
//! client wraps them in AES-GCM under a non-extractable WebCrypto key.
//!
//! Every encoding returns a [`Zeroizing`] buffer, because it contains private
//! keys.

use std::collections::HashMap;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdf::{ChainKey, HeaderKey, MessageKey, RootKey};
use crate::kem::{self, KemPublicKey, KemSecretKey};
use crate::keys::{IdentityKeyPair, OneTimePreKey, PqKind, PqPreKey, SignedPreKey};
use crate::ratchet::{SessionPhase, SessionState};
use crate::x3dh::ReplayGuard;

/// Format version of every record written here. Version 2 added header
/// keys to sessions and the relay key and sender certificate to accounts
/// (PROTOCOL.md 14.1). Version 1 is rejected: nothing was deployed.
pub const STATE_VERSION: u8 = 2;

/// Append-only byte writer.
#[derive(Default)]
pub struct Writer {
    buf: Zeroizing<Vec<u8>>,
}

impl Writer {
    /// A writer that starts with the format version.
    pub fn new() -> Self {
        let mut w = Writer::default();
        w.u8(STATE_VERSION);
        w
    }
    /// One byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    /// Big-endian u32.
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    /// Big-endian u64.
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    /// Raw bytes of a known length.
    pub fn raw(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }
    /// Length-prefixed bytes.
    pub fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.raw(v);
    }
    /// Optional 32-byte value.
    pub fn opt32(&mut self, v: Option<&[u8; 32]>) {
        match v {
            Some(k) => {
                self.u8(1);
                self.raw(k);
            }
            None => self.u8(0),
        }
    }
    /// Finish and return the buffer.
    pub fn finish(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

/// Cursor over persisted bytes. Every read fails cleanly on truncation.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A reader that checks the format version first.
    pub fn new(buf: &'a [u8]) -> Result<Self> {
        let mut r = Reader { buf, pos: 0 };
        if r.u8()? != STATE_VERSION {
            return Err(Error::MalformedState);
        }
        Ok(r)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::MalformedState)?;
        let out = self.buf.get(self.pos..end).ok_or(Error::MalformedState)?;
        self.pos = end;
        Ok(out)
    }
    /// One byte.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    /// Big-endian u32.
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    /// Big-endian u64.
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    /// Fixed-size array.
    pub fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    /// Length-prefixed bytes.
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// Optional 32-byte value.
    pub fn opt32(&mut self) -> Result<Option<[u8; 32]>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.arr()?)),
            _ => Err(Error::MalformedState),
        }
    }
    /// Fail unless every byte was consumed.
    pub fn done(self) -> Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(Error::MalformedState)
        }
    }
}

fn verifying(bytes: [u8; 32]) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(&bytes).map_err(|_| Error::MalformedState)
}

/// Encode a session.
pub fn encode_session(s: &SessionState) -> Zeroizing<Vec<u8>> {
    let mut w = Writer::new();
    w.raw(&s.ad_ident);
    w.raw(s.peer_identity.as_bytes());
    w.u8(match s.phase {
        SessionPhase::PendingInitial => 0,
        SessionPhase::Established => 1,
        SessionPhase::IdentityChanged => 2,
    });
    w.raw(&s.rk.0);
    let priv_bytes = s
        .ratchet_priv
        .as_ref()
        .map(|k| Zeroizing::new(k.to_bytes()));
    w.opt32(priv_bytes.as_deref());
    w.raw(s.ratchet_pub.as_bytes());
    w.opt32(s.remote_ratchet_pub.as_ref().map(|k| k.as_bytes()));
    w.opt32(s.ck_send.as_ref().map(|k| &k.0));
    w.opt32(s.ck_recv.as_ref().map(|k| &k.0));
    w.opt32(s.hk_send.as_ref().map(|k| &k.0));
    w.opt32(s.nhk_send.as_ref().map(|k| &k.0));
    w.opt32(s.hk_recv.as_ref().map(|k| &k.0));
    w.opt32(s.nhk_recv.as_ref().map(|k| &k.0));
    w.u32(s.n_send);
    w.u32(s.n_recv);
    w.u32(s.pn);
    w.u32(s.skipped.len() as u32);
    for ((hk, n), (mk, ts)) in &s.skipped {
        w.raw(&hk.0);
        w.u32(*n);
        w.raw(&mk.0);
        w.u64(*ts);
    }
    w.finish()
}

/// Decode a session.
pub fn decode_session(bytes: &[u8]) -> Result<SessionState> {
    let mut r = Reader::new(bytes)?;
    let ad_ident: [u8; 64] = r.arr()?;
    let peer_identity = verifying(r.arr()?)?;
    let phase = match r.u8()? {
        0 => SessionPhase::PendingInitial,
        1 => SessionPhase::Established,
        2 => SessionPhase::IdentityChanged,
        _ => return Err(Error::MalformedState),
    };
    let rk = RootKey(r.arr()?);
    let ratchet_priv = r.opt32()?.map(StaticSecret::from);
    let ratchet_pub = PublicKey::from(r.arr::<32>()?);
    let remote_ratchet_pub = r.opt32()?.map(PublicKey::from);
    let ck_send = r.opt32()?.map(ChainKey);
    let ck_recv = r.opt32()?.map(ChainKey);
    let hk_send = r.opt32()?.map(HeaderKey);
    let nhk_send = r.opt32()?.map(HeaderKey);
    let hk_recv = r.opt32()?.map(HeaderKey);
    let nhk_recv = r.opt32()?.map(HeaderKey);
    let n_send = r.u32()?;
    let n_recv = r.u32()?;
    let pn = r.u32()?;
    let count = r.u32()? as usize;
    if count > crate::ratchet::MAX_STORED_SKIPPED {
        return Err(Error::MalformedState);
    }
    let mut skipped = HashMap::with_capacity(count);
    for _ in 0..count {
        let hk = HeaderKey(r.arr()?);
        let n = r.u32()?;
        let mk = MessageKey(r.arr()?);
        let ts = r.u64()?;
        skipped.insert((hk, n), (mk, ts));
    }
    r.done()?;
    Ok(SessionState {
        ad_ident,
        peer_identity,
        phase,
        rk,
        ratchet_priv,
        ratchet_pub,
        remote_ratchet_pub,
        ck_send,
        ck_recv,
        hk_send,
        nhk_send,
        hk_recv,
        nhk_recv,
        n_send,
        n_recv,
        pn,
        skipped,
    })
}

/// Write an identity.
pub fn put_identity(w: &mut Writer, id: &IdentityKeyPair) {
    w.raw(&Zeroizing::new(id.sign.to_bytes())[..]);
    w.raw(&Zeroizing::new(id.dh.to_bytes())[..]);
}

/// Read an identity.
pub fn get_identity(r: &mut Reader<'_>) -> Result<IdentityKeyPair> {
    let sign = Zeroizing::new(r.arr::<32>()?);
    let dh = Zeroizing::new(r.arr::<32>()?);
    Ok(IdentityKeyPair {
        sign: SigningKey::from_bytes(&sign),
        dh: StaticSecret::from(*dh),
    })
}

/// Write a signed prekey.
pub fn put_spk(w: &mut Writer, k: &SignedPreKey) {
    w.u32(k.id);
    w.raw(&Zeroizing::new(k.secret.to_bytes())[..]);
    w.raw(&k.signature.to_bytes());
}

/// Read a signed prekey.
pub fn get_spk(r: &mut Reader<'_>) -> Result<SignedPreKey> {
    let id = r.u32()?;
    let secret = StaticSecret::from(*Zeroizing::new(r.arr::<32>()?));
    let signature = Signature::from_bytes(&r.arr()?);
    Ok(SignedPreKey {
        id,
        secret,
        signature,
    })
}

/// Write a classical one-time prekey.
pub fn put_opk(w: &mut Writer, k: &OneTimePreKey) {
    w.u32(k.id);
    w.raw(&Zeroizing::new(k.secret.to_bytes())[..]);
}

/// Read a classical one-time prekey.
pub fn get_opk(r: &mut Reader<'_>) -> Result<OneTimePreKey> {
    Ok(OneTimePreKey {
        id: r.u32()?,
        secret: StaticSecret::from(*Zeroizing::new(r.arr::<32>()?)),
    })
}

/// Write an ML-KEM prekey.
pub fn put_pq(w: &mut Writer, k: &PqPreKey) {
    w.u32(k.id);
    w.u8(k.kind as u8);
    w.raw(k.secret.as_bytes());
    w.raw(&k.public.0[..]);
    w.raw(&k.signature.to_bytes());
}

/// Read an ML-KEM prekey.
pub fn get_pq(r: &mut Reader<'_>) -> Result<PqPreKey> {
    let id = r.u32()?;
    let kind = PqKind::from_byte(r.u8()?).map_err(|_| Error::MalformedState)?;
    let secret = KemSecretKey::from_slice(r.take(kem::SECRET_KEY_LEN)?)?;
    let public = KemPublicKey(Box::new(r.arr()?));
    let signature = Signature::from_bytes(&r.arr()?);
    Ok(PqPreKey {
        id,
        kind,
        secret,
        public,
        signature,
    })
}

/// Write a replay guard.
pub fn put_guard(w: &mut Writer, g: &ReplayGuard) {
    let eks: Vec<&[u8; 32]> = g.seen_ephemerals().collect();
    w.u32(eks.len() as u32);
    for ek in eks {
        w.raw(ek);
    }
    let (opk, pq) = g.consumed_ids();
    for ids in [opk, pq] {
        w.u32(ids.len() as u32);
        for id in ids {
            w.u32(id);
        }
    }
}

/// Read a replay guard.
pub fn get_guard(r: &mut Reader<'_>) -> Result<ReplayGuard> {
    let n = r.u32()? as usize;
    if n > crate::x3dh::REPLAY_WINDOW {
        return Err(Error::MalformedState);
    }
    let mut eks = Vec::with_capacity(n);
    for _ in 0..n {
        eks.push(r.arr()?);
    }
    let mut lists = [Vec::new(), Vec::new()];
    for list in &mut lists {
        let m = r.u32()? as usize;
        if m > 1_000_000 {
            return Err(Error::MalformedState);
        }
        for _ in 0..m {
            list.push(r.u32()?);
        }
    }
    let [opk, pq] = lists;
    Ok(ReplayGuard::from_parts(eks, opk, pq))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x3dh;

    #[test]
    fn session_survives_a_round_trip_mid_conversation() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(1, &bob);
        let pq = PqPreKey::generate(1, PqKind::LastResort, &bob);
        let bundle = crate::keys::PreKeyBundle {
            identity: bob.public(),
            identity_binding: bob.bind_dh(),
            spk_id: 1,
            spk_pub: spk.public(),
            spk_sig: spk.signature,
            opk_id: crate::keys::OPK_NONE,
            opk_pub: None,
            pq_id: 1,
            pq_kind: PqKind::LastResort,
            pq_pub: pq.public.clone(),
            pq_sig: pq.signature,
        };
        let (sk_a, init, _) = x3dh::initiate(&alice, &bundle).unwrap();
        let sk_b = x3dh::respond(&bob, &spk, None, &pq, &alice.public().dh, &init).unwrap();
        let ad = x3dh::associated_data(&alice.public().sign, &bob.public().sign);
        let mut a = SessionState::initiator(sk_a, ad, bob.public().sign, spk.public()).unwrap();
        let mut b = SessionState::responder(
            sk_b,
            ad,
            alice.public().sign,
            StaticSecret::from(spk.secret.to_bytes()),
        )
        .unwrap();

        // Leave a skipped key behind, then persist and restore both sides.
        let m0 = a.encrypt(b"zero").unwrap();
        let m1 = a.encrypt(b"one").unwrap();
        assert_eq!(b.decrypt(&m1).unwrap(), b"one");
        let mut a = decode_session(&encode_session(&a)).unwrap();
        let mut b = decode_session(&encode_session(&b)).unwrap();
        assert_eq!(b.skipped.len(), 1);
        assert_eq!(b.decrypt(&m0).unwrap(), b"zero", "skipped key restored");
        let r = b.encrypt(b"reply").unwrap();
        assert_eq!(a.decrypt(&r).unwrap(), b"reply");
    }

    #[test]
    fn keys_and_guard_round_trip() {
        let id = IdentityKeyPair::generate();
        let spk = SignedPreKey::generate(3, &id);
        let opk = OneTimePreKey::generate_batch(9, 1).pop().unwrap();
        let pq = PqPreKey::generate(1000, PqKind::OneTime, &id);
        let mut guard = ReplayGuard::new();
        guard
            .admit(
                &x3dh::InitialMessage {
                    ek_a: PublicKey::from([5u8; 32]),
                    spk_id: 3,
                    opk_id: 9,
                    pq_id: 1000,
                    pq_ct: kem::KemCiphertext(Box::new([0u8; kem::CIPHERTEXT_LEN])),
                },
                PqKind::OneTime,
            )
            .unwrap();

        let mut w = Writer::new();
        put_identity(&mut w, &id);
        put_spk(&mut w, &spk);
        put_opk(&mut w, &opk);
        put_pq(&mut w, &pq);
        put_guard(&mut w, &guard);
        let bytes = w.finish();

        let mut r = Reader::new(&bytes).unwrap();
        let id2 = get_identity(&mut r).unwrap();
        let spk2 = get_spk(&mut r).unwrap();
        let opk2 = get_opk(&mut r).unwrap();
        let pq2 = get_pq(&mut r).unwrap();
        let guard2 = get_guard(&mut r).unwrap();
        r.done().unwrap();

        assert_eq!(id2.public(), id.public());
        assert_eq!(spk2.public(), spk.public());
        assert_eq!(opk2.public(), opk.public());
        assert_eq!(pq2.public, pq.public);
        assert_eq!(guard2.consumed_ids(), guard.consumed_ids());
    }

    #[test]
    fn truncated_or_wrong_version_state_is_rejected() {
        assert!(decode_session(&[]).is_err());
        assert!(decode_session(&[99, 0, 0]).is_err());
        assert!(decode_session(&[STATE_VERSION, 1, 2, 3]).is_err());
    }
}
