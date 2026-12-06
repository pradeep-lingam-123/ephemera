//! Envelope encoding for the ephemera protocol.
//!
//! This crate implements PROTOCOL.md section 6 and nothing else. It performs no
//! cryptography and no I/O. It exists as a separate crate so that the server can
//! parse envelope headers for routing without linking any crypto code at all.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Four-byte magic prefixing every envelope.
pub const MAGIC: [u8; 4] = *b"EPHM";
/// Protocol version this crate encodes and accepts. Version 2 added the
/// ML-KEM ciphertext to `PreKeyEnvelope` (PROTOCOL.md 6.2). Version 3 added
/// the initiator's identity binding signature (T-27). Version 4 seals the
/// sender and encrypts ratchet headers (PROTOCOL.md 5.8, 15), so no field
/// in clear identifies who sent an envelope. Older envelopes are rejected
/// outright, so no peer can be talked into a weaker format (T-24).
pub const VERSION: u8 = 0x04;
/// Envelopes larger than this are rejected (PROTOCOL.md 6.4).
pub const MAX_ENVELOPE: usize = 64 * 1024;
/// Sentinel `opk_id` meaning no one-time prekey was available.
pub const OPK_NONE: u32 = 0xFFFF_FFFF;
/// Length of the ML-KEM-768 ciphertext carried in a `PreKeyEnvelope`.
pub const PQ_CT_LEN: usize = 1088;
/// Length of an encrypted ratchet header: nonce (24), header (40), tag (16).
pub const ENC_HEADER_LEN: usize = 80;
/// Length of the sealed sender block: nonce (24), block (234), tag (16).
pub const SEALED_LEN: usize = 274;

const HEADER_LEN: usize = 8;
const TYPE_PREKEY: u8 = 0x01;
const TYPE_RATCHET: u8 = 0x02;

/// Errors produced while decoding an envelope.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WireError {
    /// Buffer ended before a required field was complete.
    #[error("truncated: needed {needed} bytes, had {had}")]
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes present.
        had: usize,
    },
    /// Magic prefix did not match.
    #[error("bad magic")]
    BadMagic,
    /// Version is not one this crate understands.
    #[error("unsupported version {0}")]
    BadVersion(u8),
    /// Type byte is not a known envelope type.
    #[error("unknown envelope type {0}")]
    BadType(u8),
    /// Reserved field was non-zero.
    #[error("reserved field must be zero")]
    ReservedNonZero,
    /// Envelope exceeded `MAX_ENVELOPE`.
    #[error("envelope too large: {0} bytes")]
    TooLarge(usize),
    /// A length field disagreed with the bytes actually present.
    #[error("length field mismatch")]
    LengthMismatch,
}

/// A decoded envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    /// Session-establishing envelope carrying X3DH parameters (PROTOCOL.md 6.2).
    PreKey(PreKeyEnvelope),
    /// Ordinary ratcheted message.
    Ratchet(RatchetMessage),
}

/// PQXDH session-establishing envelope wrapping a complete `RatchetMessage`.
/// The sender's identity is inside `sealed` (PROTOCOL.md 15.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreKeyEnvelope {
    /// Initiator ephemeral key.
    pub ek_a: [u8; 32],
    /// Signed prekey identifier used.
    pub spk_id: u32,
    /// One-time prekey identifier, or [`OPK_NONE`].
    pub opk_id: u32,
    /// ML-KEM prekey identifier.
    pub pq_id: u32,
    /// ML-KEM-768 ciphertext.
    pub pq_ct: Box<[u8; PQ_CT_LEN]>,
    /// Sealed sender block: certificate and identity binding signature.
    pub sealed: Box<[u8; SEALED_LEN]>,
    /// The wrapped ratchet message.
    pub inner: RatchetMessage,
}

/// An ordinary Double Ratchet message. The header is encrypted
/// (PROTOCOL.md 5.8); the relay sees only its length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetMessage {
    /// Encrypted header: nonce, `ratchet_pub || pn || n`, tag.
    pub enc_header: [u8; ENC_HEADER_LEN],
    /// AEAD ciphertext including tag.
    pub ciphertext: Vec<u8>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::LengthMismatch)?;
        if end > self.buf.len() {
            return Err(WireError::Truncated {
                needed: n,
                had: self.buf.len().saturating_sub(self.pos),
            });
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn key(&mut self) -> Result<[u8; 32], WireError> {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.take(32)?);
        Ok(k)
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
}

fn write_header(out: &mut Vec<u8>, ty: u8) {
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(ty);
    out.extend_from_slice(&0u16.to_be_bytes());
}

fn read_header(r: &mut Reader<'_>) -> Result<u8, WireError> {
    let magic = r.take(4)?;
    if magic != MAGIC {
        return Err(WireError::BadMagic);
    }
    let version = r.u8()?;
    if version != VERSION {
        return Err(WireError::BadVersion(version));
    }
    let ty = r.u8()?;
    if r.u16()? != 0 {
        return Err(WireError::ReservedNonZero);
    }
    Ok(ty)
}

impl RatchetMessage {
    /// Encode to bytes including the 8-byte envelope header.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.ad_prefix_for(self.ciphertext.len());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Bytes covered by the AEAD associated data, i.e. everything before the
    /// ciphertext (PROTOCOL.md 6.3). `AD_ident` is appended by the caller.
    pub fn ad_prefix(&self) -> Vec<u8> {
        self.ad_prefix_for(self.ciphertext.len())
    }

    /// The associated-data prefix for a ciphertext of `ct_len` bytes, for
    /// use before the ciphertext exists.
    pub fn ad_prefix_for(&self, ct_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + ENC_HEADER_LEN + 4 + ct_len);
        write_header(&mut out, TYPE_RATCHET);
        out.extend_from_slice(&self.enc_header);
        out.extend_from_slice(&(ct_len as u32).to_be_bytes());
        out
    }

    fn decode_body(r: &mut Reader<'_>) -> Result<Self, WireError> {
        let mut enc_header = [0u8; ENC_HEADER_LEN];
        enc_header.copy_from_slice(r.take(ENC_HEADER_LEN)?);
        let ct_len = r.u32()? as usize;
        let ciphertext = r.take(ct_len)?.to_vec();
        Ok(RatchetMessage {
            enc_header,
            ciphertext,
        })
    }
}

impl PreKeyEnvelope {
    /// Encode to bytes including the 8-byte envelope header.
    pub fn encode(&self) -> Vec<u8> {
        let inner = self.inner.encode();
        let mut out = self.seal_aad();
        out.extend_from_slice(&self.sealed[..]);
        out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        out.extend_from_slice(&inner);
        out
    }

    /// Every envelope byte before `sealed`: the associated data of the
    /// sealed block (PROTOCOL.md 15.4), binding the clear fields to it.
    pub fn seal_aad(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + 44 + PQ_CT_LEN + SEALED_LEN + 4);
        write_header(&mut out, TYPE_PREKEY);
        out.extend_from_slice(&self.ek_a);
        out.extend_from_slice(&self.spk_id.to_be_bytes());
        out.extend_from_slice(&self.opk_id.to_be_bytes());
        out.extend_from_slice(&self.pq_id.to_be_bytes());
        out.extend_from_slice(&self.pq_ct[..]);
        out
    }
}

impl Envelope {
    /// Encode any envelope variant.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Envelope::PreKey(p) => p.encode(),
            Envelope::Ratchet(m) => m.encode(),
        }
    }

    /// Decode an envelope from a complete buffer.
    ///
    /// Rejects trailing bytes: a buffer must contain exactly one envelope.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() > MAX_ENVELOPE {
            return Err(WireError::TooLarge(buf.len()));
        }
        let mut r = Reader::new(buf);
        let ty = read_header(&mut r)?;
        let env = match ty {
            TYPE_RATCHET => Envelope::Ratchet(RatchetMessage::decode_body(&mut r)?),
            TYPE_PREKEY => {
                let ek_a = r.key()?;
                let spk_id = r.u32()?;
                let opk_id = r.u32()?;
                let pq_id = r.u32()?;
                let mut pq_ct = Box::new([0u8; PQ_CT_LEN]);
                pq_ct.copy_from_slice(r.take(PQ_CT_LEN)?);
                let mut sealed = Box::new([0u8; SEALED_LEN]);
                sealed.copy_from_slice(r.take(SEALED_LEN)?);
                let inner_len = r.u32()? as usize;
                let inner_bytes = r.take(inner_len)?;
                let inner = match Envelope::decode(inner_bytes)? {
                    Envelope::Ratchet(m) => m,
                    Envelope::PreKey(_) => return Err(WireError::BadType(TYPE_PREKEY)),
                };
                Envelope::PreKey(PreKeyEnvelope {
                    ek_a,
                    spk_id,
                    opk_id,
                    pq_id,
                    pq_ct,
                    sealed,
                    inner,
                })
            }
            other => return Err(WireError::BadType(other)),
        };
        if r.pos != buf.len() {
            return Err(WireError::LengthMismatch);
        }
        Ok(env)
    }
}

/// Domain separation for the relay's signature over a sender certificate.
pub const CTX_CERT: &[u8] = b"ephemera_cert_v1";
/// Sender certificate format version.
pub const CERT_VERSION: u8 = 0x01;
/// Largest encoded certificate: a 32-byte username. Certificates are padded
/// to this inside the sealed block so the username's length never shows.
pub const CERT_MAX: usize = 1 + 8 + 32 + 32 + 1 + 32 + 64;
/// Longest username (PROTOCOL.md 2).
pub const USERNAME_MAX: usize = 32;

/// The relay's statement that `username` registered these identity keys
/// (PROTOCOL.md 15.3). Format only: signing belongs to the relay and
/// verification to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderCertificate {
    /// Unix seconds after which the relay no longer vouches for it.
    pub expires_at: u64,
    /// Ed25519 identity key.
    pub ik_sig: [u8; 32],
    /// X25519 identity key.
    pub ik_dh: [u8; 32],
    /// Registered username.
    pub username: String,
}

impl SenderCertificate {
    fn body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CERT_MAX);
        out.push(CERT_VERSION);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.ik_sig);
        out.extend_from_slice(&self.ik_dh);
        out.push(self.username.len() as u8);
        out.extend_from_slice(self.username.as_bytes());
        out
    }

    /// The bytes the relay signs: `CTX_CERT || body`.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut out = CTX_CERT.to_vec();
        out.extend_from_slice(&self.body());
        out
    }

    /// `body || signature`.
    pub fn encode(&self, signature: &[u8; 64]) -> Vec<u8> {
        let mut out = self.body();
        out.extend_from_slice(signature);
        out
    }

    /// Parse `body || signature` from the start of `buf`, returning the
    /// certificate, its signature and the bytes consumed. Rejects usernames
    /// that are empty, too long or not UTF-8.
    pub fn decode_prefix(buf: &[u8]) -> Result<(Self, [u8; 64], usize), WireError> {
        let mut r = Reader::new(buf);
        if r.u8()? != CERT_VERSION {
            return Err(WireError::BadType(buf[0]));
        }
        let b = r.take(8)?;
        let expires_at = u64::from_be_bytes(b.try_into().map_err(|_| WireError::LengthMismatch)?);
        let ik_sig = r.key()?;
        let ik_dh = r.key()?;
        let len = r.u8()? as usize;
        if len == 0 || len > USERNAME_MAX {
            return Err(WireError::LengthMismatch);
        }
        let username = std::str::from_utf8(r.take(len)?)
            .map_err(|_| WireError::LengthMismatch)?
            .to_string();
        let mut signature = [0u8; 64];
        signature.copy_from_slice(r.take(64)?);
        Ok((
            SenderCertificate {
                expires_at,
                ik_sig,
                ik_dh,
                username,
            },
            signature,
            r.pos,
        ))
    }
}
