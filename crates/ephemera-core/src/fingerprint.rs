//! Safety numbers — PROTOCOL.md section 9.
//!
//! Two people compare these out of band (TA-4). If they match, the relay did
//! not substitute either identity key (T-1).

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha512};

/// Domain separation for fingerprints.
pub const CTX_FP: &[u8] = b"ephemera_fp_v1";
/// Hash iterations. A deliberate cost on bulk collision search; MUST NOT be
/// reduced.
pub const ITERATIONS: usize = 5200;

/// One party's 30-digit fingerprint.
pub fn fingerprint(ik_sig: &VerifyingKey, username: &str) -> String {
    let mut h: Vec<u8> = Vec::with_capacity(CTX_FP.len() + 1 + 32 + username.len());
    h.extend_from_slice(CTX_FP);
    h.push(0x00);
    h.extend_from_slice(ik_sig.as_bytes());
    h.extend_from_slice(username.as_bytes());
    for _ in 0..ITERATIONS {
        let mut hasher = Sha512::new();
        hasher.update(&h);
        hasher.update(ik_sig.as_bytes());
        h = hasher.finalize().to_vec();
    }
    h[..30]
        .chunks(5)
        .map(|g| {
            let v = g.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            format!("{:05}", v % 100_000)
        })
        .collect()
}

/// The 60-digit safety number both parties see, identical on each side:
/// the two fingerprints, ordered by comparing the identity keys.
pub fn safety_number(a: (&VerifyingKey, &str), b: (&VerifyingKey, &str)) -> String {
    let (first, second) = if a.0.as_bytes() <= b.0.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    format!(
        "{}{}",
        fingerprint(first.0, first.1),
        fingerprint(second.0, second.1)
    )
}

/// Format 60 digits as twelve groups of five, for display.
pub fn display(number: &str) -> String {
    number
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).expect("ascii digits"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::IdentityKeyPair;

    #[test]
    fn both_sides_see_the_same_number() {
        let a = IdentityKeyPair::generate().public().sign;
        let b = IdentityKeyPair::generate().public().sign;
        let ab = safety_number((&a, "alice"), (&b, "bob"));
        let ba = safety_number((&b, "bob"), (&a, "alice"));
        assert_eq!(ab, ba);
        assert_eq!(ab.len(), 60);
        assert!(ab.bytes().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn a_substituted_key_changes_the_number() {
        let a = IdentityKeyPair::generate().public().sign;
        let b = IdentityKeyPair::generate().public().sign;
        let mitm = IdentityKeyPair::generate().public().sign;
        assert_ne!(
            safety_number((&a, "alice"), (&b, "bob")),
            safety_number((&a, "alice"), (&mitm, "bob"))
        );
    }

    #[test]
    fn display_groups_in_fives() {
        let n = "0".repeat(60);
        assert_eq!(display(&n).split(' ').count(), 12);
    }
}
