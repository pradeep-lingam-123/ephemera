//! Fixed-window rate limits (NG-5: rate limiting only; T-31).
//!
//! In memory, per process. Good enough for one relay; a horizontally scaled
//! deployment would move this to Postgres or Redis.
//!
//! Authenticated actions are counted per account. The routes that come
//! before an account exists (registration, challenges, verification) are
//! counted per client address: an IPv4 address or an IPv6 /64, the block one
//! customer is usually given, so rotating through it gains nothing.
//! Addresses are held only here, and never written anywhere (T-19). Each
//! entry is forgotten within a minute of its window ending, however few
//! clients there are.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use uuid::Uuid;

use crate::AppState;

/// Who a limit applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subject {
    /// An authenticated account.
    Account(Uuid),
    /// A client network: an IPv4 address, or the /64 holding an IPv6 one.
    Network(u128),
}

impl Subject {
    /// The network `ip` belongs to.
    pub fn network(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Subject::Network(u32::from(v4) as u128),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Subject::network(IpAddr::V4(v4)),
                None => Subject::Network(u128::from(v6) & !((1u128 << 64) - 1) | 1 << 32),
            },
        }
    }
}

/// One subject's use of one action in the current window.
struct Window {
    start: Instant,
    used: u64,
    length: Duration,
}

struct State {
    windows: HashMap<(Subject, &'static str), Window>,
    last_sweep: Instant,
    sweep_every: Duration,
}

/// A fixed-window budget keyed by subject and action.
pub struct RateLimiter {
    state: Mutex<State>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        RateLimiter::sweeping_every(Duration::from_secs(60))
    }
}

impl RateLimiter {
    /// A limiter that drops ended windows at most once per `every`.
    pub fn sweeping_every(every: Duration) -> Self {
        RateLimiter {
            state: Mutex::new(State {
                windows: HashMap::new(),
                last_sweep: Instant::now(),
                sweep_every: every,
            }),
        }
    }

    /// How many windows are held: for tests of the forgetting.
    pub fn held(&self) -> usize {
        self.state
            .lock()
            .expect("rate limiter lock poisoned")
            .windows
            .len()
    }

    /// Record one `action` by `account` and say whether it is allowed:
    /// at most `max` per `window`.
    pub fn allow(&self, account: Uuid, action: &'static str, max: u32, window: Duration) -> bool {
        self.spend(Subject::Account(account), action, 1, max as u64, window)
    }

    /// Spend `cost` of `subject`'s `max` per `window` for `action`, if that
    /// much is left. A refused request spends nothing.
    pub fn spend(
        &self,
        subject: Subject,
        action: &'static str,
        cost: u64,
        max: u64,
        window: Duration,
    ) -> bool {
        let mut state = self.state.lock().expect("rate limiter lock poisoned");
        let now = Instant::now();
        if now.duration_since(state.last_sweep) >= state.sweep_every {
            state
                .windows
                .retain(|_, w| now.duration_since(w.start) < w.length);
            state.last_sweep = now;
        }
        let entry = state.windows.entry((subject, action)).or_insert(Window {
            start: now,
            used: 0,
            length: window,
        });
        if now.duration_since(entry.start) >= entry.length {
            *entry = Window {
                start: now,
                used: 0,
                length: window,
            };
        }
        let allowed = entry.used.saturating_add(cost) <= max;
        if allowed {
            entry.used += cost;
        }
        allowed
    }
}

/// The client's address, for the per-network limits.
///
/// The TCP peer, unless `trust_forwarded_for` is set, in which case the last
/// `X-Forwarded-For` entry: the one the proxy in front wrote. Caddy replaces
/// whatever a client sends in that header with the address it saw, so the
/// last entry cannot be chosen by the client. Without the setting the header
/// is ignored, since then anyone could name any address.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl ClientIp {
    /// This client's [`Subject`].
    pub fn subject(self) -> Subject {
        Subject::network(self.0)
    }
}

/// The last `X-Forwarded-For` entry, if it is an address.
pub fn last_forwarded_for(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()?
        .to_str()
        .ok()?
        .rsplit(',')
        .next()?
        .trim();
    last.parse().ok()
}

#[axum::async_trait]
impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Infallible> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        let forwarded = if state.config.trust_forwarded_for {
            last_forwarded_for(&parts.headers)
        } else {
            None
        };
        Ok(ClientIp(
            forwarded
                .or(peer)
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_max_then_refuses() {
        let rl = RateLimiter::default();
        let a = Uuid::new_v4();
        for _ in 0..3 {
            assert!(rl.allow(a, "x", 3, Duration::from_secs(60)));
        }
        assert!(!rl.allow(a, "x", 3, Duration::from_secs(60)));
        assert!(
            rl.allow(Uuid::new_v4(), "x", 3, Duration::from_secs(60)),
            "per account"
        );
        assert!(rl.allow(a, "y", 3, Duration::from_secs(60)), "per action");
    }

    #[test]
    fn spending_is_all_or_nothing() {
        let rl = RateLimiter::default();
        let s = Subject::Account(Uuid::new_v4());
        let day = Duration::from_secs(86_400);
        assert!(rl.spend(s, "bytes", 600, 1000, day));
        assert!(!rl.spend(s, "bytes", 600, 1000, day));
        assert!(
            rl.spend(s, "bytes", 400, 1000, day),
            "the refusal spent nothing"
        );
        assert!(!rl.spend(s, "bytes", 1, 1000, day));
        assert!(!rl.spend(s, "bytes", u64::MAX, 1000, day), "no overflow");
    }

    #[test]
    fn ended_windows_are_forgotten() {
        let rl = RateLimiter::sweeping_every(Duration::ZERO);
        let ip = Subject::network("198.51.100.7".parse().expect("ip"));
        assert!(rl.spend(ip, "register", 1, 1, Duration::from_millis(30)));
        assert_eq!(rl.held(), 1);
        std::thread::sleep(Duration::from_millis(40));
        let other = Subject::Account(Uuid::new_v4());
        assert!(rl.spend(other, "x", 1, 1, Duration::from_secs(60)));
        assert_eq!(rl.held(), 1, "the address is gone once its window ended");
    }

    #[test]
    fn networks() {
        let n = |s: &str| Subject::network(s.parse().expect("ip"));
        assert_eq!(n("2001:db8:1:2::1"), n("2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert_ne!(n("2001:db8:1:2::1"), n("2001:db8:1:3::1"));
        assert_eq!(n("::ffff:198.51.100.7"), n("198.51.100.7"), "mapped IPv4");
        assert_ne!(n("198.51.100.7"), n("198.51.100.8"));
        assert_ne!(
            n("::c633:6407"),
            n("198.51.100.7"),
            "an IPv6 /64 never equals an IPv4 address"
        );
    }

    #[test]
    fn forwarded_for_takes_the_last_entry() {
        let mut h = HeaderMap::new();
        assert_eq!(last_forwarded_for(&h), None);
        h.insert(
            "x-forwarded-for",
            "10.0.0.1, 203.0.113.9".parse().expect("value"),
        );
        assert_eq!(
            last_forwarded_for(&h),
            Some("203.0.113.9".parse().expect("ip"))
        );
        h.insert("x-forwarded-for", "nonsense".parse().expect("value"));
        assert_eq!(last_forwarded_for(&h), None);
    }
}
