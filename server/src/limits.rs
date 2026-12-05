//! Per-account fixed-window rate limits (NG-5: rate limiting only).
//!
//! In memory, per process. Good enough for one relay; a horizontally scaled
//! deployment would move this to Postgres or Redis.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;

/// Window start and count, per account and action.
type Windows = HashMap<(Uuid, &'static str), (Instant, u32)>;

/// A fixed-window counter keyed by account and action.
pub struct RateLimiter {
    windows: Mutex<Windows>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        RateLimiter {
            windows: Mutex::new(HashMap::new()),
        }
    }
}

impl RateLimiter {
    /// Record one `action` by `account` and say whether it is allowed:
    /// at most `max` per `window`.
    pub fn allow(&self, account: Uuid, action: &'static str, max: u32, window: Duration) -> bool {
        let mut map = self.windows.lock().expect("rate limiter lock poisoned");
        let now = Instant::now();
        let entry = map.entry((account, action)).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        let allowed = entry.1 <= max;
        if map.len() > 100_000 {
            map.retain(|_, (start, _)| now.duration_since(*start) < window);
        }
        allowed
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
}
