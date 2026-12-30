//! The time in Unix seconds, which every record and token uses, and the age limit of an `Instant`.

use std::time::{Duration, Instant};

/// Seconds since the Unix epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A `Duration` as whole seconds, saturating at `i64::MAX`.
pub fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

/// Whether `at` is less than `limit` ago.
pub fn within(at: Instant, limit: Duration) -> bool {
    younger(at.elapsed(), limit)
}

/// Whether something of this `age` still counts: it stops at `limit` exactly.
fn younger(age: Duration, limit: Duration) -> bool {
    age < limit
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is exactly as old as the limit no longer counts.
    #[test]
    fn age_limit() {
        let limit = Duration::from_secs(30);
        assert!(younger(Duration::new(29, 999_999_999), limit));
        assert!(!younger(limit, limit));
        assert!(!younger(Duration::ZERO, Duration::ZERO));
    }
}
