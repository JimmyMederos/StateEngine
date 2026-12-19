//! Doubling retry delays for loops that keep failing. Pure arithmetic: the
//! caller owns the clock, so an idle loop never wakes on a fixed short beat
//! while the same failure persists.
use std::time::Duration;

/// Consecutive failures double the next delay from `first` up to `ceiling`;
/// one success returns the loop to its first delay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Backoff {
    first: Duration,
    ceiling: Duration,
    failures: u32,
}

impl Backoff {
    pub const fn new(first: Duration, ceiling: Duration) -> Self {
        Self {
            first,
            ceiling,
            failures: 0,
        }
    }
    /// Counts one more failure and returns how long to wait before retrying.
    pub fn failed(&mut self) -> Duration {
        // 2^16 times any first delay already passes every ceiling in use.
        let delay = self
            .first
            .saturating_mul(1_u32 << self.failures.min(16))
            .min(self.ceiling);
        self.failures = self.failures.saturating_add(1);
        delay
    }
    pub fn succeeded(&mut self) {
        self.failures = 0;
    }
    /// Consecutive failures since the last success.
    pub fn failures(&self) -> u32 {
        self.failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_double_to_the_ceiling_and_reset_on_success() {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
        let delays: Vec<_> = (0..8).map(|_| backoff.failed().as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30, 30]);
        for _ in 0..100 {
            backoff.failed();
        }
        assert_eq!(backoff.failed(), Duration::from_secs(30));
        backoff.succeeded();
        assert_eq!(backoff.failures(), 0);
        assert_eq!(backoff.failed(), Duration::from_secs(1));
    }
}
