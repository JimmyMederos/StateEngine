//! Shared absolute time/cancellation bounds for host and harness operations.
use se_types::{Generation, Result, SeError};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub struct ClientOptions {
    pub expected_generation: Option<Generation>,
    pub timeout: Duration,
    pub cancelled: Arc<AtomicBool>,
}

/// Finite bound for the wire `ClientHello` / `ServerHello` exchange after
/// peer executable proof completes (prevents slow-trickle pre-auth DoS).
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Finite bound for cold-disk SHA-256 peer executable proof on large (~250 MB)
/// native binaries before they enter the OS page cache.
pub const PEER_PROOF_TIMEOUT: Duration = se_proc::native_ipc::DEFAULT_PEER_PROOF_TIMEOUT;
/// Client peer-proof read timeout with headroom above `PEER_PROOF_TIMEOUT` so
/// the server's typed timeout refusal arrives before the client drops the socket.
pub const CLIENT_PEER_PROOF_TIMEOUT: Duration = Duration::from_secs(25);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounded cold-handshake warm-up budget for a freshly started client door
/// connecting to a contended host. Ordinary refusal paths still use HELLO_TIMEOUT.
pub const COLD_HELLO_BUDGET: Duration = Duration::from_secs(35);
/// Admission, qualification, launch and retained cleanup share this clock.
/// Leave a minute for a cold image before the supervisor's cleanup reserve.
pub const LAUNCH_TIMEOUT: Duration = Duration::from_secs(70);
/// Client discovery/hello, request write and reply must fit outside host execution.
pub const CLIENT_LAUNCH_TIMEOUT: Duration = LAUNCH_TIMEOUT
    .saturating_add(COLD_HELLO_BUDGET)
    .saturating_add(WRITE_TIMEOUT.saturating_mul(2));

/// Bounded ceiling for dedicated long-poll IPC waits (`ClaimWait` / `MailWait`):
/// 300s claim/wait TTL plus 10s transport headroom. Ordinary RPCs still clamp to `CALL_TIMEOUT`.
pub const LONG_POLL_TIMEOUT: Duration = Duration::from_secs(310);
/// Ceiling for runtime start and stop, which can wait for a verified backup of a
/// large store. It matches the native bootstrap's startup limit.
pub const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct Deadline {
    started: Instant,
    at: Instant,
    budget: Duration,
    cancelled: Arc<AtomicBool>,
}
impl Deadline {
    pub fn from_options(options: &ClientOptions) -> Result<Self> {
        Self::from_options_capped(options, CALL_TIMEOUT)
    }
    pub fn from_launch_options(options: &ClientOptions) -> Result<Self> {
        Self::from_options_capped(options, CLIENT_LAUNCH_TIMEOUT)
    }
    /// Bounded deadline for long-poll waits (`ClaimWait` and `MailWait` only),
    /// capped at `LONG_POLL_TIMEOUT` rather than the 30s ordinary RPC `CALL_TIMEOUT`.
    pub fn from_long_poll_options(options: &ClientOptions) -> Result<Self> {
        Self::from_options_capped(options, LONG_POLL_TIMEOUT)
    }
    /// Bounded deadline for runtime start and stop, capped at `LIFECYCLE_TIMEOUT`.
    pub fn from_lifecycle_options(options: &ClientOptions) -> Result<Self> {
        Self::from_options_capped(options, LIFECYCLE_TIMEOUT)
    }
    fn from_options_capped(options: &ClientOptions, cap: Duration) -> Result<Self> {
        let timeout = options.timeout.min(cap);
        if timeout.is_zero() {
            return Err(SeError::invalid(
                "IPC timeout",
                "a positive bounded duration",
            ));
        }
        Self::new(timeout, Arc::clone(&options.cancelled))
    }
    pub fn new(timeout: Duration, cancelled: Arc<AtomicBool>) -> Result<Self> {
        let started = Instant::now();
        let at = started
            .checked_add(timeout)
            .ok_or_else(|| SeError::invalid("IPC deadline", "a representable absolute deadline"))?;
        let deadline = Self {
            started,
            at,
            budget: timeout,
            cancelled,
        };
        deadline.remaining()?;
        Ok(deadline)
    }
    #[cfg(feature = "listener")]
    pub fn idle() -> Result<Self> {
        Self::new(IDLE_TIMEOUT, Arc::new(AtomicBool::new(false)))
    }
    #[cfg(feature = "listener")]
    pub fn next_call(&self) -> Result<Self> {
        Self::new(CALL_TIMEOUT, Arc::clone(&self.cancelled))
    }
    #[cfg(feature = "listener")]
    pub fn retained(&self) -> Self {
        Self {
            started: self.started,
            at: self.at,
            budget: self.budget,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
    #[cfg(feature = "listener")]
    pub fn observed_since(mut self, observed_at: Instant) -> Self {
        self.started = self.started.min(observed_at);
        self
    }
    pub fn at(&self) -> Instant {
        self.at
    }
    pub fn started(&self) -> Instant {
        self.started
    }
    #[cfg(feature = "listener")]
    pub fn capped_by(&self, limit: &Self) -> Self {
        Self {
            started: self.started.min(limit.started),
            at: self.at.min(limit.at),
            budget: self.budget.min(limit.budget),
            cancelled: Arc::clone(&self.cancelled),
        }
    }
    pub fn stage(&self, maximum: Duration) -> Result<Self> {
        let budget = maximum.min(self.remaining()?);
        let at = Instant::now()
            .checked_add(budget)
            .ok_or_else(|| SeError::invalid("IPC stage", "a representable deadline"))?
            .min(self.at);
        Ok(Self {
            started: self.started,
            at,
            budget,
            cancelled: Arc::clone(&self.cancelled),
        })
    }
    pub fn remaining(&self) -> Result<Duration> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(SeError::new(se_types::Detail::Cancelled(
                se_types::details::Cancelled {
                    op: "local IPC".into(),
                },
            )));
        }
        self.at
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| {
                SeError::new(se_types::Detail::DeadlineExceeded(
                    se_types::details::DeadlineExceeded {
                        op: "local IPC".into(),
                        deadline_ms: self.budget.as_millis() as u64,
                    },
                ))
            })
    }
    pub fn from_parts(at: Instant, budget: Duration, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            started: Instant::now(),
            at,
            budget,
            cancelled,
        }
    }
    pub fn budget(&self) -> Duration {
        self.budget
    }
    pub fn cancelled(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }
    pub fn native_bound(&self) -> se_proc::native_ipc::IpcIoBound {
        se_proc::native_ipc::IpcIoBound {
            deadline: self.at,
            cancelled: Arc::clone(&self.cancelled),
        }
    }
}

#[cfg(feature = "listener")]
impl se_remote::broker::Budget for Deadline {
    fn remaining(&self) -> Result<Duration> {
        Deadline::remaining(self)
    }
    fn write_timeout(&self) -> Duration {
        WRITE_TIMEOUT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_options_clamps_to_call_timeout_while_long_poll_allows_310s()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let opts = ClientOptions {
            expected_generation: None,
            timeout: Duration::from_secs(310),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(Deadline::from_options(&opts)?.budget(), CALL_TIMEOUT);
        assert_eq!(
            Deadline::from_long_poll_options(&opts)?.budget(),
            LONG_POLL_TIMEOUT
        );

        let oversized = ClientOptions {
            expected_generation: None,
            timeout: Duration::from_secs(999),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(
            Deadline::from_long_poll_options(&oversized)?.budget(),
            LONG_POLL_TIMEOUT
        );

        let zero = ClientOptions {
            expected_generation: None,
            timeout: Duration::ZERO,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        assert!(Deadline::from_long_poll_options(&zero).is_err());
        let error = Deadline::from_launch_options(&zero)
            .err()
            .ok_or("zero launch timeout accepted")?;
        assert_eq!(error.code(), se_types::Code::UsageInvalidValue);
        assert_eq!(error.committed(), se_types::ErrorCommitted::No);
        assert_eq!(
            Deadline::from_launch_options(&oversized)?.budget(),
            CLIENT_LAUNCH_TIMEOUT
        );
        Ok(())
    }

    #[test]
    fn peer_proof_timeout_covers_cold_disk_and_respects_tighter_caller_bound()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            PEER_PROOF_TIMEOUT,
            se_proc::native_ipc::DEFAULT_PEER_PROOF_TIMEOUT
        );
        assert_eq!(PEER_PROOF_TIMEOUT, Duration::from_secs(20));
        assert_eq!(CLIENT_PEER_PROOF_TIMEOUT, Duration::from_secs(25));
        assert!(CLIENT_PEER_PROOF_TIMEOUT > PEER_PROOF_TIMEOUT);
        assert!(CLIENT_PEER_PROOF_TIMEOUT <= CALL_TIMEOUT);
        assert_eq!(HELLO_TIMEOUT, Duration::from_secs(5));
        let tight = ClientOptions {
            expected_generation: None,
            timeout: Duration::from_millis(250),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let budget = Deadline::from_options(&tight)?;
        let staged = budget.stage(PEER_PROOF_TIMEOUT)?;
        assert!(staged.budget() <= Duration::from_millis(250));
        Ok(())
    }
}
