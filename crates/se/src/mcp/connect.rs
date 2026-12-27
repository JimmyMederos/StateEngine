//! Retry discovery and initial transport only. Callers submit operations
//! outside this boundary, even when a reply might have been lost.
use se_host::client::lease::Deadline;
use se_types::{Detail, Result, SeError};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

pub(super) fn transient(error: &SeError) -> bool {
    match error.body.detail() {
        Detail::IpcUnavailable(_) => {
            use se_proc::native_ipc::{IpcNativeError, IpcNativeErrorCode};
            // A decoded peer refusal has no local transport cause. Only
            // reconnect when the peer explicitly asked us to rediscover.
            let Some(cause) = error.cause.as_deref() else {
                return matches!(error.body.retry(), se_types::Retry::AfterReread);
            };
            if let Some(native) = cause.downcast_ref::<IpcNativeError>() {
                return !matches!(
                    native.code,
                    IpcNativeErrorCode::UnsafeEndpoint
                        | IpcNativeErrorCode::Unsupported
                        | IpcNativeErrorCode::Cancelled
                ) && native.source.kind() != std::io::ErrorKind::PermissionDenied;
            }
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() != std::io::ErrorKind::PermissionDenied)
        }
        Detail::RuntimeHandoverInProgress(_) | Detail::StoreBusy(_) => true,
        Detail::SourceUnreadable(_) => {
            matches!(error.body.retry(), se_types::Retry::AfterReread)
                || error.cause.as_deref().is_some_and(|cause| {
                    cause
                        .downcast_ref::<se_store::StoreError>()
                        .is_some_and(|e| e.code == se_store::StoreErrorCode::SourceChanged)
                        || cause
                            .downcast_ref::<se_proc::StateFileError>()
                            .is_some_and(|e| e.code == se_proc::StateFileErrorCode::SourceChanged)
                })
        }
        Detail::StateConflict(detail) => {
            (detail.subject == "runtime lease"
                && detail.reason == "Another writer holds the runtime lease")
                || (std::path::Path::new(&detail.subject).ends_with("runtime.lock")
                    && detail.reason
                        == "a host or writer holds the lease but no endpoint is published")
        }
        _ => false,
    }
}

/// Preserve the original cold proof and autostart clock on the first
/// session connection. Only retry within five seconds of that first attempt.
pub(super) fn session<T>(mut open: impl FnMut(Option<&Deadline>) -> Result<T>) -> Result<T> {
    let mut first = true;
    initial(|deadline| {
        let limit = if std::mem::take(&mut first) {
            None
        } else {
            Some(deadline)
        };
        open(limit)
    })
}

/// Discovery, native proof and ClaimOpen share a single attempt clock.
pub(super) fn claim_deadline(limit: Option<&Deadline>) -> Result<Deadline> {
    match limit {
        Some(limit) => Ok(limit.clone()),
        None => Deadline::from_options(&crate::route::execute::options()),
    }
}

fn initial<T>(mut open: impl FnMut(&Deadline) -> Result<T>) -> Result<T> {
    let deadline = Deadline::new(Duration::from_secs(5), Arc::new(AtomicBool::new(false)))?;
    let mut pause = Duration::from_millis(50);
    loop {
        match open(&deadline) {
            Err(error) if transient(&error) => {
                if !deadline.remaining().is_ok_and(|left| left > pause) {
                    return Err(error);
                }
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(250));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_types::details;

    #[test]
    fn a_cold_claim_can_outlast_the_retry_window() -> Result<()> {
        session(|limit| {
            let proof = claim_deadline(limit)?;
            assert_eq!(proof.budget(), Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(5_010));
            proof.remaining()?;
            Ok(())
        })
    }

    #[test]
    fn claim_capacity_retries_but_cancellation_and_peer_denials_do_not() -> Result<()> {
        use se_proc::native_ipc::{IpcNativeError, IpcNativeErrorCode};
        let mut attempts = 0;
        session(|limit| {
            attempts += 1;
            let bound = claim_deadline(limit)?;
            if attempts == 1 {
                return Err(SeError::new(Detail::StoreBusy(details::StoreBusy {
                    waited_ms: 0,
                    reason: "capacity".into(),
                    next_step: "retry".into(),
                    replay: None,
                })));
            }
            assert!(bound.remaining()? < Duration::from_secs(5));
            Ok(())
        })?;
        assert_eq!(attempts, 2);
        for code in [
            IpcNativeErrorCode::Cancelled,
            IpcNativeErrorCode::UnsafeEndpoint,
        ] {
            let mut attempts = 0;
            let refused: Result<()> = session(|_| {
                attempts += 1;
                Err(
                    SeError::new(Detail::IpcUnavailable(details::IpcUnavailable {
                        endpoint: "fixture".into(),
                        reason: "peer".into(),
                    }))
                    .with_cause(IpcNativeError {
                        code,
                        operation: "fixture",
                        source: std::io::ErrorKind::Interrupted.into(),
                    }),
                )
            });
            assert!(refused.is_err());
            assert_eq!(attempts, 1);
        }
        Ok(())
    }

    #[test]
    fn reset_reopens_but_unknown_agent_stops_at_once() -> Result<()> {
        let mut attempts = 0;
        session(|limit| {
            assert_eq!(limit.is_none(), attempts == 0);
            attempts += 1;
            if attempts == 1 {
                return Err(
                    SeError::new(Detail::IpcUnavailable(details::IpcUnavailable {
                        endpoint: "verified local IPC channel".into(),
                        reason: "connection reset".into(),
                    }))
                    .with_cause(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
                );
            }
            Ok(())
        })?;
        assert_eq!(attempts, 2);
        let refused: Result<()> = session(|_| {
            attempts += 1;
            Err(SeError::new(Detail::AgentUnknown(details::AgentUnknown {
                selector: "missing".into(),
                suggestion: None,
            })))
        });
        assert!(matches!(refused, Err(error) if error.code() == se_types::Code::AgentUnknown));
        assert_eq!(attempts, 3);
        Ok(())
    }
}
