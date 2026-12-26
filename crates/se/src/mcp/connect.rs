//! Retry discovery and initial transport only. Callers submit operations
//! outside this boundary, even when a reply might have been lost.
use se_host::client::lease::Deadline;
use se_types::{Detail, Result, SeError};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

fn transient(error: &SeError) -> bool {
    match error.body.detail() {
        Detail::IpcUnavailable(detail) => {
            // Pre-challenge peer refusals also use IpcUnavailable. Only a
            // transport failure or a changed peer warrants rediscovery.
            if let Some(native) = error
                .cause
                .as_deref()
                .and_then(|cause| cause.downcast_ref::<se_proc::native_ipc::IpcNativeError>())
            {
                use se_proc::native_ipc::IpcNativeErrorCode;
                return !matches!(
                    native.code,
                    IpcNativeErrorCode::UnsafeEndpoint | IpcNativeErrorCode::Unsupported
                ) && native.source.kind() != std::io::ErrorKind::PermissionDenied;
            }
            detail.endpoint != "protected local endpoint"
                || matches!(error.body.retry(), se_types::Retry::AfterReread)
        }
        Detail::RuntimeHandoverInProgress(_) => true,
        Detail::SourceUnreadable(detail) => {
            detail.subject == "store SourceChanged"
                || error
                    .cause
                    .as_deref()
                    .and_then(|cause| cause.downcast_ref::<se_proc::StateFileError>())
                    .is_some_and(|cause| cause.code == se_proc::StateFileErrorCode::SourceChanged)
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

pub(super) fn initial<T>(mut open: impl FnMut(&Deadline) -> Result<T>) -> Result<T> {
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
    fn reset_reopens_but_unknown_agent_stops_at_once() -> Result<()> {
        let mut attempts = 0;
        session(|limit| {
            assert_eq!(limit.is_none(), attempts == 0);
            attempts += 1;
            if attempts == 1 {
                return Err(SeError::new(Detail::IpcUnavailable(
                    details::IpcUnavailable {
                        endpoint: "verified local IPC channel".into(),
                        reason: "connection reset".into(),
                    },
                )));
            }
            Ok(())
        })?;
        assert_eq!(attempts, 2);
        let refused: Result<()> = initial(|_| {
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
