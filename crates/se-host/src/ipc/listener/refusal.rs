//! Preserve native peer proof until a refused client consumes its reply.
use super::*;

/// After native proof, decoding and negotiation errors contain only fixed
/// diagnostics. Never echo the received frame or presented credentials.
pub(super) async fn hello_error(stream: &NativeStream, error: &SeError, deadline: &Deadline) {
    if let Err(failure) = write_hello_error(stream, error, deadline).await {
        diagnostic!(
            "IPC hello refusal could not be delivered: {}",
            failure.code().as_str()
        );
    }
}

async fn write_hello_error(
    stream: &NativeStream,
    error: &SeError,
    deadline: &Deadline,
) -> Result<()> {
    let envelope = se_types::ErrorEnvelope::new(
        error
            .body
            .clone()
            .with_committed(se_types::ErrorCommitted::No),
        &se_types::RenderCx::default(),
    )?;
    send_refusal(stream, &auth::encode_hello_refusal(&envelope)?, deadline).await
}

pub(super) async fn send_refusal(
    stream: &NativeStream,
    frame: &wire::WireBytes,
    deadline: &Deadline,
) -> Result<()> {
    send(stream, frame, deadline).await?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsFd;
        // Half-close only: LOCAL_PEERPID needs the server socket to remain open.
        let socket = std::os::unix::net::UnixStream::from(
            stream
                .as_fd()
                .try_clone_to_owned()
                .map_err(|error| wire::io_failure("retain refused IPC socket", error))?,
        );
        match socket.shutdown(std::net::Shutdown::Write) {
            Ok(()) => (),
            // The client may consume the refusal and close before half-close.
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => return Ok(()),
            Err(error) => return Err(wire::io_failure("finish IPC refusal write", error)),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let until = tokio::time::Instant::from_std(deadline.at())
            .min(tokio::time::Instant::now() + std::time::Duration::from_secs(1));
        let _ = tokio::time::timeout_at(until, async {
            let mut bytes = [0; 1024];
            loop {
                if stream.readable().await.is_err() {
                    break;
                }
                match stream.try_read(&mut bytes) {
                    Ok(0) => break,
                    Err(error)
                        if !matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        break;
                    }
                    _ => tokio::task::yield_now().await,
                }
            }
        })
        .await;
    }
    // Linux SO_PEERCRED and the named-pipe server PID survive ordinary peer
    // close. The pipe reactor also completes pending writes before handle close.
    Ok(())
}

fn unavailable(reason: &str) -> SeError {
    SeError::new(se_types::Detail::IpcUnavailable(
        se_types::details::IpcUnavailable {
            endpoint: "protected local endpoint".into(),
            reason: reason.into(),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

/// Project a host-side pre-challenge failure into a fixed allowlist of
/// peer-safe refusal bodies so unauthenticated peers never see raw host
/// diagnostics, paths, or internal error strings.
fn peer_safe_prechallenge_error(error: &SeError) -> SeError {
    use se_proc::native_ipc::{IpcNativeError, IpcNativeErrorCode};
    use std::error::Error as _;

    const GENERIC_PEER_REASON: &str = "native peer verification failed before challenge; reconnect from a supported local client running as the same user account";
    let cancelled = || {
        SeError::new(se_types::Detail::Cancelled(se_types::details::Cancelled {
            op: "local IPC handshake".into(),
        }))
        .with_committed(se_types::ErrorCommitted::No)
    };

    if let Some(native) = error
        .source()
        .and_then(|src| src.downcast_ref::<IpcNativeError>())
    {
        const WIN_ACCESS_DENIED: i32 = 5;
        const NT_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
        let win_denied = cfg!(windows)
            && (native.source.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(
                    native.source.raw_os_error(),
                    Some(WIN_ACCESS_DENIED | NT_ACCESS_DENIED)
                ));
        return match native.code {
            IpcNativeErrorCode::Unreadable if win_denied => unavailable(
                "peer process inspection was denied by the OS; match the runtime's Windows account and privilege level (for example, use a non-elevated session when the runtime was started as a standard user) and retry",
            ),
            IpcNativeErrorCode::UnsafeEndpoint => unavailable(
                "peer does not match the runtime's native OS account; connect from the same user account and session as the runtime",
            ),
            IpcNativeErrorCode::PeerChanged => {
                let mut err = unavailable(
                    "peer process identity changed during handshake verification; reconnect and retry the original request key",
                );
                err.body = err.body.with_retry(se_types::Retry::AfterReread);
                err
            }
            IpcNativeErrorCode::TimedOut => unavailable(
                "native peer verification timed out before challenge; reconnect and retry",
            ),
            IpcNativeErrorCode::Cancelled => cancelled(),
            IpcNativeErrorCode::AlreadyExists
            | IpcNativeErrorCode::Unreadable
            | IpcNativeErrorCode::Unsupported => unavailable(GENERIC_PEER_REASON),
        };
    }

    match error.body.detail() {
        se_types::Detail::Cancelled(_) => cancelled(),
        se_types::Detail::DeadlineExceeded(d) => SeError::new(se_types::Detail::DeadlineExceeded(
            se_types::details::DeadlineExceeded {
                op: "local IPC handshake".into(),
                deadline_ms: d.deadline_ms,
            },
        )),
        se_types::Detail::StoreBusy(_) => {
            capacity_error("IPC pre-authentication capacity is occupied")
        }
        _ => unavailable(GENERIC_PEER_REASON),
    }
}

/// Best-effort typed `HelloRefusal` before challenge send so clients see an
/// actionable, redacted error instead of a silent 0-byte EOF when peer
/// verification fails. Delivery is best-effort if the peer disconnected or the
/// handshake deadline already expired.
pub(super) async fn send_prechallenge_refusal(
    stream: &NativeStream,
    error: &SeError,
    deadline: &Deadline,
) {
    let public = peer_safe_prechallenge_error(error);
    let frame = se_types::ErrorEnvelope::new(public.body, &se_types::RenderCx::default())
        .ok()
        .and_then(|envelope| auth::encode_hello_refusal(&envelope).ok());
    if let Some(frame) = frame {
        let _ = send_refusal(stream, &frame, deadline).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use se_proc::native_ipc::{IpcNativeError, IpcNativeErrorCode};
    use se_types::Detail::IpcUnavailable;

    #[cfg(unix)]
    fn dummy_endpoint() -> Result<EndpointRecord> {
        use se_types::{BootId, Generation, HostEpoch, HostGeneration, MachineId, NativePath};
        let path = |b: &[u8]| NativePath::from_encoded(se_types::PathEncoding::UnixBytes(b.into()));
        let owner = se_types::ProcessInstance::from_observation(se_types::ProcessFields {
            machine: MachineId::new("machine-test")?,
            boot: BootId::new("boot-test")?,
            pid: std::num::NonZeroU32::new(1).ok_or_else(|| SeError::invalid("pid", "nonzero"))?,
            started: se_types::StartIdentity::Linux { start_ticks: 1 },
            executable: path(b"/usr/bin/se")?,
            argv_sha256: se_types::Sha256::from_bytes([1; 32]),
        })?;
        Ok(EndpointRecord {
            schema: 1,
            address: crate::IpcEndpoint::UnixSocket(path(b"/tmp/se-test.sock")?),
            epoch: HostEpoch {
                owner,
                generation: HostGeneration::new(1)?,
            },
            generation: Generation::new(1)?,
            kind: crate::HostKind::Standalone,
            listener_port: None,
            api: se_types::API_VERSION,
            package_version: "0.1.3".into(),
            image_sha256: se_types::Sha256::from_bytes([7; 32]),
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prechallenge_refusal_decodes_instead_of_eof_on_unix() -> Result<()> {
        use crate::client::{ClientOptions, wire};
        use std::sync::{Arc, atomic::AtomicBool};
        let io_err = |e| wire::io_failure("unix test stream", e);
        let (server, mut client) = std::os::unix::net::UnixStream::pair().map_err(io_err)?;
        server.set_nonblocking(true).map_err(io_err)?;
        let server = tokio::net::UnixStream::from_std(server).map_err(io_err)?;
        let deadline = Deadline::from_options(&ClientOptions {
            expected_generation: None,
            timeout: std::time::Duration::from_secs(5),
            cancelled: Arc::new(AtomicBool::new(false)),
        })?;
        let peer_error = crate::client::lease::native_error(IpcNativeError {
            code: IpcNativeErrorCode::Unreadable,
            operation: "pin IPC peer process",
            source: std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "secret-internal-path: access denied",
            ),
        });
        let send_deadline = deadline.clone();
        let send_task = tokio::spawn(async move {
            send_prechallenge_refusal(&server, &peer_error, &send_deadline).await;
        });
        let endpoint = dummy_endpoint()?;
        let received = tokio::task::spawn_blocking(move || {
            let payload =
                wire::read_payload_bounded(&mut client, wire::MAX_ENDPOINT_BYTES, &deadline)?;
            auth::decode_challenge(payload.as_bytes(), &endpoint)
        })
        .await
        .map_err(|_| SeError::invalid("join", "client read"))?;
        let _ = send_task.await;
        let Err(err) = received else {
            return Err(SeError::invalid("prechallenge refusal", "typed refusal"));
        };
        assert!(matches!(err.body.detail(), IpcUnavailable(_)));
        assert_eq!(err.committed(), se_types::ErrorCommitted::No);
        let rendered = err.to_string();
        assert!(rendered.contains("native peer verification failed before challenge"));
        assert!(!rendered.contains("Windows"));
        assert!(!rendered.contains("secret-internal-path"));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn prechallenge_refusal_classifies_windows_access_denied() {
        for raw_code in [5_i32, 0xC000_0022_u32 as i32] {
            let err = crate::client::lease::native_error(IpcNativeError {
                code: IpcNativeErrorCode::Unreadable,
                operation: "secret-host-op",
                source: std::io::Error::from_raw_os_error(raw_code),
            });
            let public = peer_safe_prechallenge_error(&err);
            assert!(matches!(public.body.detail(), IpcUnavailable(_)));
            assert_eq!(public.committed(), se_types::ErrorCommitted::No);
            let rendered = public.to_string();
            assert!(rendered.contains("match the runtime's Windows account and privilege level"));
            assert!(!rendered.contains("secret-host-op"));
        }
    }
}
