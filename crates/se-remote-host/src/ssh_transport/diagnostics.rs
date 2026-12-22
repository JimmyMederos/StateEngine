//! Bounded local SSH diagnostics become actionable transport refusals.
use super::unavailable;
use se_types::{Detail, Result, SeError, details};
use std::time::Duration;
use tokio::{io::AsyncReadExt, sync::watch, task::JoinHandle};

const UNREACHABLE_MARKERS: [(&str, &str); 6] = [
    ("connection timed out", "connection timed out"),
    ("operation timed out", "connection timed out"),
    ("no route to host", "no route to host"),
    ("host is down", "host is down"),
    ("network is unreachable", "network is unreachable"),
    ("connection refused", "connection refused"),
];

/// Classify standard OpenSSH unreachable/powered-off transport messages into
/// a fixed static summary so callers never echo unstructured stderr.
pub(crate) fn unreachable_reason(stderr: &str) -> Option<&'static str> {
    let lower = stderr.to_ascii_lowercase();
    UNREACHABLE_MARKERS
        .into_iter()
        .find_map(|(needle, label)| lower.contains(needle).then_some(label))
}

fn hostname_resolution_error(destination: &str) -> SeError {
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: format!("SSH destination {destination}"),
        reason: format!("SSH could not resolve the host name for {destination}"),
        next_step: "Check the host name or define the destination alias in your SSH configuration, then retry.".into(),
    }))
}

fn unreachable_error(destination: &str, cause: &str) -> SeError {
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: format!("SSH destination {destination}"),
        reason: format!("the remote machine may be off or unreachable (SSH reported: {cause})"),
        next_step: format!(
            "Check that the remote machine is powered on and reachable on the network, then verify the SSH destination with `ssh {destination} true` (host, login, key or SSH service) before retrying."
        ),
    }))
}

fn forwarding_error(port: u16) -> SeError {
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: "SSH local TCP forwarding".into(),
        reason: "The SSH server refused the forwarded connection: administratively prohibited."
            .into(),
        next_step: format!(
            "Ask the SSH server owner to allow local forwarding (AllowTcpForwarding local and DisableForwarding no), remove no-port-forwarding or enable port-forwarding on a restricted authorized key, and let PermitOpen/permitopen allow 127.0.0.1:{port}; then retry se remote add."
        ),
    }))
}

pub(super) async fn read_errors(
    destination: &str,
    reader: impl tokio::io::AsyncRead + Unpin,
) -> Result<String> {
    let mut reader = reader.take(4097);
    let mut bytes = Vec::new();
    loop {
        let count = reader
            .read_buf(&mut bytes)
            .await
            .map_err(|_| unavailable("SSH output could not be read"))?;
        if bytes.len() > 4096 {
            return Err(unavailable(
                "SSH output exceeded its bounded bootstrap response",
            ));
        }
        // A terminal local SSH diagnostic is already a refusal. Do not wait
        // for pipe EOF or try a different remote operating system afterward.
        if bytes
            .split(|byte| *byte == b'\n')
            .any(|line| line.starts_with(b"ssh: Could not resolve hostname "))
        {
            return Err(hostname_resolution_error(destination));
        }
        if count == 0 {
            return Ok(sanitized_stderr_tail(&bytes));
        }
    }
}

/// PowerShell can append a CLIXML document after the real SSH diagnostic.
/// Remove only its serialized progress objects before selecting a tail.
fn without_clixml_progress(stderr: &str) -> std::borrow::Cow<'_, str> {
    const HEADER: &str = "#< CLIXML";
    const ROOT: &str =
        r#"<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">"#;
    const END: &str = "</Objs>";
    const PROGRESS: &str = r#"<Obj S="progress" "#;

    if !stderr.contains(HEADER) {
        return stderr.into();
    }
    let mut filtered = String::new();
    let mut rest = stderr;
    while let Some((before, after)) = rest.split_once(HEADER) {
        filtered.push_str(before);
        rest = after;
        let Some((records, tail)) = after
            .trim_start_matches(|ch: char| ch.is_ascii_whitespace())
            .strip_prefix(ROOT)
            .and_then(|body| body.split_once(END))
        else {
            filtered.push_str(HEADER);
            continue;
        };
        let mut remaining = records;
        let mut retained = String::new();
        while let Some((other, progress)) = remaining.split_once(PROGRESS) {
            retained.push_str(other);
            remaining = progress;
            // Progress records serialize an integer source and a PR value.
            // Leave unfamiliar or incomplete data in the diagnostic.
            let Some((record, next)) = progress.split_once("</Obj>") else {
                retained.push_str(PROGRESS);
                break;
            };
            if record.contains(r#"<PR N="Record">"#)
                && record.ends_with("</PR></MS>")
                && !record.contains("<Obj")
                && !record.contains(r#" S=""#)
            {
                remaining = next;
            } else {
                retained.push_str(PROGRESS);
            }
        }
        retained.push_str(remaining);
        if retained == records {
            filtered.push_str(HEADER);
            filtered.push_str(&after[..after.len() - tail.len()]);
        } else if !retained.trim().is_empty() {
            filtered.push_str(HEADER);
            filtered.push('\n');
            filtered.push_str(ROOT);
            filtered.push_str(&retained);
            filtered.push_str(END);
        }
        rest = tail;
    }
    filtered.push_str(rest);
    filtered.into()
}

/// Bounded, sanitized view of the local SSH client's stderr for a refusal:
/// the last non-empty line, printable ASCII only, length-capped. It is the
/// client's own verdict ("Permission denied (publickey).", "Connection
/// refused"), never a product claim; everything else in stderr is discarded.
pub(super) fn sanitized_stderr_tail(bytes: &[u8]) -> String {
    const MAX: usize = 160;
    let stderr = String::from_utf8_lossy(bytes);
    let stderr = without_clixml_progress(&stderr);
    for line in stderr.as_bytes().split(|byte| *byte == b'\n').rev() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let cleaned: String = line
            .iter()
            .filter(|byte| **byte == b' ' || byte.is_ascii_graphic())
            .map(|byte| *byte as char)
            .collect();
        let cleaned = cleaned.trim().to_string();
        if cleaned.is_empty() {
            continue;
        }
        // An overlong line keeps its end: the client states the verdict last.
        if cleaned.len() <= MAX {
            return cleaned;
        }
        return cleaned[cleaned.len() - MAX..].to_string();
    }
    String::new()
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum TransportDiagnostic {
    #[default]
    None,
    ForwardingRefused,
    HostnameUnresolved,
    Unreachable(&'static str),
}

#[derive(Clone, Copy, Default)]
struct Observation {
    diagnostic: TransportDiagnostic,
    ended: bool,
}

fn classify_overlap(overlap: &[u8], current: TransportDiagnostic) -> TransportDiagnostic {
    if overlap
        .windows(b"administratively prohibited".len())
        .any(|value| value == b"administratively prohibited")
    {
        return TransportDiagnostic::ForwardingRefused;
    }
    if current == TransportDiagnostic::ForwardingRefused {
        return current;
    }
    if overlap
        .windows(b"ssh: Could not resolve hostname ".len())
        .any(|value| value == b"ssh: Could not resolve hostname ")
    {
        return TransportDiagnostic::HostnameUnresolved;
    }
    if current == TransportDiagnostic::HostnameUnresolved {
        return current;
    }
    if let Some(cause) = unreachable_reason(&String::from_utf8_lossy(overlap)) {
        return TransportDiagnostic::Unreachable(cause);
    }
    current
}

pub struct Diagnostics {
    observation: watch::Receiver<Observation>,
    task: Option<JoinHandle<std::io::Result<()>>>,
}

impl Diagnostics {
    pub fn start(mut stderr: impl tokio::io::AsyncRead + Unpin + Send + 'static) -> Self {
        let (sender, observation) = watch::channel(Observation::default());
        let task = tokio::spawn(async move {
            // Preserve only a short overlap for a refusal split across reads.
            // Arbitrarily long or unterminated stderr cannot fill a pipe or
            // allocate unbounded memory, and private text never enters errors.
            let mut overlap = Vec::new();
            let mut block = [0; 1024];
            let mut seen = Observation::default();
            loop {
                let read = stderr.read(&mut block).await;
                let count = match read {
                    Ok(0) | Err(_) => {
                        seen.ended = true;
                        sender.send_replace(seen);
                        return read.map(|_| ());
                    }
                    Ok(count) => count,
                };
                overlap.extend_from_slice(&block[..count]);
                let classified = classify_overlap(&overlap, seen.diagnostic);
                if classified != seen.diagnostic {
                    seen.diagnostic = classified;
                    sender.send_replace(seen);
                }
                let discard = overlap.len().saturating_sub(96);
                overlap.drain(..discard);
            }
        });
        Self {
            observation,
            task: Some(task),
        }
    }

    async fn wait_for_diagnostic(&mut self, forwarding_only: bool) -> TransportDiagnostic {
        // SSH writes its refusal before closing the forwarded socket or exiting.
        // Allow its reader to catch up only on a failed transport, never on the happy path.
        let wait = async {
            loop {
                let seen = *self.observation.borrow_and_update();
                let ready = if forwarding_only {
                    seen.diagnostic == TransportDiagnostic::ForwardingRefused || seen.ended
                } else {
                    seen.diagnostic != TransportDiagnostic::None || seen.ended
                };
                if ready {
                    return seen.diagnostic;
                }
                if self.observation.changed().await.is_err() {
                    return seen.diagnostic;
                }
            }
        };
        tokio::time::timeout(Duration::from_millis(100), wait)
            .await
            .unwrap_or_else(|_| self.observation.borrow().diagnostic)
    }

    pub async fn forwarding_refusal(&mut self, port: u16) -> Option<SeError> {
        if self.wait_for_diagnostic(true).await == TransportDiagnostic::ForwardingRefused {
            Some(forwarding_error(port))
        } else {
            None
        }
    }

    pub async fn exit_refusal(&mut self, destination: &str, port: u16) -> Option<SeError> {
        match self.wait_for_diagnostic(false).await {
            TransportDiagnostic::ForwardingRefused => Some(forwarding_error(port)),
            TransportDiagnostic::HostnameUnresolved => Some(hostname_resolution_error(destination)),
            TransportDiagnostic::Unreachable(cause) => Some(unreachable_error(destination, cause)),
            TransportDiagnostic::None => None,
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        if let Some(task) = &mut self.task {
            // Keep the handle in self while awaiting: cancellation must leave
            // Drop able to abort the reader rather than detach it.
            let result = match tokio::time::timeout(Duration::from_secs(1), &mut *task).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(_)) => Err(unavailable("owned SSH diagnostic reader failed to join")),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    Ok(())
                }
            };
            self.task = None;
            return result;
        }
        Ok(())
    }
}

impl Drop for Diagnostics {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Diagnostics, read_errors, sanitized_stderr_tail, unreachable_reason};
    use se_types::Detail;

    #[test]
    fn tail_is_the_last_non_empty_line() {
        let bytes = b"Warning: Permanently added '127.0.0.1' (ED25519) to the list of known hosts.\nuser@host: Permission denied (publickey).\n";
        assert_eq!(
            sanitized_stderr_tail(bytes),
            "user@host: Permission denied (publickey)."
        );
    }

    #[test]
    fn tail_strips_carriage_returns() {
        let bytes = b"line one\r\nuser@host: Permission denied (publickey).\r\n";
        assert_eq!(
            sanitized_stderr_tail(bytes),
            "user@host: Permission denied (publickey)."
        );
    }

    #[test]
    fn tail_keeps_only_printable_ascii() {
        let bytes = b"ssh: connect to host \xc3\xa9xample port 22: Connection refused";
        let tail = sanitized_stderr_tail(bytes);
        assert!(
            tail.bytes()
                .all(|byte| byte == b' ' || (0x21..=0x7e).contains(&byte)),
            "{tail:?}"
        );
        assert!(tail.contains("Connection refused"), "{tail:?}");
    }

    #[test]
    fn tail_keeps_the_end_of_an_overlong_line() {
        let line = "a".repeat(300);
        let bytes = format!("prefix\n{line}").into_bytes();
        let tail = sanitized_stderr_tail(&bytes);
        assert_eq!(tail.len(), 160);
        assert!(tail.chars().all(|character| character == 'a'));
    }

    #[test]
    fn tail_is_empty_without_readable_lines() {
        assert_eq!(sanitized_stderr_tail(b""), "");
        assert_eq!(sanitized_stderr_tail(b"\n\r\n"), "");
        assert_eq!(sanitized_stderr_tail(b"\xff\xfe"), "");
    }

    #[test]
    fn unreachable_reason_matches_offline_and_network_stderr_tails() {
        for (line, expected) in [
            (
                "ssh: connect to host box.local port 22: Connection timed out",
                Some("connection timed out"),
            ),
            (
                "ssh: connect to host box.local port 22: Operation timed out",
                Some("connection timed out"),
            ),
            (
                "ssh: connect to host box.local port 22: No route to host",
                Some("no route to host"),
            ),
            (
                "ssh: connect to host box.local port 22: Host is down",
                Some("host is down"),
            ),
            (
                "ssh: connect to host box.local port 22: Network is unreachable",
                Some("network is unreachable"),
            ),
            (
                "ssh: connect to host box.local port 22: Connection refused",
                Some("connection refused"),
            ),
            ("user@host: Permission denied (publickey).", None),
        ] {
            assert_eq!(unreachable_reason(line), expected, "{line}");
        }
    }

    #[tokio::test]
    async fn read_errors_returns_the_sanitized_tail() {
        let bytes = b"user@host: Permission denied (publickey).\n";
        let tail = match read_errors("dest", tokio::io::BufReader::new(&bytes[..])).await {
            Ok(tail) => tail,
            Err(error) => panic!("read_errors refused: {error:?}"),
        };
        assert_eq!(tail, "user@host: Permission denied (publickey).");
    }

    #[tokio::test]
    async fn read_errors_still_refuses_hostname_diagnostics() {
        let bytes =
            b"ssh: Could not resolve hostname pairdest: Temporary failure in name resolution\n";
        let error = match read_errors("pairdest", tokio::io::BufReader::new(&bytes[..])).await {
            Ok(_) => panic!("read_errors accepted a hostname refusal"),
            Err(error) => error,
        };
        match error.body.detail() {
            Detail::ListenerUnavailable(detail) => {
                assert!(
                    detail
                        .reason
                        .contains("could not resolve the host name for pairdest"),
                    "{}",
                    detail.reason
                );
            }
            other => panic!("expected listener-unavailable, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn exit_refusal_names_unreachable_host_and_keeps_forwarding_and_hostname_diagnostics()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut unreachable = Diagnostics::start(std::io::Cursor::new(
            b"ssh: connect to host sleeper port 22: Connection timed out\n".to_vec(),
        ));
        let error = unreachable
            .exit_refusal("sleeper", 2345)
            .await
            .ok_or("expected unreachable refusal")?;
        match error.body.detail() {
            Detail::ListenerUnavailable(detail) => {
                assert!(
                    detail.reason.contains("off or unreachable"),
                    "{}",
                    detail.reason
                );
                assert!(
                    detail.reason.contains("connection timed out"),
                    "{}",
                    detail.reason
                );
                assert!(
                    detail.next_step.contains("powered on and reachable"),
                    "{}",
                    detail.next_step
                );
            }
            other => return Err(format!("expected listener-unavailable, got {other:?}").into()),
        }
        unreachable.close().await?;

        let mut unresolved = Diagnostics::start(std::io::Cursor::new(
            b"ssh: Could not resolve hostname ghost: Name or service not known\n".to_vec(),
        ));
        let error = unresolved
            .exit_refusal("ghost", 2345)
            .await
            .ok_or("expected hostname refusal")?;
        match error.body.detail() {
            Detail::ListenerUnavailable(detail) => {
                assert!(
                    detail
                        .reason
                        .contains("could not resolve the host name for ghost"),
                    "{}",
                    detail.reason
                );
            }
            other => return Err(format!("expected listener-unavailable, got {other:?}").into()),
        }
        unresolved.close().await?;

        let mut forbidden = Diagnostics::start(std::io::Cursor::new(
            b"channel 2: open failed: administratively prohibited: open failed\n".to_vec(),
        ));
        let error = forbidden
            .exit_refusal("locked", 2345)
            .await
            .ok_or("expected forwarding refusal")?;
        match error.body.detail() {
            Detail::ListenerUnavailable(detail) => {
                assert!(
                    detail.reason.contains("administratively prohibited"),
                    "{}",
                    detail.reason
                );
            }
            other => return Err(format!("expected listener-unavailable, got {other:?}").into()),
        }
        forbidden.close().await?;
        Ok(())
    }
}
