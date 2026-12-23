//! Bounded OpenSSH stderr readers and streaming forward diagnostics.
use super::classify::{
    SshFailure, classify_ssh_line, failure_rank, forward_ssh_error, hostname_resolution_error,
};
use se_remote::channel::unavailable;
use se_types::{Detail, Result, SeError, details};
use std::time::Duration;
use tokio::{io::AsyncReadExt, sync::watch, task::JoinHandle};

pub(super) struct StderrSummary {
    pub tail: String,
    transport_failure: Option<SshFailure>,
}

impl StderrSummary {
    pub(super) fn failure_for(&self, exit_code: Option<i32>) -> Option<SshFailure> {
        if exit_code == Some(255) {
            self.transport_failure
        } else {
            None
        }
    }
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

fn observe_error_line(
    line: &[u8],
    saw_non_empty: &mut bool,
    best: &mut Option<SshFailure>,
) -> bool {
    if line.starts_with(b"ssh: Could not resolve hostname ") {
        return true;
    }
    let text = String::from_utf8_lossy(line);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    *saw_non_empty = true;
    if let Some(candidate) = classify_ssh_line(trimmed)
        && best.is_none_or(|current| failure_rank(candidate) > failure_rank(current))
    {
        *best = Some(candidate);
    }
    false
}

fn push_rolling_tail(tail: &mut Vec<u8>, chunk: &[u8], limit: usize) {
    if chunk.len() >= limit {
        tail.clear();
        tail.extend_from_slice(&chunk[chunk.len() - limit..]);
        return;
    }
    let overflow = tail.len().saturating_add(chunk.len()).saturating_sub(limit);
    if overflow > 0 {
        tail.drain(..overflow);
    }
    tail.extend_from_slice(chunk);
}

pub(super) async fn read_errors(
    destination: &str,
    mut reader: impl tokio::io::AsyncRead + Unpin,
) -> Result<StderrSummary> {
    const MAX_TAIL_BYTES: usize = 4096;
    const MAX_LINE_BYTES: usize = 512;
    let mut tail_bytes = Vec::new();
    let mut line = Vec::new();
    let mut best_failure = None;
    let mut saw_non_empty = false;
    let mut block = [0u8; 512];
    loop {
        let count = reader
            .read(&mut block)
            .await
            .map_err(|_| unavailable("SSH error diagnostics unreadable"))?;
        if count == 0 {
            if !line.is_empty() && observe_error_line(&line, &mut saw_non_empty, &mut best_failure)
            {
                return Err(hostname_resolution_error(destination));
            }
            let transport_failure =
                best_failure.or_else(|| (!saw_non_empty).then_some(SshFailure::Unreachable(None)));
            return Ok(StderrSummary {
                tail: sanitized_stderr_tail(&tail_bytes),
                transport_failure,
            });
        }
        let chunk = &block[..count];
        push_rolling_tail(&mut tail_bytes, chunk, MAX_TAIL_BYTES);
        for &byte in chunk {
            if byte == b'\n' {
                if observe_error_line(&line, &mut saw_non_empty, &mut best_failure) {
                    return Err(hostname_resolution_error(destination));
                }
                line.clear();
            } else if line.len() < MAX_LINE_BYTES {
                line.push(byte);
            }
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
    Ssh(SshFailure),
}

#[derive(Clone, Copy, Default)]
struct Observation {
    diagnostic: TransportDiagnostic,
    saw_non_empty: bool,
    ended: bool,
}

fn observe_line(line: &[u8], seen: &mut Observation) -> bool {
    let text = String::from_utf8_lossy(line);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut changed = !seen.saw_non_empty;
    seen.saw_non_empty = true;
    let candidate = if trimmed.contains("administratively prohibited") {
        Some(TransportDiagnostic::ForwardingRefused)
    } else {
        classify_ssh_line(trimmed).map(TransportDiagnostic::Ssh)
    };
    let next = match (seen.diagnostic, candidate) {
        (TransportDiagnostic::ForwardingRefused, _) => TransportDiagnostic::ForwardingRefused,
        (_, Some(TransportDiagnostic::ForwardingRefused)) => TransportDiagnostic::ForwardingRefused,
        (TransportDiagnostic::Ssh(current), Some(TransportDiagnostic::Ssh(found)))
            if failure_rank(found) > failure_rank(current) =>
        {
            TransportDiagnostic::Ssh(found)
        }
        (TransportDiagnostic::None, Some(found)) => found,
        (current, _) => current,
    };
    if next != seen.diagnostic {
        seen.diagnostic = next;
        changed = true;
    }
    changed
}

pub struct Diagnostics {
    observation: watch::Receiver<Observation>,
    task: Option<JoinHandle<std::io::Result<()>>>,
}

impl Diagnostics {
    pub fn start(mut stderr: impl tokio::io::AsyncRead + Unpin + Send + 'static) -> Self {
        const MAX_LINE_BYTES: usize = 512;
        let (sender, observation) = watch::channel(Observation::default());
        let task = tokio::spawn(async move {
            let mut block = [0u8; 512];
            let mut line = Vec::new();
            let mut seen = Observation::default();
            loop {
                let count = match stderr.read(&mut block).await {
                    Ok(0) => {
                        if !line.is_empty() {
                            observe_line(&line, &mut seen);
                            line.clear();
                        }
                        seen.ended = true;
                        sender.send_replace(seen);
                        return Ok(());
                    }
                    Err(error) => {
                        if !line.is_empty() {
                            observe_line(&line, &mut seen);
                            line.clear();
                        }
                        seen.ended = true;
                        sender.send_replace(seen);
                        return Err(error);
                    }
                    Ok(count) => count,
                };
                for &byte in &block[..count] {
                    if byte == b'\n' {
                        if observe_line(&line, &mut seen) {
                            sender.send_replace(seen);
                        }
                        line.clear();
                    } else if line.len() < MAX_LINE_BYTES {
                        line.push(byte);
                    }
                }
            }
        });
        Self {
            observation,
            task: Some(task),
        }
    }

    async fn wait_for_observation(&mut self) -> Observation {
        // SSH writes its refusal before closing the forwarded socket or exiting.
        // Allow its reader to catch up only on a failed transport, never on the happy path.
        let wait = async {
            loop {
                let seen = *self.observation.borrow_and_update();
                if seen.ended || seen.diagnostic == TransportDiagnostic::ForwardingRefused {
                    return seen;
                }
                if self.observation.changed().await.is_err() {
                    return seen;
                }
            }
        };
        tokio::time::timeout(Duration::from_millis(100), wait)
            .await
            .unwrap_or_else(|_| *self.observation.borrow())
    }

    pub async fn forwarding_refusal(&mut self, port: u16) -> Option<SeError> {
        if self.wait_for_observation().await.diagnostic == TransportDiagnostic::ForwardingRefused {
            Some(forwarding_error(port))
        } else {
            None
        }
    }

    pub async fn exit_refusal(
        &mut self,
        destination: &str,
        port: u16,
        exit_code: Option<i32>,
    ) -> Option<SeError> {
        let seen = self.wait_for_observation().await;
        match seen.diagnostic {
            TransportDiagnostic::ForwardingRefused => Some(forwarding_error(port)),
            TransportDiagnostic::Ssh(failure) if exit_code == Some(255) => {
                Some(forward_ssh_error(destination, failure))
            }
            TransportDiagnostic::None
                if exit_code == Some(255) && seen.ended && !seen.saw_non_empty =>
            {
                Some(forward_ssh_error(
                    destination,
                    SshFailure::Unreachable(None),
                ))
            }
            TransportDiagnostic::Ssh(_) | TransportDiagnostic::None => None,
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        // Keep the JoinHandle in `self.task` while awaiting so cancelling
        // `close()` and dropping `Diagnostics` still aborts the reader task.
        let Some(task) = self.task.as_mut() else {
            return Ok(());
        };
        let finished = match tokio::time::timeout(Duration::from_secs(1), &mut *task).await {
            Ok(result) => result,
            Err(_) => {
                task.abort();
                task.await
            }
        };
        self.task = None;
        match finished {
            Ok(Ok(())) => Ok(()),
            Err(error) if error.is_cancelled() => Ok(()),
            Ok(Err(_)) | Err(_) => Err(unavailable("SSH diagnostic reader failed")),
        }
    }
}

impl Drop for Diagnostics {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Diagnostics, SshFailure, read_errors, sanitized_stderr_tail};
    use se_types::Detail;

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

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

    #[tokio::test]
    async fn read_errors_returns_the_sanitized_tail_and_classifies_multiline_sftp() -> Check {
        let bytes = b"user@host: Permission denied (publickey).\n";
        let summary = read_errors("dest", tokio::io::BufReader::new(&bytes[..])).await?;
        assert_eq!(summary.tail, "user@host: Permission denied (publickey).");
        assert_eq!(
            summary.failure_for(Some(255)),
            Some(SshFailure::AuthenticationRefused)
        );
        assert_eq!(summary.failure_for(Some(1)), None);

        let sftp =
            b"ssh: connect to host 127.0.0.1 port 1: Connection refused\nConnection closed\n";
        let summary = read_errors("dest", tokio::io::BufReader::new(&sftp[..])).await?;
        assert_eq!(summary.tail, "Connection closed");
        assert_eq!(
            summary.failure_for(Some(255)),
            Some(SshFailure::ConnectionRefused)
        );
        Ok(())
    }

    #[tokio::test]
    async fn read_errors_drops_powershell_clixml_progress_before_taking_tail() -> Check {
        let bytes = concat!(
            "Permission denied (publickey).\n",
            "#< CLIXML\n",
            r#"<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">"#,
            r#"<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN>"#,
            r#"<MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Preparing modules for first use.</AV></PR></MS></Obj>"#,
            "</Objs>\n",
        );
        let summary = read_errors("dest", tokio::io::BufReader::new(bytes.as_bytes())).await?;
        assert_eq!(summary.tail, "Permission denied (publickey).");
        Ok(())
    }

    #[tokio::test]
    async fn read_errors_keeps_hostname_resolution_failures_explicit() {
        let bytes = b"ssh: Could not resolve hostname ghost: Name or service not known\n";
        let error = match read_errors("ghost", tokio::io::BufReader::new(&bytes[..])).await {
            Ok(tail) => panic!(
                "expected hostname resolution refusal, got tail {:?}",
                tail.tail
            ),
            Err(error) => error,
        };
        match error.body.detail() {
            Detail::ListenerUnavailable(detail) => {
                assert!(detail.reason.contains("ghost"), "{}", detail.reason);
                assert!(!detail.reason.contains("off"), "{}", detail.reason);
                assert!(
                    !detail.next_step.contains("powered on"),
                    "{}",
                    detail.next_step
                );
            }
            other => panic!("expected listener-unavailable, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn exit_refusal_distinguishes_all_ssh_failure_classes_and_non_255_exits() -> Check {
        for (stderr, exit_code, expect_reason, forbid_off) in [
            (
                "ssh: connect to host sleeper port 22: Connection timed out\n",
                Some(255),
                "powered off or unreachable",
                false,
            ),
            (
                "ssh: connect to host sleeper port 22: Connection refused\n",
                Some(255),
                "refused the SSH connection",
                true,
            ),
            (
                "banner exchange: Connection to 127.0.0.1 port 22: Connection refused\n",
                Some(255),
                "refused the SSH connection",
                true,
            ),
            (
                "user@sleeper: Permission denied (publickey).\n",
                Some(255),
                "SSH authentication was refused",
                true,
            ),
            (
                "Host key verification failed.\n",
                Some(255),
                "SSH host key verification failed",
                true,
            ),
            (
                "ssh: Could not resolve hostname ghost: Name or service not known\n",
                Some(255),
                "could not resolve the host name",
                true,
            ),
            (
                "channel 2: open failed: administratively prohibited: open failed\n",
                Some(255),
                "administratively prohibited",
                true,
            ),
            ("", Some(255), "powered off or unreachable", false),
        ] {
            let mut diag = Diagnostics::start(std::io::Cursor::new(stderr.as_bytes().to_vec()));
            let error = diag
                .exit_refusal("sleeper", 2345, exit_code)
                .await
                .ok_or_else(|| format!("expected refusal for {stderr:?}"))?;
            let Detail::ListenerUnavailable(detail) = error.body.detail() else {
                return Err(format!(
                    "expected listener-unavailable, got {:?}",
                    error.body.detail()
                )
                .into());
            };
            assert!(
                detail.reason.contains(expect_reason),
                "stderr={stderr:?} reason={}",
                detail.reason
            );
            if forbid_off {
                assert!(
                    !detail.reason.contains("off or unreachable"),
                    "stderr={stderr:?} reason={}",
                    detail.reason
                );
                assert!(
                    !detail.next_step.contains("powered on"),
                    "stderr={stderr:?} next_step={}",
                    detail.next_step
                );
            }
            diag.close().await?;
        }

        for (stderr, exit_code) in [
            (
                "se: cannot reach local host socket: Connection refused (os error 111)\n",
                Some(1),
            ),
            (
                "se: cannot reach local host socket: Connection refused (os error 111)\n",
                Some(255),
            ),
            ("bash: se: command not found\n", Some(127)),
            ("", Some(1)),
        ] {
            let mut diag = Diagnostics::start(std::io::Cursor::new(stderr.as_bytes().to_vec()));
            assert!(
                diag.exit_refusal("sleeper", 2345, exit_code)
                    .await
                    .is_none(),
                "expected None for exit={exit_code:?} stderr={stderr:?}"
            );
            diag.close().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn cancelling_close_still_aborts_reader_on_drop() -> Check {
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(64);
        let mut diag = Diagnostics::start(reader);
        // Cancel `close()` mid-await while the writer is still open.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), diag.close())
                .await
                .is_err()
        );
        drop(diag);

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match writer.write_all(b"probe\n").await {
                Err(_) => return Ok(()),
                Ok(()) if tokio::time::Instant::now() >= deadline => {
                    return Err("reader task stayed alive after cancelled close and drop".into());
                }
                Ok(()) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
            }
        }
    }

    #[tokio::test]
    async fn read_errors_classifies_and_reports_tail_after_long_banner() -> Check {
        let mut bytes = "Welcome banner line for authorized users only.\n"
            .repeat(120)
            .into_bytes();
        assert!(bytes.len() > 4096);
        bytes.extend_from_slice(b"user@host: Permission denied (publickey).\n");

        let summary = read_errors("dest", tokio::io::BufReader::new(&bytes[..])).await?;
        assert_eq!(summary.tail, "user@host: Permission denied (publickey).");
        assert_eq!(
            summary.failure_for(Some(255)),
            Some(SshFailure::AuthenticationRefused)
        );

        let mut unresolved = "Long banner padding line before resolution verdict.\n"
            .repeat(120)
            .into_bytes();
        assert!(unresolved.len() > 4096);
        unresolved.extend_from_slice(
            b"ssh: Could not resolve hostname ghost: Name or service not known\n",
        );
        let error = match read_errors("ghost", tokio::io::BufReader::new(&unresolved[..])).await {
            Ok(summary) => {
                return Err(format!("expected hostname refusal, got {:?}", summary.tail).into());
            }
            Err(error) => error,
        };
        let Detail::ListenerUnavailable(detail) = error.body.detail() else {
            return Err(format!(
                "expected ListenerUnavailable, got {:?}",
                error.body.detail()
            )
            .into());
        };
        assert!(detail.reason.contains("ghost"), "{}", detail.reason);
        Ok(())
    }
}
