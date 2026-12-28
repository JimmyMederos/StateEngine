//! Short-lived version probe only; owned provider launches still pass through
//! the native process arena and the coordinator's three durable barriers.
use super::incompatible;
use crate::harness::codex_input::provider_environment;
use crate::{CODEX_MINIMUM_VERSION, HarnessKind, ProviderVersion};
use se_types::{NativePath, Result, SeError};
use std::{
    future::{Future, poll_fn},
    path::Path,
    pin::pin,
    process::{ExitStatus, Stdio},
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{io::AsyncReadExt, process::Command};

/// Default total budget for standalone Codex version probes (two 15-second attempts).
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(30);
const MAX_ATTEMPT_BUDGET: Duration = Duration::from_secs(15);
const MAX_ATTEMPTS: usize = 2;
const MIN_RETRY_BUDGET: Duration = Duration::from_millis(250);
const MAX_REAP_HEADROOM: Duration = Duration::from_secs(2);
const OUTPUT_PER_STREAM: u64 = 8 * 1024;

enum AttemptError {
    TimedOut,
    Fatal(SeError),
}

async fn output(stream: impl tokio::io::AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stream
        .take(OUTPUT_PER_STREAM + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|e| se_core::scope::unreadable("Codex version output", &e.to_string()))?;
    if bytes.len() as u64 > OUTPUT_PER_STREAM {
        return Err(incompatible(
            "version probe exceeded its 16-KiB output bound",
            "Use a stock supported Codex executable.",
        ));
    }
    Ok(bytes)
}

/// Bound both pipes while the child is running: a full pipe cannot deadlock
/// the probe. Timeout/error kills only this direct child and awaits its exit
/// before any retry or refusal returns.
pub async fn probe(command: &Path, budget: Duration) -> Result<ProviderVersion> {
    probe_with_limits(command, budget, attempt_limit(budget)).await
}

// Standalone checks retain their two short attempts. Launch qualification
// can spend its larger budget on a cold image without losing the retry.
fn attempt_limit(budget: Duration) -> Duration {
    (budget / 2).clamp(MAX_ATTEMPT_BUDGET, DEFAULT_BUDGET)
}

async fn probe_with_limits(
    command: &Path,
    budget: Duration,
    max_attempt_budget: Duration,
) -> Result<ProviderVersion> {
    if !command.is_absolute() {
        return Err(incompatible(
            "probe executable is not absolute",
            "Resolve the configured executable before probing.",
        ));
    }
    let total_budget = budget.min(max_attempt_budget.saturating_mul(MAX_ATTEMPTS as u32));
    if total_budget.is_zero() || max_attempt_budget.is_zero() {
        return Err(incompatible(
            "probe deadline expired",
            "Retry with an unexpired launch deadline.",
        ));
    }
    let total_end = Instant::now() + total_budget;
    let mut attempts = 0usize;
    while attempts < MAX_ATTEMPTS {
        let remaining = total_end.saturating_duration_since(Instant::now());
        if attempts > 0 && remaining < MIN_RETRY_BUDGET {
            break;
        }
        let attempt_budget = remaining.min(max_attempt_budget);
        if attempt_budget.is_zero() {
            break;
        }
        attempts += 1;
        match probe_once(command, attempt_budget).await {
            Ok(version) => return Ok(version),
            Err(AttemptError::Fatal(error)) => return Err(error),
            Err(AttemptError::TimedOut) => {}
        }
    }
    Err(timeout_error(attempts))
}

fn timeout_error(attempts: usize) -> SeError {
    let reason = if attempts > 1 {
        "version probe timed out after retry; the machine or disk may be busy"
    } else {
        "version probe timed out; the machine or disk may be busy"
    };
    incompatible(
        reason,
        "Retry once the machine is less busy, or check that the configured Codex executable runs `codex --version` promptly.",
    )
}

fn attempt_deadlines(budget: Duration) -> (Instant, Instant) {
    let end = Instant::now() + budget;
    // Reserve part of this attempt's ceiling for killing and reaping, with
    // enough headroom for a stalled disk while staying within short budgets.
    let run_end = end - (budget / 5).min(MAX_REAP_HEADROOM);
    (end, run_end)
}

async fn probe_once(
    command: &Path,
    attempt_budget: Duration,
) -> std::result::Result<ProviderVersion, AttemptError> {
    let (end, run_end) = attempt_deadlines(attempt_budget);
    let mut child = crate::child_io::spawn(
        Command::from(se_proc::background_command(command))
            .arg("--version")
            .env_clear()
            .envs(
                provider_environment()
                    .into_iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case("SSH_AUTH_SOCK")),
            )
            .stdin(Stdio::null())
            .kill_on_drop(true),
        crate::child_io::Pipes {
            stdin: false,
            stdout: true,
            stderr: true,
        },
    )
    .await
    .map_err(|e| {
        AttemptError::Fatal(se_core::scope::unreadable(
            "Codex executable probe",
            &e.to_string(),
        ))
    })?;
    let measured = read_probe(&mut child, run_end, end).await?;
    parse_version(&measured, command).map_err(AttemptError::Fatal)
}

async fn reap_child(child: &mut crate::child_io::Child, end: Instant) -> Result<()> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }
    // start_kill is idempotent for this retained direct child; wait() below
    // proves exit and reaps it before any retry or refusal returns.
    if let Err(error) = child.start_kill()
        && !matches!(child.try_wait(), Ok(Some(_)))
    {
        return Err(incompatible(
            &format!("version probe child could not be terminated: {error}"),
            "Reconcile the exact probe child before retrying.",
        ));
    }
    match tokio::time::timeout_at(tokio::time::Instant::from_std(end), child.wait()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(incompatible(
            &format!("version probe failed and waiting on its child failed: {error}"),
            "Reconcile the exact probe child before retrying.",
        )),
        Err(_) => Err(incompatible(
            "version probe failed and its child exit is unproved before the probe deadline",
            "Reconcile the exact probe child before retrying.",
        )),
    }
}

async fn read_probe(
    child: &mut crate::child_io::Child,
    run_end: Instant,
    end: Instant,
) -> std::result::Result<(Vec<u8>, Vec<u8>, ExitStatus), AttemptError> {
    let stdout = child.stdout.take().ok_or_else(|| {
        AttemptError::Fatal(incompatible(
            "probe stdout is absent",
            "Retry the executable probe.",
        ))
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        AttemptError::Fatal(incompatible(
            "probe stderr is absent",
            "Retry the executable probe.",
        ))
    })?;
    let read = {
        let mut stdout = pin!(output(stdout));
        let mut stderr = pin!(output(stderr));
        let mut exit = pin!(child.wait());
        let mut out = None;
        let mut err = None;
        let mut status: Option<ExitStatus> = None;
        let together = poll_fn(|cx| {
            if out.is_none()
                && let Poll::Ready(value) = stdout.as_mut().poll(cx)
            {
                out = Some(value?);
            }
            if err.is_none()
                && let Poll::Ready(value) = stderr.as_mut().poll(cx)
            {
                err = Some(value?);
            }
            if status.is_none()
                && let Poll::Ready(value) = exit.as_mut().poll(cx)
            {
                status =
                    Some(value.map_err(|e| {
                        se_core::scope::unreadable("Codex probe exit", &e.to_string())
                    })?);
            }
            match (out.take(), err.take(), status.take()) {
                (Some(out), Some(err), Some(status)) => Poll::Ready(Ok((out, err, status))),
                (a, b, c) => {
                    out = a;
                    err = b;
                    status = c;
                    Poll::Pending
                }
            }
        });
        tokio::time::timeout_at(tokio::time::Instant::from_std(run_end), together).await
    };
    match read {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            reap_child(child, end).await.map_err(AttemptError::Fatal)?;
            Err(AttemptError::Fatal(error))
        }
        Err(_) => {
            reap_child(child, end).await.map_err(AttemptError::Fatal)?;
            Err(AttemptError::TimedOut)
        }
    }
}

fn parse_version(
    measured: &(Vec<u8>, Vec<u8>, ExitStatus),
    command: &Path,
) -> Result<ProviderVersion> {
    if !measured.2.success() {
        return Err(incompatible(
            "the version probe exited unsuccessfully",
            "Repair the configured Codex executable.",
        ));
    }
    let text = std::str::from_utf8(&measured.0).map_err(|_| {
        incompatible(
            "version output is not UTF-8",
            "Use a stock supported Codex executable.",
        )
    })?;
    let version = text.trim().strip_prefix("codex-cli ").ok_or_else(|| {
        incompatible(
            "version output does not identify codex-cli",
            "Use a stock supported Codex executable.",
        )
    })?;
    let parsed = crate::version::parse_semver(version).ok_or_else(|| {
        incompatible(
            "unrecognized Codex version",
            "Use a stable supported Codex release.",
        )
    })?;
    if !parsed.meets_minimum(CODEX_MINIMUM_VERSION) {
        return Err(incompatible(
            "Codex is below the required app-server version floor",
            "Install Codex 0.152.0 or newer.",
        ));
    }
    Ok(ProviderVersion {
        kind: HarnessKind::CodexAppServer,
        executable: NativePath::from_local(command.to_owned())?,
        version: version.into(),
        protocol: "app-server/stdio-json-lines".into(),
    })
}

#[cfg(test)]
mod common_tests {
    use super::{MAX_REAP_HEADROOM, attempt_deadlines, probe, timeout_error};
    use se_types::Detail;
    use std::{path::Path, time::Duration};

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn cold_launch_scales_both_probe_attempts_without_extending_standalone_checks() {
        for (total, limit) in [(30, 15), (50, 25), (60, 30), (90, 30)] {
            let attempt = super::attempt_limit(Duration::from_secs(total));
            assert_eq!(attempt, Duration::from_secs(limit));
            assert!(attempt * 2 <= Duration::from_secs(total));
        }
    }

    #[test]
    fn attempt_deadlines_scales_reap_headroom_up_to_cap() {
        let (full_end, full_run) = attempt_deadlines(Duration::from_secs(15));
        assert_eq!(
            full_end.saturating_duration_since(full_run),
            MAX_REAP_HEADROOM
        );

        let (short_end, short_run) = attempt_deadlines(Duration::from_millis(500));
        assert_eq!(
            short_end.saturating_duration_since(short_run),
            Duration::from_millis(100)
        );
    }

    #[test]
    fn timeout_error_reports_busy_machine_for_single_and_retried_probes() -> Check {
        for (attempts, expect_retry) in [(1, false), (2, true)] {
            let error = timeout_error(attempts);
            let Detail::ProviderIncompatible(detail) = error.body.detail() else {
                return Err(format!(
                    "expected ProviderIncompatible, got {:?}",
                    error.body.detail()
                )
                .into());
            };
            assert!(detail.reason.contains("timed out"), "{}", detail.reason);
            assert!(detail.reason.contains("busy"), "{}", detail.reason);
            assert_eq!(detail.reason.contains("after retry"), expect_retry);
            assert!(
                detail.next_step.contains("less busy"),
                "{}",
                detail.next_step
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn relative_command_and_zero_budget_refuse_promptly() -> Check {
        let rel = probe(Path::new("codex"), Duration::from_secs(1)).await;
        assert!(rel.is_err());
        let abs = std::env::current_exe()?;
        let zero = probe(&abs, Duration::ZERO).await;
        assert!(zero.is_err());
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{probe, probe_with_limits};
    use se_types::Detail;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, Instant},
    };

    type Check<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

    static NEXT_CASE: AtomicUsize = AtomicUsize::new(0);

    struct Fixture {
        dir: PathBuf,
        script: PathBuf,
        pids: PathBuf,
    }

    impl Fixture {
        fn new(body: &str) -> Check<Self> {
            let dir = std::env::temp_dir().join(format!(
                "se-codex-probe-test-{}-{}",
                std::process::id(),
                NEXT_CASE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir)?;
            let script = dir.join("fake-codex");
            let pids = dir.join("pids.txt");
            let marker = dir.join("first-attempt");
            let rendered = body
                .replace("__PIDS__", &pids.display().to_string())
                .replace("__MARKER__", &marker.display().to_string());
            fs::write(&script, format!("#!/bin/sh\n{rendered}\n"))?;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
            Ok(Self { dir, script, pids })
        }

        fn recorded_pids(&self) -> Check<Vec<String>> {
            let raw = fs::read_to_string(&self.pids)?;
            Ok(raw
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(ToOwned::to_owned)
                .collect())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_dir_all(&self.dir) {
                eprintln!("codex probe fixture cleanup failed: {error}");
            }
        }
    }

    fn assert_reaped(pid: &str) -> Check {
        let status = std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()?;
        assert!(
            !status.success(),
            "probe child pid {pid} should have been terminated and reaped"
        );
        Ok(())
    }

    fn incompatible_detail(
        error: &se_types::SeError,
    ) -> Check<&se_types::details::ProviderIncompatible> {
        match error.body.detail() {
            Detail::ProviderIncompatible(detail) => Ok(detail),
            other => Err(format!("expected ProviderIncompatible, got {other:?}").into()),
        }
    }

    fn assert_busy_timeout(error: &se_types::SeError) -> Check {
        let detail = incompatible_detail(error)?;
        assert!(detail.reason.contains("timed out"), "{}", detail.reason);
        assert!(detail.reason.contains("busy"), "{}", detail.reason);
        assert!(
            detail.next_step.contains("less busy"),
            "{}",
            detail.next_step
        );
        assert!(
            !detail.next_step.contains("Update or repair"),
            "{}",
            detail.next_step
        );
        Ok(())
    }

    #[tokio::test]
    async fn retry_succeeds_after_first_timeout_with_no_leaked_child() -> Check {
        let fixture = Fixture::new(
            "printf '%s\\n' \"$$\" >> '__PIDS__'\n\
             if [ ! -f '__MARKER__' ]; then\n\
               : > '__MARKER__'\n\
               exec sleep 30\n\
             fi\n\
             printf 'codex-cli 0.166.0\\n'",
        )?;
        let version = probe_with_limits(
            Path::new(&fixture.script),
            Duration::from_secs(3),
            Duration::from_millis(600),
        )
        .await?;
        assert_eq!(version.version, "0.166.0");
        let pids = fixture.recorded_pids()?;
        assert_eq!(
            pids.len(),
            2,
            "expected one timeout and one retry: {pids:?}"
        );
        for pid in &pids {
            assert_reaped(pid)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn two_consecutive_timeouts_report_busy_machine_and_reap_both_children() -> Check {
        let fixture = Fixture::new("printf '%s\\n' \"$$\" >> '__PIDS__'\nexec sleep 30")?;
        let error = match probe_with_limits(
            Path::new(&fixture.script),
            Duration::from_secs(3),
            Duration::from_millis(500),
        )
        .await
        {
            Ok(version) => return Err(format!("hanging probe succeeded: {version:?}").into()),
            Err(error) => error,
        };
        assert_busy_timeout(&error)?;
        let detail = incompatible_detail(&error)?;
        assert!(detail.reason.contains("after retry"), "{}", detail.reason);
        let pids = fixture.recorded_pids()?;
        assert_eq!(pids.len(), 2, "expected two attempts: {pids:?}");
        for pid in &pids {
            assert_reaped(pid)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn short_explicit_budget_times_out_promptly_and_reaps_child() -> Check {
        let fixture = Fixture::new("printf '%s\\n' \"$$\" >> '__PIDS__'\nexec sleep 30")?;
        let started = Instant::now();
        let error = match probe(Path::new(&fixture.script), Duration::from_millis(300)).await {
            Ok(version) => return Err(format!("hanging probe succeeded: {version:?}").into()),
            Err(error) => error,
        };
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "short budget probe took too long: {elapsed:?}"
        );
        assert_busy_timeout(&error)?;
        let pids = fixture.recorded_pids()?;
        assert_eq!(
            pids.len(),
            1,
            "expected single attempt under short budget: {pids:?}"
        );
        assert_reaped(&pids[0])?;
        Ok(())
    }
}
