//! Native runtime discovery and hashing shared by staging and pairing.
use super::staging;
use crate::{
    channel::{unavailable, unavailable_with_next_step},
    ssh::command::ssh,
};
use se_proc::canonicalize_path;
use se_remote::ssh::validate_destination;
use se_types::{Detail, Result, SeError, details, terminal};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::AsyncReadExt;

pub(crate) struct Image {
    pub path: PathBuf,
    pub expected: u64,
    pub digest: String,
    pub windows: bool,
    pub apple: bool,
}
impl Image {
    pub fn directory(&self) -> String {
        format!(".stateengine-runtime/{}", self.digest)
    }
    pub fn remote(&self) -> String {
        format!(
            "{}/{}",
            self.directory(),
            if self.windows { "se.exe" } else { "se" }
        )
    }
}
pub(crate) async fn describe(destination: &str, distribution: &Path) -> Result<Image> {
    validate_destination(destination)?;
    // Probe fixed commands, not caller-controlled shell fragments. No probe
    // mutates the remote host or stops an incompatible incumbent.
    let mut probe = ssh(destination, "uname -sm".into()).await?;
    if !probe.success {
        // A login shell whose built-in `uname` rejects `-sm` fails the bare
        // probe; POSIX sh runs the system `uname` instead.
        let retry = ssh(destination, staging::sh("uname -sm")).await?;
        if retry.success {
            probe = retry;
        } else if !retry.stderr_tail.is_empty() {
            // The system `uname` path's verdict is the one a refusal should
            // name; the bare probe's stays when the retry said nothing.
            probe.stderr_tail = retry.stderr_tail;
        }
    }
    let first_tail = probe.stderr_tail;
    let (unix, platform) = (probe.success, std::mem::take(&mut *probe.stdout));
    let platform = String::from_utf8(platform)
        .map_err(|_| unavailable("SSH platform response is not UTF-8"))?;
    let uname = platform.trim();
    let (target, windows) = match (unix, uname) {
        (true, "Linux x86_64") => ("x86_64-unknown-linux-gnu", false),
        (true, "Darwin arm64") => ("aarch64-apple-darwin", false),
        (true, "Darwin x86_64") => ("x86_64-apple-darwin", false),
        // A failed uname exit, or a compatibility responder that names no
        // supported Unix target (Git for Windows' uname answers
        // "MSYS_NT-10.0-26100 x86_64"), is verified through the Windows
        // architecture probe before it is rejected.
        _ => {
            let probe = ssh(
                destination,
                staging::powershell(
                    "[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()",
                ),
            )
            .await?;
            let arch = String::from_utf8_lossy(&probe.stdout);
            if probe.success && arch.trim() == "X64" {
                ("x86_64-pc-windows-msvc", true)
            } else if probe.success && matches!(arch.trim(), "Arm64" | "Arm" | "X86") {
                return Err(unavailable_with_next_step(
                    &format!(
                        "remote Windows architecture is unsupported: {}",
                        arch.trim()
                    ),
                    "Select a Windows x64 destination, then retry pairing.",
                ));
            } else if unix {
                // uname identified a system that is neither a supported Unix
                // target nor a Windows x64 host; reject it by name.
                let named: String = uname.chars().take(60).collect();
                return Err(unavailable(&format!(
                    "remote operating system or architecture is unsupported: {}",
                    terminal::line(&named)
                )));
            } else {
                return Err(discovery_failure(
                    destination,
                    reported_discovery_cause(&first_tail, &probe.stderr_tail),
                ));
            }
        }
    };
    // A reused host may itself run from an uploaded single-platform cache.
    // Native Owner admission supplies the calling CLI's full distribution.
    let path = std::path::absolute(image(target, distribution)?)
        .map_err(|_| unavailable("native distribution image path is unreadable"))?;
    let mut file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| unavailable("matching native distribution image is unreadable"))?;
    let expected = file
        .metadata()
        .await
        .map_err(|_| unavailable("native image size is unreadable"))?
        .len();
    if expected == 0 || expected > 4 * 1024 * 1024 * 1024 {
        return Err(unavailable(
            "native distribution image exceeds its release size bound",
        ));
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buffer)
            .await
            .map_err(|_| unavailable("native image hash read failed"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > expected {
            return Err(unavailable("native image changed during hash read"));
        }
        digest.update(&buffer[..n]);
    }
    if total != expected {
        return Err(unavailable("native image changed during hash read"));
    }
    let digest = se_types::hex_lower(&digest.finalize());
    let windows_image = windows;
    Ok(Image {
        path,
        expected,
        digest,
        windows: windows_image,
        apple: target.ends_with("apple-darwin"),
    })
}

/// The SSH client stderr tail a discovery refusal should name: the
/// fallback probe's, when it names a cause, otherwise the first probe's
/// (a failed `uname -sm` that reported the real verdict, such as a
/// permission denial, while the fallback said nothing).
fn reported_discovery_cause<'a>(first: &'a str, fallback: &'a str) -> &'a str {
    if fallback.is_empty() { first } else { fallback }
}

/// A discovery refusal names the SSH client's own verdict when the client
/// said one; the uninformative fallback stays when stderr carried nothing.
fn discovery_failure(destination: &str, reported: &str) -> SeError {
    if reported.is_empty() {
        return unavailable_with_next_step(
            "remote platform discovery failed; the remote machine may be off or unreachable, or the SSH destination or platform may be unsupported",
            &format!(
                "Check that the remote machine is powered on and reachable, verify the destination with `ssh {destination} true` (host, login, key or network), then retry the pairing."
            ),
        );
    }
    let (reason, next_step) = if crate::ssh_transport::unreachable_reason(reported).is_some() {
        (
            format!(
                "remote platform discovery failed because the remote machine may be off or unreachable; the SSH client reported: {}",
                terminal::line(reported)
            ),
            format!(
                "Check that the remote machine is powered on and reachable on the network, verify the destination with `ssh {destination} true` (host, login, key or SSH service), then retry the pairing."
            ),
        )
    } else {
        (
            format!(
                "remote platform discovery failed; the SSH client reported: {}",
                terminal::line(reported)
            ),
            format!(
                "Check that the remote machine is powered on and reachable, verify the destination login with `ssh {destination} true`, fix what it reports (host, key, account or network), then retry the pairing."
            ),
        )
    };
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: "remote machine connection".into(),
        reason,
        next_step,
    }))
}

/// Resolve the running executable before consulting its neighbors: a
/// Homebrew `bin/se` is a symlink into `libexec`, and the companion images
/// sit beside the real binary.
fn image(target: &str, executable: &Path) -> Result<PathBuf> {
    let executable = canonicalize_path(executable)
        .map_err(|_| unavailable("native distribution image path is unreadable"))?;
    let local = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        _ => {
            return Err(unavailable(
                "this source platform has no native remote distribution",
            ));
        }
    };
    if target == local {
        return Ok(executable);
    }
    let name = if target.ends_with("windows-msvc") {
        "se.exe"
    } else {
        "se"
    };
    let companion = executable
        .parent()
        .ok_or_else(|| unavailable("native image parent absent"))?
        .join("remote-images")
        .join(target)
        .join(name);
    match companion.try_exists() {
        Ok(true) => Ok(companion),
        Ok(false) => Err(SeError::new(Detail::ListenerUnavailable(
            details::ListenerUnavailable {
                subject: "remote runtime distribution".into(),
                reason: format!(
                    "the native image for {target} is absent from this distribution at {}",
                    companion.display()
                ),
                next_step: format!(
                    "Install a complete StateEngine distribution containing the {target} companion image, then retry pairing."
                ),
            },
        ))),
        Err(_) => Err(unavailable(
            "the matching native remote image cannot be inspected",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{discovery_failure, reported_discovery_cause};
    use se_types::Detail;

    #[test]
    fn keeps_the_first_cause_when_the_fallback_is_silent() {
        assert_eq!(
            reported_discovery_cause("Permission denied (publickey).", ""),
            "Permission denied (publickey).",
        );
    }

    #[test]
    fn prefers_the_fallback_cause_when_it_names_one() {
        assert_eq!(
            reported_discovery_cause("first cause", "fallback cause"),
            "fallback cause",
        );
    }

    #[test]
    fn stays_empty_when_both_probes_said_nothing() {
        assert_eq!(reported_discovery_cause("", ""), "");
    }

    #[test]
    fn discovery_failure_mentions_unreachable_machine_for_offline_and_generic_tails() {
        for tail in [
            "ssh: connect to host sleeper port 22: Connection timed out",
            "ssh: connect to host sleeper port 22: No route to host",
            "ssh: connect to host sleeper port 22: Host is down",
            "ssh: connect to host sleeper port 22: Connection refused",
        ] {
            let error = discovery_failure("sleeper", tail);
            let Detail::ListenerUnavailable(detail) = error.body.detail() else {
                panic!(
                    "expected listener-unavailable, got {:?}",
                    error.body.detail()
                );
            };
            assert!(
                detail.reason.contains("off or unreachable"),
                "{}",
                detail.reason
            );
            assert!(detail.reason.contains(tail), "{}", detail.reason);
            assert!(
                detail.next_step.contains("powered on and reachable"),
                "{}",
                detail.next_step
            );
            assert!(
                detail.next_step.contains("ssh sleeper true"),
                "{}",
                detail.next_step
            );
        }

        let empty = discovery_failure("sleeper", "");
        let Detail::ListenerUnavailable(detail) = empty.body.detail() else {
            panic!(
                "expected listener-unavailable, got {:?}",
                empty.body.detail()
            );
        };
        assert!(
            detail.reason.contains("off or unreachable"),
            "{}",
            detail.reason
        );
        assert!(
            detail.next_step.contains("powered on and reachable"),
            "{}",
            detail.next_step
        );

        let auth = discovery_failure("sleeper", "user@sleeper: Permission denied (publickey).");
        let Detail::ListenerUnavailable(detail) = auth.body.detail() else {
            panic!(
                "expected listener-unavailable, got {:?}",
                auth.body.detail()
            );
        };
        assert!(
            detail.reason.contains("Permission denied (publickey)."),
            "{}",
            detail.reason
        );
        assert!(
            detail.next_step.contains("powered on and reachable"),
            "{}",
            detail.next_step
        );
    }
}
