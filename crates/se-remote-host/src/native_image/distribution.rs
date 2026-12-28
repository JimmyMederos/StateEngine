//! Native runtime discovery and hashing shared by staging and pairing.
use super::staging;
use crate::{
    channel::{unavailable, unavailable_with_next_step},
    ssh::command::ssh_discover,
};
use se_proc::canonicalize_path;
use se_remote::ssh::validate_destination;
use se_types::{Detail, Result, SeError, Sha256 as DigestBytes, details, terminal};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};
use tokio::io::AsyncReadExt;

const MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemotePlatform {
    LinuxX86_64,
    DarwinArm64,
    DarwinX86_64,
    WindowsX64,
}
impl RemotePlatform {
    pub(crate) const fn target(self) -> &'static str {
        match self {
            Self::LinuxX86_64 => "x86_64-unknown-linux-gnu",
            Self::DarwinArm64 => "aarch64-apple-darwin",
            Self::DarwinX86_64 => "x86_64-apple-darwin",
            Self::WindowsX64 => "x86_64-pc-windows-msvc",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileStamp {
    pub size: u64,
    pub modified_secs: u64,
    pub modified_nanos: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_inode: Option<(u64, u64)>,
}

/// Verified image metadata produced during staging and reused across pairing
/// steps while the underlying local binary's file stamp stays unchanged.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedImage {
    pub digest: DigestBytes,
    pub platform: RemotePlatform,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<FileStamp>,
}
impl PreparedImage {
    pub fn validate(&self) -> Result<()> {
        if let Some(stamp) = self.stamp {
            if stamp.size == 0 || stamp.size > MAX_IMAGE_BYTES {
                return Err(SeError::invalid(
                    "prepared image",
                    "a non-empty release image size within 4 GiB",
                ));
            }
            if stamp.modified_nanos >= 1_000_000_000 {
                return Err(SeError::invalid(
                    "prepared image",
                    "a valid sub-second modification timestamp",
                ));
            }
        }
        Ok(())
    }
}

pub struct Image {
    pub path: PathBuf,
    pub expected: u64,
    pub digest: String,
    pub prepared: PreparedImage,
}
impl Image {
    pub fn directory(&self) -> String {
        format!(".stateengine-runtime/{}", self.digest)
    }
    pub fn remote(&self) -> String {
        let bin = if self.windows() { "se.exe" } else { "se" };
        format!(".stateengine-runtime/{}/{bin}", self.digest)
    }
    pub const fn windows(&self) -> bool {
        matches!(self.prepared.platform, RemotePlatform::WindowsX64)
    }
    pub const fn apple(&self) -> bool {
        matches!(
            self.prepared.platform,
            RemotePlatform::DarwinArm64 | RemotePlatform::DarwinX86_64
        )
    }
    pub fn prepared(&self) -> PreparedImage {
        self.prepared.clone()
    }
}

fn file_stamp(meta: &std::fs::Metadata) -> Option<FileStamp> {
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    #[cfg(unix)]
    let unix_inode = {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let unix_inode = None;
    Some(FileStamp {
        size: meta.len(),
        modified_secs: modified.as_secs(),
        modified_nanos: modified.subsec_nanos(),
        unix_inode,
    })
}

pub async fn hash_local_image(path: &Path) -> Result<(u64, DigestBytes, Option<FileStamp>)> {
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|_| unavailable("matching native distribution image is unreadable"))?;
    let meta = file
        .metadata()
        .await
        .map_err(|_| unavailable("native image size is unreadable"))?;
    let expected = meta.len();
    if expected == 0 || expected > MAX_IMAGE_BYTES {
        return Err(unavailable(
            "native distribution image exceeds its release size bound",
        ));
    }
    let before = file_stamp(&meta);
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
    let after = file.metadata().await.ok().and_then(|m| file_stamp(&m));
    let stamp = match (before, after) {
        (Some(a), Some(b)) if a == b => Some(b),
        _ => None,
    };
    Ok((
        expected,
        DigestBytes::from_bytes(digest.finalize().into()),
        stamp,
    ))
}

/// Reuse a verified `PreparedImage` when the resolved local binary's file stamp
/// is unchanged, avoiding duplicate platform probes and full-binary SHA-256 passes.
pub async fn reuse_or_describe(
    destination: &str,
    distribution: &Path,
    prepared: Option<&PreparedImage>,
) -> Result<Image> {
    validate_destination(destination)?;
    if let Some(prepared) = prepared {
        prepared.validate()?;
        if let Some(expected_stamp) = prepared.stamp {
            let path = resolve_image_path(prepared.platform, distribution)?;
            if let Ok(meta) = tokio::fs::metadata(&path).await
                && file_stamp(&meta) == Some(expected_stamp)
            {
                return Ok(Image {
                    path,
                    expected: expected_stamp.size,
                    digest: prepared.digest.hex(),
                    prepared: prepared.clone(),
                });
            }
        }
    }
    describe(destination, distribution).await
}

pub(crate) async fn describe(destination: &str, distribution: &Path) -> Result<Image> {
    validate_destination(destination)?;
    let platform =
        discover_platform_with(destination, |cmd| ssh_discover(destination, cmd)).await?;
    // A reused host may itself run from an uploaded single-platform cache.
    // Native Owner admission supplies the calling CLI's full distribution.
    let path = resolve_image_path(platform, distribution)?;
    let (expected, digest_bytes, stamp) = hash_local_image(&path).await?;
    Ok(Image {
        path,
        expected,
        digest: digest_bytes.hex(),
        prepared: PreparedImage {
            digest: digest_bytes,
            platform,
            stamp,
        },
    })
}

fn parse_unix_uname(uname: &str) -> Option<RemotePlatform> {
    match uname.trim() {
        "Linux x86_64" => Some(RemotePlatform::LinuxX86_64),
        "Darwin arm64" => Some(RemotePlatform::DarwinArm64),
        "Darwin x86_64" => Some(RemotePlatform::DarwinX86_64),
        _ => None,
    }
}

fn unsupported_os(uname: &str) -> SeError {
    let named: String = uname.chars().take(60).collect();
    unavailable(&format!(
        "remote operating system or architecture is unsupported: {}",
        terminal::line(&named)
    ))
}

fn stderr_classified_ssh_failure(
    failure: Option<crate::ssh_transport::SshFailure>,
) -> Option<crate::ssh_transport::SshFailure> {
    // Only short-circuit when OpenSSH emitted a recognized transport, auth, or
    // host-key failure line. A bare exit 255 with empty stderr can come from a
    // reachable remote shell and must still run the fallback probes.
    failure.filter(|f| !matches!(f, crate::ssh_transport::SshFailure::Unreachable(None)))
}

/// Probe fixed Unix `uname -sm` and Windows architecture commands without mutating the remote host.
pub async fn discover_platform_with<F, Fut>(
    destination: &str,
    mut run_probe: F,
) -> Result<RemotePlatform>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<crate::ssh_transport::SshOutcome>>,
{
    let mut first = run_probe("uname -sm".into()).await?;
    if let Some(failure) = stderr_classified_ssh_failure(first.ssh_failure) {
        return Err(discovery_failure(
            destination,
            first.exit_code,
            &first.stderr_tail,
            Some(failure),
        ));
    }
    let first_text = String::from_utf8(std::mem::take(&mut *first.stdout))
        .map_err(|_| unavailable("SSH platform response is not UTF-8"))?;
    let uname = first_text.trim();
    if first.success
        && let Some(platform) = parse_unix_uname(uname)
    {
        return Ok(platform);
    }
    // A failed uname exit, or a compatibility responder that names no
    // supported Unix target (Git for Windows' uname answers
    // "MSYS_NT-10.0-26100 x86_64"), is verified through the Windows
    // architecture probe before it is rejected.
    let win = run_probe(staging::powershell(
        "[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()",
    ))
    .await?;
    if let Some(failure) = stderr_classified_ssh_failure(win.ssh_failure) {
        return Err(discovery_failure(
            destination,
            win.exit_code,
            &win.stderr_tail,
            Some(failure),
        ));
    }
    if win.success {
        let arch = String::from_utf8_lossy(&win.stdout);
        match arch.trim() {
            "X64" => return Ok(RemotePlatform::WindowsX64),
            other @ ("Arm64" | "Arm" | "X86") => {
                return Err(unavailable_with_next_step(
                    &format!("remote Windows architecture is unsupported: {other}"),
                    "Select a Windows x64 destination, then retry pairing.",
                ));
            }
            _ => {}
        }
    }
    if first.success {
        // uname identified a system that is neither a supported Unix
        // target nor a Windows x64 host; reject it by name.
        return Err(unsupported_os(uname));
    }
    // A login shell whose built-in `uname` rejects `-sm` fails the bare
    // probe; POSIX sh runs the system `uname` instead.
    let retry = run_probe(staging::sh("uname -sm")).await?;
    if retry.success {
        let retry_text = String::from_utf8(retry.stdout.to_vec())
            .map_err(|_| unavailable("SSH platform response is not UTF-8"))?;
        let retry_uname = retry_text.trim();
        return parse_unix_uname(retry_uname).ok_or_else(|| unsupported_os(retry_uname));
    }
    // The system `uname` path's verdict is the one a refusal should
    // name; the bare probe's stays when the retry said nothing.
    let first_cause = if !retry.stderr_tail.is_empty() {
        (
            retry.exit_code,
            retry.stderr_tail.as_str(),
            retry.ssh_failure,
        )
    } else {
        (
            first.exit_code,
            first.stderr_tail.as_str(),
            first.ssh_failure,
        )
    };
    Err(discovery_failure_from_probes(
        destination,
        first_cause,
        (win.exit_code, &win.stderr_tail, win.ssh_failure),
    ))
}

/// The SSH client stderr tail a discovery refusal should name: the
/// fallback probe's, when it names a cause, otherwise the first probe's
/// (a failed `uname -sm` that reported the real verdict, such as a
/// permission denial, while the fallback said nothing).
fn reported_discovery_cause<'a>(first: &'a str, fallback: &'a str) -> &'a str {
    if fallback.is_empty() { first } else { fallback }
}

fn discovery_failure_from_probes(
    destination: &str,
    first: (Option<i32>, &str, Option<crate::ssh_transport::SshFailure>),
    fallback: (Option<i32>, &str, Option<crate::ssh_transport::SshFailure>),
) -> SeError {
    let reported = reported_discovery_cause(first.1, fallback.1);
    let (exit_code, failure) = if !fallback.1.is_empty() {
        (fallback.0, fallback.2)
    } else if !first.1.is_empty() {
        (first.0, first.2)
    } else {
        (fallback.0.or(first.0), fallback.2.or(first.2))
    };
    discovery_failure(destination, exit_code, reported, failure)
}

/// A discovery refusal names the SSH client's own verdict when the client
/// said one; classify distinct OpenSSH exit-255 failures accurately so answered
/// hosts are never misreported as powered off.
fn discovery_failure(
    destination: &str,
    exit_code: Option<i32>,
    reported: &str,
    classified: Option<crate::ssh_transport::SshFailure>,
) -> SeError {
    use crate::ssh_transport::SshFailure;
    let failure =
        classified.or_else(|| crate::ssh_transport::classify_ssh_failure(exit_code, reported));
    let tail_clause = if reported.is_empty() {
        String::new()
    } else {
        format!("; the SSH client reported: {}", terminal::line(reported))
    };
    let (reason, step) = match failure {
        Some(f) => {
            let reason = format!("remote platform discovery failed because {}{tail_clause}", f.reason_clause());
            let lead = match f {
                SshFailure::Unreachable(_) => "Check that the remote machine is powered on and reachable on the network, verify the destination".to_owned(),
                SshFailure::ConnectionRefused => format!("Check that the SSH service is running on {destination} and not blocked by a firewall, verify"),
                SshFailure::HostnameUnresolved => "Check the SSH host name, DNS settings, or destination alias in your SSH configuration".to_owned(),
                SshFailure::AuthenticationRefused => "Check the SSH user, key, and remote authorized_keys".to_owned(),
                SshFailure::HostKeyFailed => "Check ~/.ssh/known_hosts and verify the host fingerprint".to_owned(),
            };
            (reason, format!("{lead} with `ssh {destination} true`, then retry the pairing."))
        }
        None if reported.is_empty() => (
            "remote platform discovery failed; check the SSH destination and supported native platform".into(),
            format!("Verify the destination login and platform with `ssh {destination} true`, then retry the pairing."),
        ),
        None => (
            format!("remote platform discovery failed{tail_clause}"),
            format!("Verify the destination login and remote shell with `ssh {destination} true`, fix what it reports, then retry the pairing."),
        ),
    };
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: "remote machine connection".into(),
        reason,
        next_step: step,
    }))
}

fn resolve_image_path(platform: RemotePlatform, distribution: &Path) -> Result<PathBuf> {
    std::path::absolute(image(platform.target(), distribution)?)
        .map_err(|_| unavailable("native distribution image path is unreadable"))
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

    fn listener_detail(error: se_types::SeError) -> se_types::details::ListenerUnavailable {
        match error.body.detail() {
            Detail::ListenerUnavailable(detail) => detail.clone(),
            other => panic!("expected listener-unavailable, got {other:?}"),
        }
    }

    #[test]
    fn discovery_cause_and_failure_classification() {
        assert_eq!(
            reported_discovery_cause("Permission denied (publickey).", ""),
            "Permission denied (publickey)."
        );
        assert_eq!(
            reported_discovery_cause("first cause", "fallback cause"),
            "fallback cause"
        );
        assert_eq!(reported_discovery_cause("", ""), "");
        for tail in [
            "ssh: connect to host sleeper port 22: Connection timed out",
            "ssh: connect to host sleeper port 22: Operation timed out",
            "ssh: connect to host sleeper port 22: No route to host",
            "ssh: connect to host sleeper port 22: Host is down",
            "ssh: connect to host sleeper port 22: Network is unreachable",
            "",
        ] {
            let d = listener_detail(discovery_failure("sleeper", Some(255), tail, None));
            assert!(
                d.reason.contains("powered off or unreachable")
                    && d.next_step.contains("powered on and reachable")
                    && d.next_step.contains("ssh sleeper true")
            );
        }
        for (code, tail, expect) in [
            (
                Some(255),
                "ssh: connect to host sleeper port 22: Connection refused",
                "refused the SSH connection",
            ),
            (
                Some(255),
                "banner exchange: Connection to 127.0.0.1 port 22: Connection refused",
                "refused the SSH connection",
            ),
            (
                Some(255),
                "user@sleeper: Permission denied (publickey).",
                "SSH authentication was refused",
            ),
            (
                Some(255),
                "Permission denied (publickey).",
                "SSH authentication was refused",
            ),
            (
                Some(255),
                "Host key verification failed.",
                "SSH host key verification failed",
            ),
            (
                Some(255),
                "Could not resolve hostname ghost",
                "hostname could not be resolved",
            ),
            (
                Some(127),
                "bash: se: command not found",
                "bash: se: command not found",
            ),
            (
                Some(1),
                "se: cannot reach local host socket: Connection refused (os error 111)",
                "se: cannot reach local host socket: Connection refused (os error 111)",
            ),
            (Some(1), "", "supported native platform"),
        ] {
            let d = listener_detail(discovery_failure("sleeper", code, tail, None));
            assert!(
                d.reason.contains(expect)
                    && !d.reason.contains("off or unreachable")
                    && !d.next_step.contains("powered on")
            );
        }
    }
}
