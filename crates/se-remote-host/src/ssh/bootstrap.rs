//! Pair only after the calling CLI staged and independently verified the image.
use super::command::ssh;
use super::*;
use crate::{LinkSecret, MachineSession, RemoteHostId};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSession {
    pub device: MachineSession,
    pub secret: LinkSecret,
    pub port: u16,
}
use std::path::PathBuf;

/// A refused bootstrap answer carries the peer's own error body: mark it as
/// far-origin so the renderer escapes its terminal text. An unstructured
/// refusal stays a local error.
fn refused_setup(
    exit_code: Option<i32>,
    bytes: &[u8],
    stderr_tail: &str,
    classified: Option<crate::ssh_transport::SshFailure>,
) -> se_types::SeError {
    if let Ok(body) = serde_json::from_slice::<se_types::ErrorBody>(bytes) {
        return body.with_far_origin().into();
    }
    let failure =
        classified.or_else(|| crate::ssh_transport::classify_ssh_failure(exit_code, stderr_tail));
    match failure {
        Some(
            failure @ (crate::ssh_transport::SshFailure::Unreachable(Some(_))
            | crate::ssh_transport::SshFailure::ConnectionRefused
            | crate::ssh_transport::SshFailure::HostnameUnresolved
            | crate::ssh_transport::SshFailure::AuthenticationRefused
            | crate::ssh_transport::SshFailure::HostKeyFailed),
        ) => crate::ssh_transport::classified_unavailable(
            "remote bootstrap failed",
            "; the existing host was preserved",
            failure,
            false,
        ),
        // Post-discovery bootstrap already reached the host; non-255 exits or
        // silent/unclassified refusals must not claim the machine is off.
        Some(crate::ssh_transport::SshFailure::Unreachable(None)) | None => unavailable(
            "remote bootstrap refused without a structured reason; the existing host was preserved",
        ),
    }
}
pub async fn connect(
    destination: &str,
    source: RemoteHostId,
    distribution: PathBuf,
    remote_home: Option<&str>,
) -> Result<(BootstrapSession, String)> {
    let image = super::image::describe(destination, &distribution).await?;
    let remote = image.remote();
    let windows = image.windows;
    let source_hex = source.0.hex();
    let mut args = Vec::with_capacity(7);
    if let Some(home) = remote_home {
        args.push("--home");
        args.push(home);
    }
    args.extend([
        "remote",
        "__accept",
        "--source-host",
        source_hex.as_str(),
        "--json",
    ]);
    // The upload's bytes were hash-verified at publication in this same
    // pairing, and the promotion is a byte-preserving rename of that
    // verified file inside a directory only the destination account can
    // write: re-hashing here would re-prove bytes no network attacker can
    // still reach, so the residual check is identity. The warm path keeps
    // its full digest, re-proving bytes never seen in this run.
    let identity = staging::check(&remote, windows, image.apple);
    let command = if windows {
        let outcome = ssh(destination, identity).await?;
        let (verified, detail) = (outcome.success, &outcome.stdout);
        if !verified {
            return Err(super::command::verification_error(detail));
        }
        build_remote_se_command(&remote, true, &args)
    } else {
        image_commands::accept(&identity, &posix_invocation(&remote, &args))
    };
    let outcome = ssh(destination, command).await?;
    let bytes = outcome.stdout;
    if !outcome.success {
        if bytes.starts_with(format!("{}\n", image_commands::VERIFY_FAILED).as_bytes()) {
            return Err(super::command::verification_error(&bytes));
        }
        return Err(refused_setup(
            outcome.exit_code,
            &bytes,
            &outcome.stderr_tail,
            outcome.ssh_failure,
        ));
    }
    #[derive(serde::Deserialize)]
    struct Envelope {
        schema: String,
        value: BootstrapSession,
    }
    let envelope: Envelope = serde_json::from_slice(&bytes)
        .map_err(|_| unavailable("remote bootstrap session or protocol is incompatible"))?;
    if envelope.schema != "stateengine.remote-control/v1" {
        return Err(unavailable("remote bootstrap protocol is incompatible"));
    }
    let session = envelope.value;
    if !matches!(session.device.subject, crate::RemoteSubject::Machine {host} if host == source) {
        return Err(unavailable(
            "remote bootstrap changed the authenticated source machine",
        ));
    }
    let authorization = authorization_command(&remote, windows, remote_home);
    Ok((session, authorization))
}

/// Build the saved remote `__authorize` command, pinning `--home <PATH>` when
/// the pairing targets a custom remote StateEngine data directory.
pub fn authorization_command(remote_bin: &str, windows: bool, remote_home: Option<&str>) -> String {
    let mut auth_args = Vec::with_capacity(5);
    if let Some(home) = remote_home {
        auth_args.push("--home");
        auth_args.push(home);
    }
    auth_args.extend(["remote", "__authorize", "--json"]);
    build_remote_se_command(remote_bin, windows, &auth_args)
}

/// POSIX single-quote escaping: neutralizes every shell metacharacter.
pub fn posix_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// PowerShell single-quote escaping (escapes ASCII `'` and Unicode typographic
/// single-quote delimiters U+2018..U+201B recognized by PowerShell).
pub fn powershell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn powershell_b64_expr(value: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode(value.as_bytes());
    format!("[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))")
}

/// Build an injection-safe remote `se` invocation for Unix or Windows.
/// Both executable path and arguments are passed as literal data (POSIX quoting
/// inside an encoded script on Unix; Base64-decoded UTF-8 strings inside `-EncodedCommand` on
/// Windows so PowerShell string delimiters and typographic quotes cannot break
/// out of argument boundaries).
pub fn build_remote_se_command(remote_bin: &str, windows: bool, args: &[&str]) -> String {
    if windows {
        let exe_expr = powershell_b64_expr(remote_bin);
        let arg_exprs: Vec<String> = args.iter().map(|arg| powershell_b64_expr(arg)).collect();
        // A failed launch leaves LASTEXITCODE unset. Check the invocation
        // status before treating it as the native program's exit code.
        staging::powershell(&format!(
            "$exe = Join-Path $HOME ({exe_expr}); $a = @({}); & $exe @a; \
             if (-not $? -and -not $LASTEXITCODE) {{ exit 1 }}; exit $LASTEXITCODE",
            arg_exprs.join(", ")
        ))
    } else {
        staging::sh(&posix_invocation(remote_bin, args))
    }
}

fn posix_invocation(remote_bin: &str, args: &[&str]) -> String {
    let mut invocation = posix_single_quote(&format!("./{remote_bin}"));
    for arg in args {
        invocation.push(' ');
        invocation.push_str(&posix_single_quote(arg));
    }
    invocation
}

/// Run one verified remote `se` command over strict `BatchMode=yes` SSH after
/// confirming the staged executable's account ownership and permissions.
pub async fn run_verified_se_command(
    destination: &str,
    distribution: &std::path::Path,
    args: &[&str],
) -> Result<Vec<u8>> {
    validate_destination(destination)?;
    let img = super::image::describe(destination, distribution).await?;
    let remote_bin = img.remote();
    let windows = img.windows;
    let identity = staging::check(&remote_bin, windows, img.apple);
    let command = if windows {
        let check = ssh(destination, identity).await?;
        if !check.success {
            return Err(super::command::verification_error(&check.stdout));
        }
        build_remote_se_command(&remote_bin, true, args)
    } else {
        image_commands::accept(&identity, &posix_invocation(&remote_bin, args))
    };
    let mut outcome = ssh(destination, command).await?;
    if !outcome.success {
        if outcome
            .stdout
            .starts_with(format!("{}\n", image_commands::VERIFY_FAILED).as_bytes())
        {
            return Err(super::command::verification_error(&outcome.stdout));
        }
        if let Ok(envelope) = serde_json::from_slice::<se_types::ErrorEnvelope>(&outcome.stdout) {
            return Err(envelope.body().clone().with_far_origin().into());
        }
        return Err(refused_setup(
            outcome.exit_code,
            &outcome.stdout,
            &outcome.stderr_tail,
            outcome.ssh_failure,
        ));
    }
    // Moves the single allocation out; no copy is made.
    Ok(std::mem::take(&mut *outcome.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_setup_marks_the_peer_body_far_origin() {
        let bytes = br#"{"code":"listener-unavailable","detail":{"subject":"the socket","reason":"peer says \u001b[31mbad","next_step":"reconnect \u001b[1mnow"}}"#;
        let error = refused_setup(Some(1), bytes, "", None);
        assert!(error.body.far(), "peer body must be marked far-origin");
    }

    #[test]
    fn refused_setup_without_structured_body_never_falsely_claims_offline_host() {
        for (exit_code, stderr) in [
            (Some(1), "no structured body"),
            (Some(127), "bash: se: command not found"),
            (
                Some(1),
                "se: cannot reach local host socket: Connection refused (os error 111)",
            ),
            (Some(255), ""),
        ] {
            let error = refused_setup(exit_code, b"no structured body", stderr, None);
            assert!(!error.body.far());
            let se_types::Detail::ListenerUnavailable(detail) = error.body.detail() else {
                panic!(
                    "expected listener-unavailable, got {:?}",
                    error.body.detail()
                );
            };
            assert!(
                !detail.reason.contains("off or unreachable"),
                "exit={exit_code:?} stderr={stderr:?} reason={}",
                detail.reason
            );
            assert!(
                !detail.next_step.contains("powered on"),
                "exit={exit_code:?} stderr={stderr:?} next_step={}",
                detail.next_step
            );
        }
    }

    #[test]
    fn refused_setup_reports_explicit_exit_255_ssh_failures_accurately() {
        let offline = refused_setup(
            Some(255),
            b"",
            "ssh: connect to host sleeper port 22: Host is down",
            None,
        );
        assert!(!offline.body.far());
        let se_types::Detail::ListenerUnavailable(detail) = offline.body.detail() else {
            panic!(
                "expected listener-unavailable, got {:?}",
                offline.body.detail()
            );
        };
        assert!(
            detail.reason.contains("powered off or unreachable"),
            "{}",
            detail.reason
        );
        assert!(detail.reason.contains("host is down"), "{}", detail.reason);
        assert!(
            detail.next_step.contains("powered on"),
            "{}",
            detail.next_step
        );

        let auth = refused_setup(Some(255), b"", "Permission denied (publickey).", None);
        let se_types::Detail::ListenerUnavailable(detail) = auth.body.detail() else {
            panic!(
                "expected listener-unavailable, got {:?}",
                auth.body.detail()
            );
        };
        assert!(
            detail.reason.contains("SSH authentication was refused"),
            "{}",
            detail.reason
        );
        assert!(
            !detail.reason.contains("off or unreachable"),
            "{}",
            detail.reason
        );
        assert!(
            !detail.next_step.contains("powered on"),
            "{}",
            detail.next_step
        );
    }
}
