//! Application authorization stays on SSH; a forwarded socket carries no secret.
pub use crate::auth::Authorization;
use crate::{RemoteAgentAddress, RemoteHostId, RemoteReady, RemoteTarget};
use se_types::IdempotencyKey;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPermissionChange {
    pub target: RemoteTarget,
    pub allowed: bool,
    pub expected_revision: Option<u64>,
    pub key: IdempotencyKey,
    /// The saved profile and permissions shown to the Owner; an allow covers
    /// only this review, and the destination refuses one that is not current.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed: Option<se_types::remote::LaunchReview>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePermissionChange {
    pub address: RemoteAgentAddress,
    pub allowed: bool,
    pub expected_revision: Option<u64>,
    pub key: IdempotencyKey,
}
use se_types::ErrorBody;
use serde::{Deserialize, Serialize};
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationResult {
    pub channel: [u8; 32],
    pub result: std::result::Result<RemoteReady, ErrorBody>,
}

/// Both requests use the saved native command over the authenticated SSH pipe.
/// A start restores the existing listener policy; it never creates a grant.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsRequest {
    pub permissions: RemoteHostId,
    pub after: Option<se_types::remote::RemoteAgentAddress>,
    pub change: Option<crate::SourcePermissionChange>,
}
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum Request {
    Authorize(Authorization),
    Start(StartRequest),
    LaunchPermissions(LaunchPermissionsRequest),
    Permissions(PermissionsRequest),
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPermissionsRequest {
    pub launch_permissions: RemoteHostId,
    pub grant: se_types::RemoteGrantId,
    pub after: Option<se_types::remote::RemoteTarget>,
    pub change: Option<crate::LaunchPermissionChange>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsResult {
    pub host: RemoteHostId,
    pub result: std::result::Result<serde_json::Value, ErrorBody>,
}

pub async fn permissions(
    config: &super::ForwardConfig,
    request: PermissionsRequest,
) -> se_types::Result<serde_json::Value> {
    let bytes = encoded(&Request::Permissions(request))?;
    let response = exchange(config, bytes, std::time::Duration::from_secs(35)).await?;
    let response: PermissionsResult = serde_json::from_slice(&response)
        .map_err(|_| super::unavailable("SSH pairing permissions response is malformed"))?;
    if response.host != config.host {
        return Err(super::unavailable(
            "SSH pairing permissions changed the saved destination identity",
        ));
    }
    response
        .result
        .map_err(|error| error.with_far_origin().into())
}
pub async fn launch_permissions(
    config: &super::ForwardConfig,
    request: LaunchPermissionsRequest,
) -> se_types::Result<serde_json::Value> {
    let bytes = encoded(&Request::LaunchPermissions(request))?;
    let response = exchange(config, bytes, std::time::Duration::from_secs(35)).await?;
    let response: PermissionsResult = serde_json::from_slice(&response)
        .map_err(|_| super::unavailable("SSH launch permissions response is malformed"))?;
    if response.host != config.host {
        return Err(super::unavailable(
            "SSH launch permissions changed the saved destination identity",
        ));
    }
    response.result.map_err(|e| e.with_far_origin().into())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    pub start: RemoteHostId,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartResult {
    pub host: RemoteHostId,
    /// Older far hosts did not report their listener policy. Unknown is not enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

pub(super) async fn restart(config: &super::ForwardConfig) -> se_types::Result<()> {
    let request = Request::Start(StartRequest { start: config.host });
    let bytes = encoded(&request)?;
    let response = exchange(config, bytes, std::time::Duration::from_secs(25)).await?;
    let result: StartResult = serde_json::from_slice(&response)
        .map_err(|_| super::unavailable("SSH host restart response is malformed"))?;
    if result.host != config.host {
        return Err(super::unavailable(
            "SSH host restart changed the saved machine identity",
        ));
    }
    match result.enabled {
        Some(true) => {}
        Some(false) => {
            return Err(se_types::SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "remote machine connection".into(),
                    reason: "Remote access is disabled on the destination machine.".into(),
                    next_step: "Ask its owner to reconnect explicitly with remote add if access should be restored; ordinary retries never enable access.".into(),
                },
            )));
        }
        None => {
            return Err(super::super::auth::refused(
                "The destination does not report its listener policy; update its StateEngine installation and reconnect explicitly.",
            ));
        }
    }
    Ok(())
}
fn encoded(request: &Request) -> se_types::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Write as _;

    // The frame can hold a LinkSecret. Serialize into a fixed-size allocation
    // so growing the output cannot leave a copy in an old allocation.
    let mut bytes = zeroize::Zeroizing::new(vec![0; 32768]);
    let mut frame = std::io::Cursor::new(bytes.as_mut_slice());
    serde_json::to_writer(&mut frame, request).map_err(|_| {
        super::unavailable("SSH request could not be encoded within its input bound")
    })?;
    frame
        .write_all(b"\n")
        .map_err(|_| super::unavailable("SSH request exceeded its input bound"))?;
    let len = frame.position() as usize;
    bytes.truncate(len);
    Ok(bytes)
}

/// Credentials travel only through this owned SSH child's private stdin. It
/// exits after one native authorization; no SE control helper remains resident.
pub(super) async fn run(
    config: &super::ForwardConfig,
    authorization: Authorization,
) -> se_types::Result<RemoteReady> {
    let channel = authorization.channel;
    let bytes = encoded(&Request::Authorize(authorization))?;
    let response = exchange(config, bytes, std::time::Duration::from_secs(10)).await?;
    let response: AuthorizationResult = serde_json::from_slice(&response)
        .map_err(|_| super::unavailable("SSH authorization response is malformed"))?;
    if response.channel != channel {
        return Err(super::unavailable(
            "SSH authorization changed the requested channel",
        ));
    }
    response
        .result
        .map_err(|error| error.with_far_origin().into())
}
fn command(config: &super::ForwardConfig) -> tokio::process::Command {
    let mut command = crate::ssh_transport::client("ssh");
    command
        .arg("-T")
        .args(crate::ssh_transport::TRUSTED_HOST_OPTIONS)
        .args(crate::ssh_transport::NO_FORWARDING_OPTIONS)
        .arg(&config.destination)
        .arg(&config.command);
    command
}

async fn exchange(
    config: &super::ForwardConfig,
    bytes: zeroize::Zeroizing<Vec<u8>>,
    deadline: std::time::Duration,
) -> se_types::Result<Vec<u8>> {
    use super::unavailable;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    config.validate()?;
    let mut child = se_harness::child_io::spawn(
        &mut command(config),
        se_harness::child_io::Pipes {
            stdin: true,
            stdout: true,
            stderr: true,
        },
    )
    .await
    .map_err(|_| unavailable("cannot start protected SSH authorization"))?;
    let exchange = tokio::time::timeout(deadline, async {
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| unavailable("SSH authorization input pipe is absent"))?;
        input
            .write_all(&bytes)
            .await
            .map_err(|_| unavailable("SSH authorization write failed"))?;
        input
            .shutdown()
            .await
            .map_err(|_| unavailable("SSH authorization input did not close"))?;
        drop(input);
        let mut output = child
            .stdout
            .take()
            .ok_or_else(|| unavailable("SSH authorization output pipe is absent"))?
            .take(32769);
        let mut errors = child
            .stderr
            .take()
            .ok_or_else(|| unavailable("SSH authorization error pipe is absent"))?
            .take(4097);
        let mut response = Vec::new();
        let mut diagnostics = Vec::new();
        tokio::try_join!(
            output.read_to_end(&mut response),
            errors.read_to_end(&mut diagnostics)
        )
        .map_err(|_| unavailable("SSH authorization response could not be read"))?;
        if response.len() > 32768 || diagnostics.len() > 4096 {
            return Err(unavailable("SSH authorization exceeded its output bound"));
        }
        let status = child
            .wait()
            .await
            .map_err(|_| unavailable("SSH authorization exit could not be observed"))?;
        if !status.success() {
            // The native CLI's bounded public envelope retains its actual start
            // refusal and remedy. Never echo unstructured SSH diagnostics, which
            // may contain terminal control bytes or private command arguments.
            if let Some(error) = [&response, &diagnostics]
                .into_iter()
                .find_map(|bytes| serde_json::from_slice::<se_types::ErrorEnvelope>(bytes).ok())
            {
                let body = error.body().clone().with_far_origin();
                let mut remedy = body.remedy(&se_types::RenderCx::default())?;
                remedy.text = format!("On the destination machine: {}", remedy.text);
                // A far-side native command must never run against the source's home.
                remedy.command = None;
                return Err(body.with_remedy(remedy).into());
            }
            return Err(authorization_refusal(status.code(), &diagnostics));
        }
        Ok(response)
    })
    .await;
    match exchange {
        Ok(Ok(response)) => Ok(response),
        result => {
            super::command::close(&mut child).await?;
            match result {
                Ok(Err(error)) => Err(error),
                _ => Err(super::unavailable_with_next_step(
                    "SSH native command timed out; the remote machine may be powered off or unreachable, or its startup or authorization exceeded the deadline",
                    "Check that the remote machine is powered on and reachable on the network, and verify the saved SSH destination and machine name. Keep the original request key when retrying a send.",
                )),
            }
        }
    }
}

fn authorization_refusal(exit_code: Option<i32>, diagnostics: &[u8]) -> se_types::SeError {
    let text = String::from_utf8_lossy(diagnostics);
    if let Some(failure) = crate::ssh_transport::classify_ssh_failure(exit_code, &text) {
        return crate::ssh_transport::classified_unavailable(
            "SSH authorization failed",
            "",
            failure,
            true,
        );
    }
    super::unavailable(
        "SSH authorization refused; check the saved SSH destination and native owner access",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_requires_a_trusted_host_before_the_destination() {
        let config = super::super::ForwardConfig {
            destination: "localhost".into(),
            local: ([127, 0, 0, 1], 1234).into(),
            remote_port: 2345,
            command: "se remote __authorize --json".into(),
            host: RemoteHostId(se_types::Sha256::from_bytes([0; 32])),
        };
        let command = command(&config);
        let args: Vec<_> = command.as_std().get_args().collect();
        assert_eq!(
            args,
            [
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ControlPath=none",
                "-o",
                "ControlMaster=no",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ForwardX11=no",
                "-o",
                "PermitLocalCommand=no",
                "-o",
                "ClearAllForwardings=yes",
                "localhost",
                "se remote __authorize --json",
            ]
        );
    }

    #[test]
    fn authorization_refusal_never_echoes_raw_stderr() {
        let unreachable = authorization_refusal(
            Some(255),
            b"secret-arg \x1b[31m\nssh: connect to host secret-box.internal port 22: No route to host\n",
        );
        let se_types::Detail::ListenerUnavailable(detail) = unreachable.body.detail() else {
            panic!(
                "expected listener-unavailable, got {:?}",
                unreachable.body.detail()
            );
        };
        assert!(
            detail.reason.contains("powered off or unreachable"),
            "{}",
            detail.reason
        );
        assert!(
            detail.reason.contains("no route to host"),
            "{}",
            detail.reason
        );
        assert!(
            detail.next_step.contains("powered on and reachable"),
            "{}",
            detail.next_step
        );
        assert!(!detail.reason.contains("secret-arg"), "{}", detail.reason);
        assert!(!detail.reason.contains("secret-box"), "{}", detail.reason);
        assert!(!detail.reason.contains('\x1b'), "{}", detail.reason);
    }

    #[test]
    fn authorization_refusal_distinguishes_ssh_failure_classes() {
        for (exit_code, stderr, expect_reason, forbid_off) in [
            (
                Some(255),
                &b"ssh: connect to host sleeper port 22: Connection timed out\n"[..],
                "powered off or unreachable",
                false,
            ),
            (Some(255), &b""[..], "powered off or unreachable", false),
            (
                Some(255),
                &b"ssh: connect to host sleeper port 22: Connection refused\n"[..],
                "refused the SSH connection",
                true,
            ),
            (
                Some(255),
                &b"banner exchange: Connection to 127.0.0.1 port 22: Connection refused\n"[..],
                "refused the SSH connection",
                true,
            ),
            (
                Some(255),
                &b"Permission denied (publickey).\n"[..],
                "SSH authentication was refused",
                true,
            ),
            (
                Some(255),
                &b"Host key verification failed.\n"[..],
                "SSH host key verification failed",
                true,
            ),
            (
                Some(255),
                &b"Could not resolve hostname ghost\n"[..],
                "hostname could not be resolved",
                true,
            ),
            (
                Some(127),
                &b"bash: se: command not found\n"[..],
                "SSH authorization refused",
                true,
            ),
            (
                Some(1),
                &b"se: cannot reach local host socket: Connection refused (os error 111)\n"[..],
                "SSH authorization refused",
                true,
            ),
        ] {
            let error = authorization_refusal(exit_code, stderr);
            let se_types::Detail::ListenerUnavailable(detail) = error.body.detail() else {
                panic!(
                    "expected listener-unavailable, got {:?}",
                    error.body.detail()
                );
            };
            assert!(
                detail.reason.contains(expect_reason),
                "exit={exit_code:?} stderr={:?} reason={}",
                String::from_utf8_lossy(stderr),
                detail.reason
            );
            if forbid_off {
                assert!(
                    !detail.reason.contains("off or unreachable"),
                    "stderr={:?} reason={}",
                    String::from_utf8_lossy(stderr),
                    detail.reason
                );
                assert!(
                    !detail.next_step.contains("powered on"),
                    "stderr={:?} next_step={}",
                    String::from_utf8_lossy(stderr),
                    detail.next_step
                );
            }
        }
    }
}
