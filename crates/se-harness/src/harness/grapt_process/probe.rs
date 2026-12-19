use super::{incompatible, unreadable};
use crate::Deadline;
use se_types::Result;
use serde_json::Value;
use std::{ffi::OsString, process::Stdio};
use tokio::io::AsyncReadExt;

pub async fn version(
    cli: se_proc::NativeExecutableInvocation,
    deadline: &Deadline,
) -> Result<String> {
    let bytes = command(cli, &["--version".into()], deadline).await?;
    let value = std::str::from_utf8(&bytes)
        .map_err(|_| incompatible("the CLI version is not UTF-8"))?
        .trim();
    if !(value.starts_with("secode ") || value.starts_with("grapt "))
        || value.len() > 4096
        || value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(incompatible(
            "the CLI version has an unsupported shape or exceeds four KiB",
        ));
    }
    Ok(value.to_owned())
}

/// Grapt names these schemas under its current or pre-rename namespace.
fn require_schemas(value: &Value) -> Result<()> {
    for (pointer, name) in [
        ("/schema", "external-host-capabilities.v1"),
        ("/service/readiness/schema", "product.ready.v2"),
    ] {
        if !se_types::Provider::Grapt
            .owns_schema(value.pointer(pointer).and_then(Value::as_str), name)
        {
            return Err(incompatible(format!(
                "required capability {pointer} is missing or incompatible"
            )));
        }
    }
    Ok(())
}

pub async fn capabilities(
    server: se_proc::NativeExecutableInvocation,
    deadline: &Deadline,
) -> Result<Value> {
    let bytes = command(server, &["--external-host-capabilities".into()], deadline).await?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
        incompatible("the server did not return a readable external-host capability object")
    })?;
    require_schemas(&value)?;
    for (pointer, expected) in [
        ("/external_host", serde_json::json!(true)),
        ("/stateengine/owner", serde_json::json!("external")),
        (
            "/stateengine/embedded_owner_composed",
            serde_json::json!(false),
        ),
        (
            "/stateengine/configured_mcp_transports",
            serde_json::json!("unchanged"),
        ),
        (
            "/service/argv",
            serde_json::json!([
                "serve-service",
                "--service",
                "<profile>",
                "--port",
                "0",
                "--external-host"
            ]),
        ),
        (
            "/service/profile_init_argv",
            serde_json::json!(["init-profile", "--service", "<new-absolute-profile>"]),
        ),
        (
            "/service/readiness/file",
            serde_json::json!("serve-ready.json"),
        ),
        (
            "/service/readiness/endpoint_field",
            serde_json::json!("observed_endpoint"),
        ),
        (
            "/service/readiness/authenticated_health_path",
            serde_json::json!("/api/health"),
        ),
        ("/initial_input/key_type", serde_json::json!("MessageId")),
        (
            "/initial_input/cli_argument",
            serde_json::json!("--input-id"),
        ),
        (
            "/initial_input/acceptance_path",
            serde_json::json!("/api/session/{sessionID}/input/{messageID}"),
        ),
        (
            "/initial_input/uncertain_write",
            serde_json::json!("pending-no-replay"),
        ),
        (
            "/native_notice/offer_path",
            serde_json::json!("/api/session/{sessionID}/stateengine/notice"),
        ),
        (
            "/native_notice/binding_path",
            serde_json::json!("/api/session/{sessionID}/stateengine/notice"),
        ),
        (
            "/native_notice/acceptance_path",
            serde_json::json!("/api/session/{sessionID}/input/{messageID}"),
        ),
        ("/native_notice/offer_method", serde_json::json!("POST")),
        ("/native_notice/message_limit", serde_json::json!(32)),
        ("/native_notice/body_delivery", serde_json::json!(false)),
    ] {
        if value.pointer(pointer) != Some(&expected) {
            return Err(incompatible(format!(
                "required capability {pointer} is missing or incompatible"
            )));
        }
    }
    let signals = value
        .pointer("/service/shutdown")
        .and_then(Value::as_array)
        .ok_or_else(|| incompatible("service shutdown capabilities are absent"))?;
    let signal = if cfg!(windows) { "Ctrl+C" } else { "SIGINT" };
    if !signals.iter().any(|found| found.as_str() == Some(signal)) {
        return Err(incompatible(
            "the service does not advertise supported native cancellation",
        ));
    }
    Ok(value)
}

pub fn supports_resume(value: &Value) -> bool {
    value.pointer("/native_notice/resume")
        == Some(&serde_json::json!({
            "method":"POST", "path":"/api/session/{sessionID}/stateengine/resume",
            "fences":["service","targetID","binding","holdID"],
            "admits_input":false,"starts_execution":false
        }))
}

/// Short, finite read-only commands. Service/client creation uses the native
/// coordinator arena instead. Output is bounded before parsing or diagnostics.
pub async fn command(
    executable: se_proc::NativeExecutableInvocation,
    arguments: &[OsString],
    deadline: &Deadline,
) -> Result<Vec<u8>> {
    command_with_environment(executable, arguments, &[], deadline).await
}

pub async fn command_with_environment(
    executable: se_proc::NativeExecutableInvocation,
    arguments: &[OsString],
    environment: &[(OsString, OsString)],
    deadline: &Deadline,
) -> Result<Vec<u8>> {
    deadline.remaining()?;
    let (command, creation) = executable
        .command()
        .map_err(|e| unreadable("Grapt command image custody", e))?;
    deadline.remaining()?;
    let mut child = crate::child_io::spawn(
        tokio::process::Command::from(command)
            .args(arguments)
            .env_clear()
            .envs(
                super::provider_environment()
                    .into_iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case("SSH_AUTH_SOCK")),
            )
            .envs(
                environment
                    .iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case("SSH_AUTH_SOCK"))
                    .cloned(),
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
    .map_err(|e| unreadable("Grapt command", e))?;
    // Creation has completed while custody is still held. Release Windows
    // exclusion before waiting for the command, so provider updates can proceed.
    let readback = executable
        .validate()
        .map_err(|e| unreadable("Grapt executed image readback", e));
    drop(creation);
    #[cfg(windows)]
    drop(executable);
    // Interpreters can open the retained script after their initial exec;
    // these read-only Unix descriptors do not exclude package updates.
    #[cfg(not(windows))]
    let _executable = executable;
    if let Err(cause) = readback {
        let cleanup = child.kill().await;
        return Err(unreadable(
            "Grapt command image",
            format!("{cause}; direct-child cleanup: {cleanup:?}"),
        ));
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| unreadable("Grapt command", "stdout custody is absent"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| unreadable("Grapt command", "stderr custody is absent"))?;
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline.at()), async {
        tokio::try_join!(bounded(stdout), bounded(stderr), async {
            child
                .wait()
                .await
                .map_err(|e| unreadable("Grapt command exit", e))
        })
    })
    .await;
    match result {
        Ok(Ok((output, _, status))) if status.success() => {
            #[cfg(target_os = "macos")]
            _executable
                .validate()
                .map_err(|e| unreadable("Grapt executed image readback", e))?;
            Ok(output)
        }
        Ok(Ok((_, _, status))) => Err(incompatible(format!(
            "selected native command exited with {status}"
        ))),
        failed => {
            let cleanup = child.kill().await;
            Err(unreadable(
                "Grapt command",
                format!(
                    "probe failed or exceeded its bound: {failed:?}; direct-child cleanup: {cleanup:?}"
                ),
            ))
        }
    }
}
async fn bounded(stream: impl tokio::io::AsyncRead + Unpin) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stream
        .take(65537)
        .read_to_end(&mut bytes)
        .await
        .map_err(|e| unreadable("Grapt command output", e))?;
    if bytes.len() > 65536 {
        return Err(unreadable("Grapt command output", "output exceeds 64 KiB"));
    }
    Ok(bytes)
}
