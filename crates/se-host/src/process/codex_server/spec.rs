//! Launch specification for the shared Codex app-server process.
use crate::{client::lease::Deadline, process::events};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Only a witnessed exit is equivalent to a server dying during the socket
/// wait. The original root record remains available to idle and shutdown cleanup.
pub(super) fn launch_error(cause: se_proc::ProcError) -> se_types::SeError {
    if matches!(
        cause.detail.as_ref(),
        se_proc::ProcErrorDetail::ExitedBeforeImage { .. }
    ) {
        return super::socket::exited_before_socket();
    }
    super::error("Codex shared server launch", cause)
}

/// Allocate a fresh native launch reservation for the shared Codex server.
pub(super) fn codex_reservation(
    host: se_proc::HostInstanceId,
    owner: &se_proc::ProcessIdentity,
    generation: se_proc::GenerationId,
) -> se_types::Result<se_proc::LaunchReservation> {
    let mut bytes = [0; 10];
    se_proc::fill_entropy(&mut bytes).map_err(|e| super::error("Codex server lifecycle", e))?;
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| super::error("Codex server clock", e))?;
    let lifecycle = se_types::LifecycleId::from_parts(created.as_millis() as u64, bytes)?;
    let mut nonce = [0; 16];
    se_proc::fill_entropy(&mut nonce).map_err(|e| super::error("Codex server scope", e))?;
    Ok(se_proc::LaunchReservation {
        format_version: 1,
        lifecycle,
        host,
        owner: owner.clone(),
        generation,
        scope_nonce: nonce,
        parent: if cfg!(windows) {
            se_proc::ReservationParent::Windows
        } else if cfg!(target_os = "macos") {
            se_proc::ReservationParent::MacOs
        } else {
            se_proc::ReservationParent::LinuxTracked
        },
        created_at_unix_ns: created.as_nanos(),
    })
}

/// What the server needs from the launch that first asks for it.
pub(in crate::process) struct ServerLaunch {
    pub executable: PathBuf,
    /// Arguments before the server's own, such as an alias supervisor's.
    pub prefix: Vec<OsString>,
    pub environment: Vec<(OsString, OsString)>,
    pub windows_sandbox: Option<&'static str>,
}

/// The stock server on this home's scoped control socket, in its own scope.
pub(super) fn codex_server_spec(
    lifecycle: se_types::LifecycleId,
    generation: se_proc::GenerationId,
    login: &Path,
    control: &Path,
    launch: ServerLaunch,
    scratch: &Path,
    deadline: &Deadline,
) -> se_types::Result<se_proc::LaunchSpec> {
    let listen = control.to_str().ok_or_else(|| {
        se_types::SeError::invalid("Codex control socket", "a UTF-8 control socket path")
    })?;
    let mut environment = launch.environment;
    environment.retain(|(key, _)| {
        !["TMPDIR", "TMP", "TEMP"]
            .iter()
            .any(|name| key.to_string_lossy().eq_ignore_ascii_case(name))
    });
    for name in ["TMPDIR", "TMP", "TEMP"] {
        environment.push((name.into(), scratch.as_os_str().to_owned()));
    }
    let mut arguments = launch.prefix;
    if let Some(name) = launch.windows_sandbox {
        arguments.push("-c".into());
        arguments.push(format!("windows.sandbox={}", serde_json::json!(name)).into());
    }
    arguments.extend([
        "app-server".into(),
        "--listen".into(),
        format!("unix://{listen}").into(),
    ]);
    Ok(se_proc::LaunchSpec {
        executable_custody: None,
        lifecycle,
        generation,
        executable: launch.executable,
        arguments,
        cwd: login.to_owned(),
        environment: se_proc::Environment {
            entries: environment,
        },
        stdio: se_proc::StandardIo {
            stdin: None,
            stdout: None,
            stderr: None,
        },
        mode: se_proc::LaunchMode::HeadlessPersistent,
        window: None,
        // Each agent's sandbox is set on its own thread; the server's scope
        // only routes its temporary files.
        policy: se_proc::LaunchPolicy {
            containment: se_proc::ContainmentRequirement::BestAvailable,
            writes: se_proc::WritePolicy::ReadOnly {
                scratch: scratch.to_owned(),
            },
            network: se_proc::NetworkPolicy::Allow,
            hardening: se_proc::OptionalHardening::Off,
        },
        deadline: deadline.at(),
        notifications: Arc::new(events::Wake::default()),
    })
}

impl crate::process::LaunchCoordinator {
    pub(super) async fn stop_codex_server(
        &self,
        owner: &Arc<se_proc::OwnedProcess>,
        deadline: &Deadline,
    ) -> se_types::Result<se_proc::StopWitness> {
        use se_proc::{ProcessRuntime, StopDispatch, StopObservation};
        use std::time::Duration;
        let native = self.native.clone();
        let process = owner.clone();
        let generation = self.options.epoch.generation;
        let at = deadline.at();
        // Already exited: its exit is the witness. Otherwise one stop request.
        let first: std::result::Result<se_proc::StopAttempt, se_proc::StopWitness> = self
            .store
            .pool
            .run_owned(deadline, move || {
                if let StopObservation::Complete(witness) = native
                    .witness_exit(&process)
                    .map_err(|e| super::error("Codex shared server exit", e))?
                {
                    return Ok(Err(*witness));
                }
                let prepared = native
                    .prepare_stop(&process, generation, at)
                    .map_err(|e| super::error("Codex shared server stop", e))?;
                native
                    .request_stop(prepared)
                    .map(Ok)
                    .map_err(|e| super::error("Codex shared server stop", e))
            })
            .await?;
        let mut attempt = match first {
            Err(witness) => return Ok(witness),
            Ok(attempt) => attempt,
        };
        attempt
            .dispatch
            .map_err(|e| super::error("Codex shared server stop", e))?;
        loop {
            let native = self.native.clone();
            let (ticket, observed) = self
                .store
                .pool
                .run_owned(deadline, move || {
                    let observed = native
                        .witness_stop(&attempt.ticket)
                        .map_err(|e| super::error("Codex shared server exit", e))?;
                    Ok((attempt.ticket, observed))
                })
                .await?;
            if let StopObservation::Complete(witness) = observed {
                return Ok(*witness);
            }
            attempt = se_proc::StopAttempt {
                ticket,
                dispatch: Ok(StopDispatch::Requested),
            };
            tokio::time::sleep(deadline.remaining()?.min(Duration::from_millis(25))).await;
        }
    }
}
