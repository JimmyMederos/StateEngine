//! Pre-open and pre-send refusals must honestly report `committed: "no"`, while
//! post-send/post-commit uncertain failures remain `committed: "unknown"`.
#[path = "../../test-support/directory.rs"]
mod cleanup_directory;
#[path = "../../test-support/executable.rs"]
mod executable;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use executable::ExecutableCommand;
use se_types::{Code, ErrorCommitted};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn std::error::Error>>;

fn fresh_case_root(
    label: &str,
) -> Result<(PathBuf, cleanup_directory::PrivateDirectory), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!(
        "se-test-pre-open-{label}-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir(&root)?;
    let owner = cleanup_directory::PrivateDirectory::for_case(root.clone());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    }
    Ok((root, owner))
}

fn make_unprotected_dir(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o777))?;
    }
    Ok(())
}

fn se_command(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
    command.arg("--json").arg("--home").arg(home);
    for name in [
        "SE_HOME",
        "SE_PROJECT",
        "SE_CONFIG",
        "SE_LOG",
        "SE_SESSION",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
    ] {
        command.env_remove(name);
    }
    provider_home::for_state(&mut command, home);
    command
}

fn run_json_refusal(
    command: &mut Command,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let output = command.output_executable()?;
    assert!(
        !output.status.success(),
        "expected refusal, got success: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|error| {
        format!(
            "invalid JSON error output ({error}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    assert_eq!(value["schema"], "se.error/v1", "{value}");
    Ok(value)
}

/// Protects: pre-open commands pointed at an ordinary empty unprotected
/// directory refuse fail-closed with `LocationUnsafe` and `committed: "no"`,
/// leave zero files behind, do not mutate directory protection, and guide the
/// user to initialize it.
#[test]
fn unprotected_empty_home_refuses_pre_open_commands_with_committed_no() -> Check {
    let (root, owner) = fresh_case_root("empty")?;
    let home = root.join("empty-unprotected");
    make_unprotected_dir(&home)?;
    #[cfg(unix)]
    let before_mode = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(&home)?.mode()
    };
    #[cfg(windows)]
    assert!(
        se_proc::is_empty_unprotected_user_home(&home),
        "ordinary Windows temp dir should lack protected DACL before test"
    );

    let se_bin = env!("CARGO_BIN_EXE_se");
    let cases: Vec<Vec<&str>> = vec![
        vec!["config", "get", "delegation.allow"],
        vec!["config", "set", "delegation.allow", "true"],
        vec!["config", "list"],
        vec!["harness", "add", "custom-acp", "--command", se_bin],
        vec!["status", "--all"],
        vec!["status"],
        vec!["up"],
        vec!["agent", "list"],
    ];

    for args in cases {
        let mut cmd = se_command(&home);
        cmd.args(&args);
        let value = run_json_refusal(&mut cmd)?;
        assert_eq!(
            value["code"], "state-conflict",
            "args={args:?} value={value}"
        );
        assert_eq!(value["committed"], "no", "args={args:?} value={value}");
        let message = value["message"].as_str().unwrap_or("");
        assert!(
            message.contains("LocationUnsafe"),
            "args={args:?} lost LocationUnsafe cause: {value}"
        );
        let remedy = value["remedy"]["text"].as_str().unwrap_or("");
        assert!(
            remedy.contains("empty")
                && remedy.contains("init")
                && remedy.contains("nothing was written"),
            "args={args:?} missing helpful empty-home init guidance: {value}"
        );
        #[cfg(unix)]
        assert!(
            remedy.contains("chmod 0700"),
            "args={args:?} missing Unix chmod 0700 recovery step: {value}"
        );
        assert_eq!(
            fs::read_dir(&home)?.count(),
            0,
            "args={args:?} wrote files into unprotected empty directory"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                fs::symlink_metadata(&home)?.mode(),
                before_mode,
                "args={args:?} mutated directory mode"
            );
        }
        #[cfg(windows)]
        assert!(
            se_proc::is_empty_unprotected_user_home(&home),
            "args={args:?} mutated Windows directory DACL"
        );
    }

    owner.finish(Ok(()))
}

/// Protects: an unprotected directory that already holds files still refuses
/// with `committed: "no"`, preserves its files, and keeps the standard native
/// ownership/protection recovery advice instead of treating it as empty.
#[test]
fn unprotected_nonempty_home_keeps_custody_recovery_and_committed_no() -> Check {
    let (root, owner) = fresh_case_root("nonempty")?;
    let home = root.join("nonempty-unprotected");
    fs::create_dir(&home)?;
    let sentinel = home.join("existing-state");
    fs::write(&sentinel, b"retain original state")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o777))?;
    }

    let cases: Vec<Vec<&str>> = vec![
        vec!["config", "get", "delegation.allow"],
        vec!["config", "set", "delegation.allow", "true"],
        vec!["status", "--all"],
        vec!["init"],
    ];

    for args in cases {
        let mut cmd = se_command(&home);
        cmd.args(&args);
        let value = run_json_refusal(&mut cmd)?;
        assert_eq!(
            value["code"], "state-conflict",
            "args={args:?} value={value}"
        );
        assert_eq!(value["committed"], "no", "args={args:?} value={value}");
        let message = value["message"].as_str().unwrap_or("");
        assert!(
            message.contains("LocationUnsafe"),
            "args={args:?} lost LocationUnsafe cause: {value}"
        );
        let remedy = value["remedy"]["text"].as_str().unwrap_or("");
        assert!(
            remedy.contains("restore native ownership/protection"),
            "args={args:?} lost custody recovery advice: {value}"
        );
        assert!(
            !remedy.contains("directory is empty"),
            "args={args:?} misclassified non-empty directory as empty: {value}"
        );
        assert_eq!(fs::read(&sentinel)?, b"retain original state");
        assert_eq!(fs::read_dir(&home)?.count(), 1);
    }

    owner.finish(Ok(()))
}

/// Protects: bootstrap refusals (file-valued home, missing explicit SE_CONFIG)
/// report `committed: "no"` before any store or config mutation begins.
#[test]
fn bootstrap_and_config_failures_refuse_with_committed_no() -> Check {
    let (root, owner) = fresh_case_root("bootstrap")?;
    let file_home = root.join("not-a-dir");
    fs::write(&file_home, b"regular file")?;
    let mut cmd = se_command(&file_home);
    cmd.args(["status", "--all"]);
    let file_err = run_json_refusal(&mut cmd)?;
    assert_eq!(file_err["code"], "source-unreadable", "{file_err}");
    assert_eq!(file_err["committed"], "no", "{file_err}");

    let absent_home = root.join("absent-home");
    let missing_config = root.join("does-not-exist.toml");
    let mut cmd = se_command(&absent_home);
    cmd.env("SE_CONFIG", &missing_config);
    cmd.args(["config", "get", "delegation.allow"]);
    let cfg_err = run_json_refusal(&mut cmd)?;
    assert_eq!(cfg_err["code"], "source-unreadable", "{cfg_err}");
    assert_eq!(cfg_err["committed"], "no", "{cfg_err}");

    owner.finish(Ok(()))
}

/// Protects: pre-send IPC connection failures report `committed: "no"` because
/// no request bytes were transmitted to a host.
#[test]
fn pre_send_ipc_connect_refusal_reports_committed_no() -> Check {
    use se_host::client::{BlockingIpcClient, ClientOptions, lease::ClientCredential};
    use se_types::{
        BootId, Generation, HostEpoch, HostGeneration, MachineId, NativePath, ProcessFields,
        ProcessInstance, Secret, Sha256, StartIdentity,
    };
    use std::{
        num::NonZeroU32,
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };

    let (root, owner_dir) = fresh_case_root("ipc")?;
    let missing_address = {
        #[cfg(unix)]
        {
            se_host::IpcEndpoint::UnixSocket(NativePath::from_local(root.join("missing.sock"))?)
        }
        #[cfg(windows)]
        {
            let _ = &root;
            se_host::IpcEndpoint::WindowsPipe(format!(
                r"\\.\pipe\se-test-missing-{}-{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
            ))
        }
    };
    let process = ProcessInstance::from_observation(ProcessFields {
        machine: MachineId::new("machine-test")?,
        boot: BootId::new("boot-test")?,
        pid: NonZeroU32::new(1).ok_or("nonzero pid")?,
        started: StartIdentity::Linux { start_ticks: 1 },
        executable: NativePath::from_local(PathBuf::from(env!("CARGO_BIN_EXE_se")))?,
        argv_sha256: Sha256::from_bytes([1; 32]),
    })?;
    let endpoint = se_host::EndpointRecord {
        schema: 1,
        address: missing_address,
        epoch: HostEpoch {
            owner: process,
            generation: HostGeneration::new(1)?,
        },
        generation: Generation::new(1)?,
        kind: se_host::HostKind::Standalone,
        listener_port: None,
        api: se_types::API_VERSION,
        package_version: "0.1.5".into(),
        image_sha256: Sha256::from_bytes([2; 32]),
    };
    let options = ClientOptions {
        expected_generation: Some(Generation::new(1)?),
        timeout: Duration::from_secs(2),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let connect_err = match BlockingIpcClient::connect_authenticated(
        &endpoint,
        ClientCredential::Machine(Secret::new(vec![7; 32])?),
        NonZeroU32::new(64 * 1024).ok_or("nonzero reply budget")?,
        &options,
    ) {
        Ok(_) => return Err("connect to missing endpoint unexpectedly succeeded".into()),
        Err(error) => error,
    };
    assert_eq!(connect_err.code(), Code::IpcUnavailable, "{connect_err}");
    assert_eq!(
        connect_err.committed(),
        ErrorCommitted::No,
        "pre-send IPC connect failure must report committed: no"
    );
    owner_dir.finish(Ok(()))
}

/// Protects: genuinely uncertain post-send/post-commit errors still report
/// `committed: "unknown"`, ensuring `ErrorCommitted::No` is not over-broadened.
#[test]
fn uncertain_post_send_and_generic_store_errors_stay_unknown() -> Check {
    use se_host::client::operation::uncertain;
    use se_store::{StoreDetail, StoreError, StoreErrorCode};
    use se_types::{IdempotencyKey, Remedy, Retry, SeError};

    let key = IdempotencyKey::new("k-post-send-uncertain")?;
    let keyed_uncertain = uncertain(
        Some(&("msg.send".into(), key)),
        SeError::new(se_types::Detail::IpcUnavailable(
            se_types::details::IpcUnavailable {
                endpoint: "protected local endpoint".into(),
                reason: "connection dropped after request transmission".into(),
            },
        ))
        .with_committed(ErrorCommitted::No),
    );
    assert_eq!(keyed_uncertain.code(), Code::CommitOutcomeUnknown);
    assert_eq!(keyed_uncertain.committed(), ErrorCommitted::Unknown);

    let unkeyed_uncertain = uncertain(
        None,
        SeError::invalid("reply", "valid frame").with_committed(ErrorCommitted::No),
    );
    assert_eq!(unkeyed_uncertain.committed(), ErrorCommitted::Unknown);

    for code in [
        StoreErrorCode::CommitOutcomeUnknown,
        StoreErrorCode::Busy,
        StoreErrorCode::DiskFull,
        StoreErrorCode::LocationUnsafe,
    ] {
        let mapped = se_core::store_error::store_error(&StoreError {
            code,
            cause: "simulated failure".into(),
            detail: StoreDetail::None,
            remedy: Remedy {
                text: "Retry after inspecting state.".into(),
                command: None,
            },
            retry: Retry::Never,
        });
        assert_eq!(
            mapped.committed(),
            ErrorCommitted::Unknown,
            "generic store_error({code:?}) must remain unknown outside explicit pre-open boundaries"
        );
    }
    Ok(())
}
