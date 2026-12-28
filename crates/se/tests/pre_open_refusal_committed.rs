//! Pre-open and pre-send refusals must honestly report `committed: "no"`, while
//! post-send, post-publish, and post-commit failures never falsely claim `"no"`.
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

fn count_dir_entries(path: &Path) -> std::io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(path)? {
        let _ = entry?;
        count += 1;
    }
    Ok(count)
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

fn run_json_ok(command: &mut Command) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let output = command.output_executable()?;
    assert!(
        output.status.success(),
        "expected success, got refusal: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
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

fn init_test_home(home: &Path, repo: &Path, no_config_write: bool) -> Check {
    fs::create_dir_all(repo)?;
    let mut cmd = se_command(home);
    cmd.args(["init", "--repo"]);
    cmd.arg(repo);
    if no_config_write {
        cmd.arg("--no-config-write");
    }
    let _ = run_json_ok(&mut cmd)?;
    Ok(())
}

/// Protects: pre-open commands pointed at an ordinary empty unprotected
/// directory refuse fail-closed with `LocationUnsafe` and `committed: "no"`,
/// leave zero files behind, do not mutate directory protection, and guide the
/// user to initialize it.
#[test]
fn unprotected_empty_home_refuses_pre_open_commands_with_committed_no() -> Check {
    #[cfg(windows)]
    se_proc::initialize_file_creation_owner()?;

    let (root, owner) = fresh_case_root("empty")?;
    let home = root.join("empty-unprotected");
    make_unprotected_dir(&home)?;
    #[cfg(unix)]
    let before_mode = {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(&home)?.mode()
    };
    #[cfg(windows)]
    let before_protection = {
        assert!(
            se_proc::is_empty_unprotected_user_home(&home),
            "ordinary Windows temp dir should lack protected DACL before test"
        );
        se_proc::PermissionRepairPin::open(&home)?
            .ok_or("expected Windows repair pin for empty home")?
            .snapshot()
            .protection
            .clone()
    };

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
            count_dir_entries(&home)?,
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
        {
            let after_protection = se_proc::PermissionRepairPin::open(&home)?
                .ok_or("expected Windows repair pin after refusal")?
                .snapshot()
                .protection
                .clone();
            assert_eq!(
                after_protection, before_protection,
                "args={args:?} mutated Windows directory DACL"
            );
        }
    }

    owner.finish(Ok(()))
}

/// Protects: an unprotected directory that already holds files still refuses
/// with `committed: "no"`, preserves its files, and keeps the standard native
/// ownership/protection recovery advice instead of treating it as empty.
#[test]
fn unprotected_nonempty_home_keeps_custody_recovery_and_committed_no() -> Check {
    #[cfg(windows)]
    se_proc::initialize_file_creation_owner()?;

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
        assert_eq!(count_dir_entries(&home)?, 1);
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
    let started = {
        #[cfg(target_os = "linux")]
        {
            StartIdentity::Linux { start_ticks: 1 }
        }
        #[cfg(target_os = "macos")]
        {
            StartIdentity::Macos {
                start_seconds: 1,
                start_micros: 0,
            }
        }
        #[cfg(windows)]
        {
            StartIdentity::Windows {
                creation_filetime: std::num::NonZeroU64::new(1).ok_or("nonzero filetime")?,
            }
        }
    };
    let process = ProcessInstance::from_observation(ProcessFields {
        machine: MachineId::new("machine-test")?,
        boot: BootId::new("boot-test")?,
        pid: NonZeroU32::new(1).ok_or("nonzero pid")?,
        started,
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

/// Protects: failed replay continuations inside planning keep `committed: "yes"`
/// (never overwritten to `"no"`), and unreadable receipt lookups keep
/// `committed: "unknown"` (never overwritten to `"no"`).
#[test]
fn replay_continuation_and_unreadable_receipt_preserve_honest_committed() -> Check {
    let (root, owner) = fresh_case_root("replay")?;
    let home = root.join("home");
    let repo = root.join("repo");
    init_test_home(&home, &repo, true)?;

    let mut seat_cmd = se_command(&home);
    seat_cmd.args(["agent", "add", "seat", "--external"]);
    let _ = run_json_ok(&mut seat_cmd)?;

    let mut send_cmd = se_command(&home);
    send_cmd.args(["msg", "send", "seat", "first"]);
    let sent = run_json_ok(&mut send_cmd)?;
    let msg_id = sent["message_id"]
        .as_str()
        .ok_or("msg send output missing message_id")?
        .to_owned();

    let mut dismiss_cmd = se_command(&home);
    dismiss_cmd.args(["--as", "seat", "msg", "dismiss", &msg_id]);
    let _ = run_json_ok(&mut dismiss_cmd)?;

    let mut rename_unknown = se_command(&home);
    rename_unknown.args([
        "--key",
        "k-replay-unknown",
        "agent",
        "rename",
        "main",
        "worker-a",
    ]);
    let _ = run_json_ok(&mut rename_unknown)?;

    let db = rusqlite::Connection::open(home.join("state.db"))?;
    // Set an unformattable negative recorded_at_us on the MessageDismissed
    // event while keeping its operation receipt intact so operation_receipt
    // returns Read::Present and message_mark::committed fails on timestamp
    // formatting inside planning (upgrading to committed: yes).
    db.execute_batch(
        "DROP TRIGGER IF EXISTS events_no_update; DROP TRIGGER IF EXISTS operation_events_no_delete;",
    )?;
    let updated = db.execute(
        "UPDATE events SET recorded_at_us = -1 WHERE seq IN (SELECT oe.event_seq FROM operations o JOIN operation_events oe ON oe.operation_id = o.operation_id WHERE o.request_key LIKE 'message.mark.%')",
        [],
    )?;
    assert_eq!(updated, 1, "expected exactly one MessageDismissed event");
    db.execute(
        "DELETE FROM operation_events WHERE operation_id IN (SELECT operation_id FROM operations WHERE request_key = 'k-replay-unknown')",
        [],
    )?;
    drop(db);

    let mut replay_yes = se_command(&home);
    replay_yes.args(["--as", "seat", "msg", "dismiss", &msg_id]);
    let yes_err = run_json_refusal(&mut replay_yes)?;
    assert_eq!(
        yes_err["committed"], "yes",
        "failed replay readback after receipt lookup must report committed: yes: {yes_err}"
    );

    let mut replay_unknown = se_command(&home);
    replay_unknown.args([
        "--key",
        "k-replay-unknown",
        "agent",
        "rename",
        "main",
        "worker-a",
    ]);
    let unknown_err = run_json_refusal(&mut replay_unknown)?;
    assert_eq!(
        unknown_err["committed"], "unknown",
        "unreadable receipt lookup must stay committed: unknown: {unknown_err}"
    );

    owner.finish(Ok(()))
}

/// Protects: direct write failure occurring AFTER `config.toml` has already been
/// published by catalog harness preparation does not falsely claim `committed: "no"`.
#[test]
fn post_config_publish_direct_failure_does_not_claim_committed_no() -> Check {
    let (root, owner) = fresh_case_root("config-pub")?;
    let home = root.join("home");
    let repo = root.join("repo");
    init_test_home(&home, &repo, true)?;
    let config_path = home.join("config.toml");
    assert!(
        !config_path.exists(),
        "--no-config-write init should leave config.toml absent"
    );

    let bin_dir = root.join("fake-bin");
    fs::create_dir_all(&bin_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stub = bin_dir.join("goose");
        fs::write(&stub, "#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(windows)]
    {
        let stub = bin_dir.join("goose.exe");
        fs::copy(env!("CARGO_BIN_EXE_se"), &stub)?;
    }
    let path_var = match std::env::var_os("PATH") {
        Some(existing) => std::env::join_paths(
            std::iter::once(bin_dir.clone()).chain(std::env::split_paths(&existing)),
        )?,
        None => std::env::join_paths(std::iter::once(bin_dir.clone()))?,
    };

    let mut cmd = se_command(&home);
    cmd.env("PATH", path_var);
    cmd.args([
        "--key",
        "k-dup-after-publish",
        "agent",
        "add",
        "main",
        "--harness",
        "goose",
    ]);
    let refusal = run_json_refusal(&mut cmd)?;
    let published = fs::read_to_string(&config_path)?;
    assert!(
        published.contains("[harnesses.goose]"),
        "expected config.toml to have been published before agent.create planning: {published}"
    );
    assert_ne!(
        refusal["committed"], "no",
        "refusal after config.toml publish must not claim committed: no: {refusal}"
    );

    owner.finish(Ok(()))
}

#[cfg(unix)]
fn serve_one_live_config_call(
    listener: &std::os::unix::net::UnixListener,
    endpoint: &se_host::EndpointRecord,
    reply_error: Option<se_types::SeError>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use se_host::{
        CAPABILITY_ERRORS_COMMITTED, IpcResponse, IpcResult, ServerChallenge, ServerHello,
        client::{auth, wire},
    };
    use std::{
        io::{Read, Write},
        num::NonZeroU32,
    };

    let (mut stream, _) = listener.accept()?;
    let challenge = ServerChallenge {
        version: endpoint.api,
        epoch: endpoint.epoch.clone(),
        nonce: [9; 32],
        image_sha256: endpoint.image_sha256,
    };
    stream.write_all(auth::encode_challenge(&challenge)?.as_bytes())?;
    stream.flush()?;

    let read_frame = |s: &mut std::os::unix::net::UnixStream| -> std::io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        s.read_exact(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        s.read_exact(&mut body)?;
        Ok(body)
    };
    let _client_hello = read_frame(&mut stream)?;
    let hello = ServerHello {
        version: endpoint.api,
        epoch: endpoint.epoch.clone(),
        generation: endpoint.generation,
        maximum_reply_bytes: NonZeroU32::new(64 * 1024).ok_or("nonzero reply cap")?,
        lease: None,
        package_version: Some(endpoint.package_version.clone()),
        store_id: None,
        capabilities: Some(vec![CAPABILITY_ERRORS_COMMITTED.into()]),
    };
    stream.write_all(auth::encode_server_hello(&hello)?.as_bytes())?;
    stream.flush()?;

    let _request_frame = read_frame(&mut stream)?;
    if let Some(error) = reply_error {
        let response = IpcResponse {
            version: endpoint.api,
            request_id: 1,
            generation: endpoint.generation,
            result: IpcResult::Error(se_types::ErrorEnvelope::new(
                error.body,
                &se_types::RenderCx::default(),
            )?),
        };
        let bytes = wire::encode_response(&response, wire::MAX_FRAME_BYTES)?;
        stream.write_all(bytes.as_bytes())?;
        stream.flush()?;
    }
    Ok(())
}

/// Protects: live config reads (`se config get delegation.*` / `se config list`)
/// do NOT wrap `ipc::forward` in `ErrorCommitted::No`, so post-send dropped
/// replies stay `committed: "unknown"` and authoritative host errors preserve
/// their exact `committed` value.
#[cfg(unix)]
fn fresh_short_socket_root(
    label: &str,
) -> Result<(PathBuf, cleanup_directory::PrivateDirectory), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    #[cfg(target_os = "macos")]
    let base = PathBuf::from("/private/tmp");
    #[cfg(not(target_os = "macos"))]
    let base = PathBuf::from("/tmp");
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() & 0xffff_ffff;
    let root = base.join(format!("se-{label}-{}-{nanos:x}", std::process::id()));
    fs::create_dir(&root)?;
    let owner = cleanup_directory::PrivateDirectory::for_case(root.clone());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    Ok((root, owner))
}

#[cfg(unix)]
#[test]
fn live_config_read_preserves_unknown_on_post_send_drop_and_host_error() -> Check {
    use se_types::{
        BootId, Generation, HostEpoch, HostGeneration, MachineId, NativePath, ProcessFields,
        ProcessInstance, Sha256,
    };
    use std::{num::NonZeroU32, os::unix::fs::PermissionsExt};

    let (root, owner) = fresh_short_socket_root("lc")?;
    let home = root.join("home");
    let repo = root.join("repo");
    init_test_home(&home, &repo, true)?;

    let self_peer = se_proc::native_ipc::observe_ipc_self()?;
    let sock_path = home.join("ipc.sock");
    let native_ep = se_proc::native_ipc::NativeUnixEndpoint::bind(&sock_path)?;
    let listener = native_ep.reactor_listener()?;
    listener.set_nonblocking(false)?;

    let process = ProcessInstance::from_observation(ProcessFields {
        machine: MachineId::new("machine-live-cfg")?,
        boot: BootId::new("boot-live-cfg")?,
        pid: NonZeroU32::new(self_peer.pid()).ok_or("nonzero self pid")?,
        started: self_peer.started().clone(),
        executable: self_peer.image().clone(),
        argv_sha256: Sha256::from_bytes([3; 32]),
    })?;
    let endpoint = se_host::EndpointRecord {
        schema: 1,
        address: se_host::IpcEndpoint::UnixSocket(NativePath::from_local(sock_path)?),
        epoch: HostEpoch {
            owner: process,
            generation: HostGeneration::new(1)?,
        },
        generation: Generation::new(1)?,
        kind: se_host::HostKind::Standalone,
        listener_port: None,
        api: se_types::API_VERSION,
        package_version: env!("CARGO_PKG_VERSION").into(),
        image_sha256: self_peer.image_sha256(),
    };
    let endpoint_path = home.join("endpoint.json");
    let encoded = se_host::client::endpoint::encode_endpoint(&endpoint)?;
    fs::write(&endpoint_path, encoded.as_bytes())?;
    fs::set_permissions(&endpoint_path, fs::Permissions::from_mode(0o600))?;

    let ep_clone = endpoint.clone();
    let server = std::thread::spawn(move || -> Result<(), String> {
        serve_one_live_config_call(&listener, &ep_clone, None).map_err(|e| e.to_string())?;
        let host_err = se_core::scope::unreadable("simulated host reply", "post-commit host error")
            .with_committed(ErrorCommitted::Yes);
        serve_one_live_config_call(&listener, &ep_clone, Some(host_err))
            .map_err(|e| e.to_string())?;
        Ok(())
    });

    let mut drop_cmd = se_command(&home);
    drop_cmd.args(["config", "get", "delegation.allow"]);
    let drop_err = run_json_refusal(&mut drop_cmd)?;
    assert_eq!(
        drop_err["committed"], "unknown",
        "post-send dropped reply on live config read must report committed: unknown: {drop_err}"
    );

    let mut host_cmd = se_command(&home);
    host_cmd.args(["config", "get", "delegation.allow"]);
    let host_err = run_json_refusal(&mut host_cmd)?;
    assert_eq!(
        host_err["committed"], "yes",
        "authoritative host error on live config read must preserve host committed value: {host_err}"
    );

    server
        .join()
        .map_err(|_| "listener thread panicked")?
        .map_err(|e| format!("listener thread failed: {e}"))?;
    drop(native_ep);
    owner.finish(Ok(()))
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
