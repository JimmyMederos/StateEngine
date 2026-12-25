#![cfg(feature = "listener")]
#[path = "support/wave2_host_fixture.rs"]
mod host;
use host::{fixture::*, *};
#[cfg(any(target_os = "linux", windows))]
use se_host::client::BlockingConnection;
#[cfg(any(target_os = "linux", windows))]
use se_host::client::presence::OwnerPresence;
#[cfg(any(target_os = "linux", windows))]
use se_host::external::{
    ActivityState, ExternalApproveOutput, ExternalClaimApproved, ExternalClaimOpenOutput,
    ExternalListOutput, ExternalMailWaitOutput, ExternalRequest, ExternalSessionActivityOutput,
    PendingClaimView,
};
use se_host::{
    client::{
        BlockingIpcClient, ClientOptions, lease::ClientCredential, wire::DEFAULT_REPLY_BYTES,
    },
    external::ExternalClaimBootstrap,
    *,
};
use se_store::*;
use se_types::{AgentId, NativePath, ProjectId};
#[cfg(any(target_os = "linux", windows))]
use se_types::{IdempotencyKey, Secret};
use sha2::{Digest, Sha256};
use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

struct LiveHost {
    rt: tokio::runtime::Runtime,
    endpoint: EndpointRecord,
    stop: LocalStop,
    task: tokio::task::JoinHandle<HostServeExit>,
    home: Fixture,
    external_agent: AgentId,
}

fn reply_limit() -> se_types::Result<NonZeroU32> {
    NonZeroU32::new(DEFAULT_REPLY_BYTES)
        .ok_or_else(|| se_types::SeError::invalid("reply_limit", "reply limit must be non-zero"))
}

fn client_opts(generation: se_types::Generation) -> ClientOptions {
    ClientOptions {
        expected_generation: Some(generation),
        timeout: Duration::from_secs(15),
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

fn spawn_live_host() -> Result<LiveHost, Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    seed(&f)?;
    let external_agent = f.a.clone();
    {
        let (mut direct, lease) = direct(&f)?;
        let events = vec![
            EventBody::PrincipalRegistered {
                principal: Actor::Human(f.owner.clone()),
                kind: PrincipalKind::Human,
                owner: f.owner.clone(),
                created_by: None,
                name: "owner".into(),
                role: String::new(),
                ephemeral: None,
                expected: Expected::Absent,
            },
            EventBody::ProfileSaved {
                agent: external_agent.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Claude,
                    harness: None,
                    model: None,
                    permission: PermissionProfile::WorkspaceWrite,
                    named_profile: "default".into(),
                    effort: None,
                    external: true,
                },
                expected: Expected::Absent,
            },
        ];
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request("seed-external-harness-profile")?),
                events,
            )?,
            &*lease,
        )?;
        direct.close()?;
    }
    let initialized = initialize_host_process()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let mut cfg = start(&f)?;
    cfg.limits.active_connections = positive(16)?;
    cfg.limits.preauth_connections = positive(8)?;
    cfg.limits.parked_mail_waits = positive(8)?;
    cfg.limits.blocking_jobs = positive(8)?;
    let (endpoint, stop, task) = rt.block_on(async {
        let mut runtime =
            HostedRuntime::prepare(initialized, cfg, rt.handle().clone(), &bound()?).await?;
        let stop = runtime.local_stop();
        let listener = runtime.listen(rt.handle().clone(), &bound()?).await?;
        let endpoint = listener.endpoint().clone();
        let task = tokio::spawn(runtime.serve(listener));
        Ok::<_, Box<dyn std::error::Error>>((endpoint, stop, task))
    })?;
    Ok(LiveHost {
        rt,
        endpoint,
        stop,
        task,
        home: f,
        external_agent,
    })
}

#[cfg(any(target_os = "linux", windows))]
fn owner_presence() -> Result<OwnerPresence, Box<dyn std::error::Error>> {
    let peer = se_proc::native_ipc::observe_ipc_self()?;
    let owner = match peer.principal() {
        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
    };
    Ok(serde_json::from_value(serde_json::json!({
        "os_owner": owner,
        "stdin_console": true,
        "stdout_console": true,
        "session_present": false,
        "provider_marker_present": false,
        "outside_agent_tree": true,
    }))?)
}

#[cfg(any(target_os = "linux", windows))]
fn owner_external(
    endpoint: &EndpointRecord,
    req: ExternalRequest,
) -> Result<OperationOutput, Box<dyn std::error::Error>> {
    let opts = client_opts(endpoint.generation);
    let mut conn = BlockingIpcClient::connect_authenticated(
        endpoint,
        ClientCredential::Machine(Secret::new(vec![23; 32])?),
        reply_limit()?,
        &opts,
    )?;
    Ok(conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: Some(owner_presence()?),
            cli_selections: None,
            request: IpcRequest::External(Box::new(req)),
        },
        &opts,
    )?)
}

fn copy_distinct_test_binary(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let src = std::env::current_exe()?;
    let name = if cfg!(windows) {
        "external-harness-helper.exe"
    } else {
        "external-harness-helper"
    };
    let dst = dir.join(name);
    let mut bytes = std::fs::read(&src)?;
    bytes.push(0);
    std::fs::write(&dst, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(dst)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Check {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn write_helper_endpoint(host: &LiveHost, state_dir: &Path) -> Check {
    write_atomic(
        &state_dir.join("helper-endpoint.json"),
        &serde_json::to_vec(&serde_json::json!({
            "project_id": host.home.project,
            "agent_id": host.external_agent,
            "state_dir": state_dir,
            "generation": host.endpoint.generation,
            "address": match &host.endpoint.address {
                IpcEndpoint::UnixSocket(p) => serde_json::json!({ "kind": "unix", "path": p }),
                IpcEndpoint::WindowsPipe(p) => serde_json::json!({ "kind": "windows", "path": p }),
            },
            "epoch": host.endpoint.epoch,
            "package_version": host.endpoint.package_version,
            "image_sha256": host.endpoint.image_sha256,
        }))?,
    )
}

#[cfg(any(target_os = "linux", windows))]
fn wait_for_pending_claim(
    endpoint: &EndpointRecord,
    project: &ProjectId,
) -> Result<PendingClaimView, Box<dyn std::error::Error>> {
    for _ in 0..100 {
        let out = owner_external(
            endpoint,
            ExternalRequest::List {
                project: Some(project.clone()),
            },
        )?;
        let list: ExternalListOutput = serde_json::from_value(out.value)?;
        if let Some(claim) = list.pending_claims.into_iter().next() {
            return Ok(claim);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("helper did not open a pending external claim".into())
}

#[cfg(any(target_os = "linux", windows))]
fn wait_for_leaked_cap(
    cap_path: &Path,
    child: &mut std::process::Child,
) -> Result<String, Box<dyn std::error::Error>> {
    for _ in 0..100 {
        if cap_path.exists() {
            return Ok(std::fs::read_to_string(cap_path)?);
        }
        if child.try_wait()?.is_some() {
            let output = std::fs::read_to_string(cap_path).ok();
            return Err(format!(
                "helper exited early before writing capability (cap_present={})",
                output.is_some()
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("timed out waiting for helper capability file".into())
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn non_se_external_harness_claims_pins_sha256_and_runs_allowlist() -> Check {
    if let Ok(state_dir) = std::env::var("SE_TEST_HARNESS_HELPER_STATE_DIR") {
        return run_distinct_binary_helper(PathBuf::from(state_dir));
    }

    let host = spawn_live_host()?;
    let state_dir = host.home.options.state_directory.clone();
    let helper_bin = copy_distinct_test_binary(&state_dir)?;
    let helper_sha = se_types::hex_lower(&Sha256::digest(std::fs::read(&helper_bin)?));
    let host_sha = se_types::hex_lower(host.endpoint.image_sha256.as_bytes());
    assert_ne!(helper_sha, host_sha, "helper binary must differ from host");
    write_helper_endpoint(&host, &state_dir)?;

    let mut child = std::process::Command::new(&helper_bin)
        .arg("--exact")
        .arg("non_se_external_harness_claims_pins_sha256_and_runs_allowlist")
        .arg("--nocapture")
        .env("SE_TEST_HARNESS_HELPER_STATE_DIR", &state_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    let claim = wait_for_pending_claim(&host.endpoint, &host.home.project)?;
    assert_eq!(claim.peer_image_sha256, helper_sha);
    assert!(claim.peer_executable.is_some());

    let approved: ExternalApproveOutput = serde_json::from_value(
        owner_external(
            &host.endpoint,
            ExternalRequest::Approve {
                claim_id: claim.claim_id.clone(),
            },
        )?
        .value,
    )?;
    assert_eq!(approved.peer_image_sha256, helper_sha);
    assert!(approved.peer_executable.is_some());

    let list_after: ExternalListOutput = serde_json::from_value(
        owner_external(
            &host.endpoint,
            ExternalRequest::List {
                project: Some(host.home.project.clone()),
            },
        )?
        .value,
    )?;
    assert_eq!(list_after.active_leases.len(), 1);
    assert_eq!(list_after.active_leases[0].peer_image_sha256, helper_sha);
    assert!(list_after.active_leases[0].peer_executable.is_some());

    let leaked_cap = wait_for_leaked_cap(&state_dir.join("leaked-cap.txt"), &mut child)?;
    let Err(stolen_err) = BlockingIpcClient::connect_authenticated(
        &host.endpoint,
        ClientCredential::ExternalSession(Secret::new(leaked_cap.trim().as_bytes().to_vec())?),
        reply_limit()?,
        &client_opts(host.endpoint.generation),
    ) else {
        return Err(
            "a different binary presenting a leaked ExternalSession capability must be refused"
                .into(),
        );
    };
    assert!(
        matches!(
            stolen_err.body.detail(),
            se_types::Detail::CapabilityInvalid(_)
        ),
        "expected CapabilityInvalid refusal, got: {stolen_err}"
    );
    assert!(
        stolen_err
            .to_string()
            .contains("does not match the binary approved"),
        "expected image mismatch diagnostic, got: {stolen_err}"
    );
    write_atomic(&state_dir.join("host-check-done.txt"), b"ok")?;

    let output = child.wait_with_output()?;
    host.stop.request();
    let exit = host.rt.block_on(host.task)?;
    let mut report = host.rt.block_on(exit.finish(&bound()?));
    let _ = host.rt.block_on(report.runtime.drain_storage(&bound()?));
    assert!(
        output.status.success(),
        "helper failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn load_helper_endpoint(
    state_dir: &Path,
) -> Result<(ProjectId, AgentId, EndpointRecord), Box<dyn std::error::Error>> {
    let meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(state_dir.join("helper-endpoint.json"))?)?;
    let project_id: ProjectId = serde_json::from_value(meta["project_id"].clone())?;
    let agent_id: AgentId = serde_json::from_value(meta["agent_id"].clone())?;
    let generation: se_types::Generation = serde_json::from_value(meta["generation"].clone())?;
    let address = match meta["address"]["kind"].as_str() {
        Some("unix") => {
            IpcEndpoint::UnixSocket(serde_json::from_value(meta["address"]["path"].clone())?)
        }
        Some("windows") => IpcEndpoint::WindowsPipe(
            meta["address"]["path"]
                .as_str()
                .ok_or("missing pipe path")?
                .to_owned(),
        ),
        other => return Err(format!("unexpected address kind: {other:?}").into()),
    };
    let endpoint = EndpointRecord {
        schema: 1,
        address,
        epoch: serde_json::from_value(meta["epoch"].clone())?,
        generation,
        kind: HostKind::Standalone,
        listener_port: None,
        api: se_types::API_VERSION,
        package_version: meta["package_version"]
            .as_str()
            .ok_or("missing package_version")?
            .to_owned(),
        image_sha256: serde_json::from_value(meta["image_sha256"].clone())?,
    };
    Ok((project_id, agent_id, endpoint))
}

#[cfg(any(target_os = "linux", windows))]
fn seat_exchange(
    seat: &mut BlockingConnection,
    generation: se_types::Generation,
    request_id: u64,
    request: IpcRequest,
) -> Result<OperationOutput, Box<dyn std::error::Error>> {
    Ok(seat.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id,
            generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request,
        },
        &client_opts(generation),
    )?)
}

#[cfg(any(target_os = "linux", windows))]
fn exercise_external_seat_session(
    endpoint: &EndpointRecord,
    project_id: &ProjectId,
    capability: &str,
) -> Check {
    let generation = endpoint.generation;
    let mut seat = BlockingIpcClient::connect_authenticated(
        endpoint,
        ClientCredential::ExternalSession(Secret::new(capability.as_bytes().to_vec())?),
        reply_limit()?,
        &client_opts(generation),
    )?;
    let _ = seat_exchange(
        &mut seat,
        generation,
        1,
        IpcRequest::Operation(RawOperation {
            name: "identity.whoami".into(),
            arguments: serde_json::json!({}),
            key: None,
        }),
    )?;
    let body = "completed harness turn";
    let body_sha = se_types::hex_lower(&Sha256::digest(body.as_bytes()));
    let turn_key = IdempotencyKey::new("harness-publish-turn-1")?;
    let _ = seat_exchange(
        &mut seat,
        generation,
        2,
        IpcRequest::Operation(RawOperation {
            name: "session.publish_turn".into(),
            arguments: serde_json::json!({
                "idempotency_key": turn_key.as_str(),
                "conversation_id": "conv-harness-1",
                "harness": "external-harness",
                "model": { "provider": "anthropic", "model": "example-model" },
                "vendor_turn_id": "turn-1",
                "occurred_at_us": now()?,
                "role": "assistant",
                "body_text": body,
                "content_sha256": body_sha,
            }),
            key: Some(turn_key),
        }),
    )?;
    let busy: ExternalSessionActivityOutput = serde_json::from_value(
        seat_exchange(
            &mut seat,
            generation,
            3,
            IpcRequest::External(Box::new(ExternalRequest::SessionActivity {
                project: Some(project_id.clone()),
                agent: None,
                session_id: None,
                state: ActivityState::Busy,
            })),
        )?
        .value,
    )?;
    assert_eq!(busy.state, ActivityState::Busy);
    assert!(!busy.turn_ended);
    let idle: ExternalSessionActivityOutput = serde_json::from_value(
        seat_exchange(
            &mut seat,
            generation,
            4,
            IpcRequest::External(Box::new(ExternalRequest::SessionActivity {
                project: Some(project_id.clone()),
                agent: None,
                session_id: None,
                state: ActivityState::Idle,
            })),
        )?
        .value,
    )?;
    assert_eq!(idle.state, ActivityState::Idle);
    assert!(idle.turn_ended);
    let waited: ExternalMailWaitOutput = serde_json::from_value(
        seat_exchange(
            &mut seat,
            generation,
            5,
            IpcRequest::External(Box::new(ExternalRequest::MailWait {
                project: Some(project_id.clone()),
                agent: None,
                session_id: None,
                after: None,
                timeout_ms: Some(150),
            })),
        )?
        .value,
    )?;
    assert_eq!(waited.status, "empty");
    Ok(())
}

#[cfg(any(target_os = "linux", windows))]
fn run_distinct_binary_helper(state_dir: PathBuf) -> Check {
    let (project_id, agent_id, endpoint) = load_helper_endpoint(&state_dir)?;
    let generation = endpoint.generation;
    let opts = client_opts(generation);
    let bootstrap = ExternalClaimBootstrap {
        project: Some(project_id.clone()),
        cwd: NativePath::from_local(state_dir.clone())?,
        agent: agent_id.as_str().to_owned(),
        connection_nonce: se_host::client::auth::fresh_nonce()?,
    };
    let mut witness: BlockingConnection = BlockingIpcClient::connect_authenticated(
        &endpoint,
        ClientCredential::ExternalClaim(Box::new(bootstrap)),
        reply_limit()?,
        &opts,
    )?;
    let opened: ExternalClaimOpenOutput = serde_json::from_value(
        witness
            .exchange(
                IpcEnvelope {
                    version: se_types::API_VERSION,
                    request_id: 1,
                    generation,
                    authority: None,
                    presence: None,
                    cli_selections: None,
                    request: IpcRequest::External(Box::new(ExternalRequest::ClaimOpen)),
                },
                &opts,
            )?
            .value,
    )?;
    let self_sha = se_types::hex_lower(
        se_proc::native_ipc::observe_ipc_self()?
            .image_sha256()
            .as_bytes(),
    );
    assert_eq!(opened.peer_image_sha256, self_sha);

    let approved: ExternalClaimApproved = serde_json::from_value(
        witness
            .exchange(
                IpcEnvelope {
                    version: se_types::API_VERSION,
                    request_id: 2,
                    generation,
                    authority: None,
                    presence: None,
                    cli_selections: None,
                    request: IpcRequest::External(Box::new(ExternalRequest::ClaimWait {
                        claim_id: opened.claim_id,
                    })),
                },
                &opts,
            )?
            .value,
    )?;
    exercise_external_seat_session(&endpoint, &project_id, &approved.capability)?;

    write_atomic(
        &state_dir.join("leaked-cap.txt"),
        approved.capability.as_bytes(),
    )?;
    for _ in 0..100 {
        if state_dir.join("host-check-done.txt").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(witness);
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn macos_distinct_binary_external_claim_is_refused() -> Check {
    if let Ok(state_dir) = std::env::var("SE_TEST_HARNESS_HELPER_STATE_DIR") {
        let state_dir = PathBuf::from(state_dir);
        let (project_id, agent_id, endpoint) = load_helper_endpoint(&state_dir)?;
        let bootstrap = ExternalClaimBootstrap {
            project: Some(project_id),
            cwd: NativePath::from_local(state_dir)?,
            agent: agent_id.as_str().to_owned(),
            connection_nonce: se_host::client::auth::fresh_nonce()?,
        };
        let Err(err) = BlockingIpcClient::connect_authenticated(
            &endpoint,
            ClientCredential::ExternalClaim(Box::new(bootstrap)),
            reply_limit()?,
            &client_opts(endpoint.generation),
        ) else {
            return Err("macOS must refuse non-se distinct-binary external claims".into());
        };
        assert!(
            matches!(
                err.body.detail(),
                se_types::Detail::UsageInvalidValue(detail)
                    if detail.argument == "external seat bridge"
            ),
            "expected UsageInvalidValue for external seat bridge, got: {err}"
        );
        assert!(
            err.to_string().contains("macOS"),
            "expected explicit macOS mapped-image refusal, got: {err}"
        );
        return Ok(());
    }

    let host = spawn_live_host()?;
    let state_dir = host.home.options.state_directory.clone();
    let helper_bin = copy_distinct_test_binary(&state_dir)?;
    let helper_sha = se_types::hex_lower(&Sha256::digest(std::fs::read(&helper_bin)?));
    let host_sha = se_types::hex_lower(host.endpoint.image_sha256.as_bytes());
    assert_ne!(helper_sha, host_sha, "helper binary must differ from host");
    write_helper_endpoint(&host, &state_dir)?;

    let output = std::process::Command::new(&helper_bin)
        .arg("--exact")
        .arg("macos_distinct_binary_external_claim_is_refused")
        .arg("--nocapture")
        .env("SE_TEST_HARNESS_HELPER_STATE_DIR", &state_dir)
        .output()?;
    host.stop.request();
    let exit = host.rt.block_on(host.task)?;
    let mut report = host.rt.block_on(exit.finish(&bound()?));
    let _ = host.rt.block_on(report.runtime.drain_storage(&bound()?));
    assert!(
        output.status.success(),
        "macOS refusal helper failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
