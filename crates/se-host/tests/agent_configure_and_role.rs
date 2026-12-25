#![cfg(feature = "listener")]
#[path = "support/wave2_host_fixture.rs"]
mod host;
use host::{fixture::*, *};
use se_config::config_policy::{
    Approval, ConfigFile, Profile as ConfigProfile, Sandbox,
    harness::{Driver, HarnessDescriptor, PermissionChoice},
};
use se_host::{
    client::{
        BlockingConnection, BlockingIpcClient, ClientOptions, lease::ClientCredential,
        presence::OwnerPresence, wire::DEFAULT_REPLY_BYTES,
    },
    events::{ControlFrame, EventStreamKind, SubscribeFrame, SubscribeRequest},
    external::{
        ExternalApproveOutput, ExternalClaimApproved, ExternalClaimBootstrap,
        ExternalClaimOpenOutput, ExternalRequest,
    },
    *,
};
use se_store::*;
use se_types::{AgentId, Code, IdempotencyKey, NativePath, ProjectId, Secret};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

struct LiveHost {
    rt: tokio::runtime::Runtime,
    endpoint: EndpointRecord,
    stop: LocalStop,
    task: tokio::task::JoinHandle<HostServeExit>,
    home: Fixture,
    agent: AgentId,
    retired: AgentId,
}

impl LiveHost {
    fn shutdown(self) -> Check {
        self.stop.request();
        let exit = self.rt.block_on(self.task)?;
        let mut report = self.rt.block_on(exit.finish(&bound()?));
        let _ = self.rt.block_on(report.runtime.drain_storage(&bound()?));
        Ok(())
    }
}

fn reply_limit() -> se_types::Result<NonZeroU32> {
    NonZeroU32::new(DEFAULT_REPLY_BYTES)
        .ok_or_else(|| se_types::SeError::invalid("reply_limit", "non-zero reply limit"))
}

fn client_opts(generation: se_types::Generation) -> ClientOptions {
    ClientOptions {
        expected_generation: Some(generation),
        timeout: Duration::from_secs(15),
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

fn machine_cred() -> Result<ClientCredential, Box<dyn std::error::Error>> {
    Ok(ClientCredential::Machine(Secret::new(vec![23; 32])?))
}

fn owner_presence(stdin_console: bool) -> Result<OwnerPresence, Box<dyn std::error::Error>> {
    let peer = se_proc::native_ipc::observe_ipc_self()?;
    let owner = match peer.principal() {
        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
    };
    Ok(serde_json::from_value(json!({
        "os_owner": owner,
        "stdin_console": stdin_console,
        "stdout_console": stdin_console,
        "session_present": false,
        "provider_marker_present": false,
        "outside_agent_tree": true,
    }))?)
}

fn test_config() -> ConfigFile {
    let mut cfg = ConfigFile::default();
    cfg.providers.claude.model = "claude-default-model".into();
    cfg.providers.codex.model = "codex-default-model".into();
    cfg.profiles.insert(
        "locked".into(),
        ConfigProfile {
            sandbox: Sandbox::ReadOnly,
            network: false,
            approval: Some(Approval::Never),
            bypass: false,
            git_write: false,
            preset: Some(se_config::config_policy::Preset::Locked),
        },
    );
    cfg.profiles.insert(
        "full".into(),
        ConfigProfile {
            sandbox: Sandbox::WorkspaceWrite,
            network: true,
            approval: Some(Approval::Never),
            bypass: true,
            git_write: false,
            preset: Some(se_config::config_policy::Preset::Full),
        },
    );
    cfg.profiles.insert(
        "custom-bypass".into(),
        ConfigProfile {
            sandbox: Sandbox::WorkspaceWrite,
            network: true,
            approval: Some(Approval::Never),
            bypass: true,
            git_write: false,
            preset: None,
        },
    );
    cfg.harnesses.insert(
        "h1".into(),
        HarnessDescriptor {
            driver: Driver::AcpStdio,
            command: "sh".into(),
            arguments: vec!["-c".into(), "true".into()],
            model_arguments: Vec::new(),
            environment: Vec::new(),
            model_environment: None,
            unadvertised_http_mcp: false,
            permissions: BTreeMap::from([
                ("default".into(), PermissionChoice::default()),
                ("full".into(), PermissionChoice::default()),
                ("locked".into(), PermissionChoice::default()),
            ]),
        },
    );
    cfg.harnesses.insert(
        "h2".into(),
        HarnessDescriptor {
            driver: Driver::AcpStdio,
            command: "sh".into(),
            arguments: vec!["-c".into(), "true".into()],
            model_arguments: Vec::new(),
            environment: Vec::new(),
            model_environment: None,
            unadvertised_http_mcp: false,
            permissions: BTreeMap::from([
                ("default".into(), PermissionChoice::default()),
                ("full".into(), PermissionChoice::default()),
            ]),
        },
    );
    cfg
}

fn seed_initial_records(f: &Fixture, agent: &AgentId, retired: &AgentId) -> Check {
    let (mut direct, lease) = direct(f)?;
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
            agent: agent.clone(),
            profile: Profile {
                provider_settings: se_types::ProviderSettings {
                    model_provider: Some("custom-prov".into()),
                    base_url: Some("https://api.example.invalid/v1".into()),
                    wire_api: Some("responses".into()),
                    reasoning_effort: Some("high".into()),
                    context_window: Some(128_000),
                },
                provider: Provider::Codex,
                harness: None,
                model: Some("codex-initial".into()),
                permission: PermissionProfile::WorkspaceWrite,
                named_profile: "default".into(),
                effort: None,
                external: true,
            },
            expected: Expected::Absent,
        },
        EventBody::ProfileSaved {
            agent: f.b.clone(),
            profile: Profile {
                provider_settings: Default::default(),
                provider: Provider::Claude,
                harness: None,
                model: None,
                permission: PermissionProfile::WorkspaceWrite,
                named_profile: "default".into(),
                effort: None,
                external: false,
            },
            expected: Expected::Absent,
        },
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(retired.clone()),
            kind: PrincipalKind::Agent,
            owner: f.owner.clone(),
            created_by: None,
            name: "retired-temp".into(),
            role: "Old temp".into(),
            ephemeral: Some(EphemeralSpec {
                one_shot: false,
                ttl_seconds: 300,
                idle_ttl: true,
                worktree: None,
            }),
            expected: Expected::Absent,
        },
        EventBody::ProfileSaved {
            agent: retired.clone(),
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
        EventBody::AgentRetired {
            agent: retired.clone(),
            reason: RetirementReason::Cancelled,
            final_session: None,
        },
    ];
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("seed-configure-role")?),
            events,
        )?,
        &*lease,
    )?;
    direct.close()?;
    Ok(())
}

fn spawn_live_host() -> Result<LiveHost, Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    seed(&f)?;
    let agent = f.a.clone();
    let retired = AgentId::from_parts(1_700_000_000_999, [99; 10])?;
    seed_initial_records(&f, &agent, &retired)?;
    std::fs::write(
        f.options.state_directory.join("config.toml"),
        toml::to_string_pretty(&test_config())?,
    )?;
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
        agent,
        retired,
    })
}

fn owner_op_with_tty(
    endpoint: &EndpointRecord,
    name: &str,
    mut arguments: Value,
    key: Option<&str>,
    project: &ProjectId,
    stdin_console: bool,
) -> se_types::Result<OperationOutput> {
    if let (Some(k), Some(obj)) = (key, arguments.as_object_mut()) {
        obj.entry("idempotency_key").or_insert_with(|| json!(k));
    }
    let opts = client_opts(endpoint.generation);
    let mut conn = BlockingIpcClient::connect_authenticated(
        endpoint,
        ClientCredential::Machine(Secret::new(vec![23; 32])?),
        reply_limit()?,
        &opts,
    )?;
    conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: owner_presence(stdin_console).ok(),
            cli_selections: Some(json!({ "project": project })),
            request: IpcRequest::Operation(RawOperation {
                name: name.into(),
                arguments,
                key: key.map(IdempotencyKey::new).transpose()?,
            }),
        },
        &opts,
    )
}

fn owner_op(
    endpoint: &EndpointRecord,
    name: &str,
    arguments: Value,
    key: Option<&str>,
    project: &ProjectId,
) -> se_types::Result<OperationOutput> {
    owner_op_with_tty(endpoint, name, arguments, key, project, true)
}

fn approve_external_seat(
    live: &LiveHost,
) -> Result<(BlockingConnection, ExternalClaimApproved), Box<dyn std::error::Error>> {
    let opts = client_opts(live.endpoint.generation);
    let bootstrap = ExternalClaimBootstrap {
        project: Some(live.home.project.clone()),
        cwd: NativePath::from_local(live.home.home.clone())?,
        agent: live.agent.as_str().to_owned(),
        connection_nonce: se_host::client::auth::fresh_nonce()?,
    };
    let mut bridge = BlockingIpcClient::connect_authenticated(
        &live.endpoint,
        ClientCredential::ExternalClaim(Box::new(bootstrap)),
        reply_limit()?,
        &opts,
    )?;
    let open = bridge.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: live.endpoint.generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request: IpcRequest::External(Box::new(ExternalRequest::ClaimOpen)),
        },
        &opts,
    )?;
    let opened: ExternalClaimOpenOutput = serde_json::from_value(open.value)?;
    let claim_id = opened.claim_id.clone();
    let generation = live.endpoint.generation;
    let wait_opts = client_opts(generation);
    let waiter = std::thread::spawn(move || {
        let out = bridge.exchange(
            IpcEnvelope {
                version: se_types::API_VERSION,
                request_id: 2,
                generation,
                authority: None,
                presence: None,
                cli_selections: None,
                request: IpcRequest::External(Box::new(ExternalRequest::ClaimWait { claim_id })),
            },
            &wait_opts,
        )?;
        let approved: ExternalClaimApproved = serde_json::from_value(out.value)?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((bridge, approved))
    });
    let mut owner_conn = BlockingIpcClient::connect_authenticated(
        &live.endpoint,
        machine_cred()?,
        reply_limit()?,
        &opts,
    )?;
    let out = owner_conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation,
            authority: None,
            presence: Some(owner_presence(true)?),
            cli_selections: Some(json!({ "project": live.home.project })),
            request: IpcRequest::External(Box::new(ExternalRequest::Approve {
                claim_id: opened.claim_id,
            })),
        },
        &opts,
    )?;
    let _: ExternalApproveOutput = serde_json::from_value(out.value)?;
    let (bridge, approved) = waiter
        .join()
        .map_err(|_| "claim wait thread panicked")?
        .map_err(|e| format!("claim wait failed: {e}"))?;
    Ok((bridge, approved))
}

#[test]
fn server_hello_advertises_change_harness_and_role_capabilities() -> Check {
    let live = spawn_live_host()?;
    let opts = client_opts(live.endpoint.generation);
    let conn = BlockingIpcClient::connect_authenticated_with_capabilities(
        &live.endpoint,
        machine_cred()?,
        reply_limit()?,
        &opts,
        vec![CAPABILITY_IPC_CAPABILITIES.into()],
    )?;
    let caps = conn
        .negotiated()
        .capabilities
        .as_ref()
        .ok_or("expected capabilities in ServerHello")?;
    assert!(
        caps.iter().any(|c| c == CAPABILITY_AGENT_CHANGE_HARNESS),
        "{caps:?}"
    );
    assert!(caps.iter().any(|c| c == CAPABILITY_AGENT_ROLE), "{caps:?}");
    assert!(HOST_CAPABILITIES.len() <= MAX_CAPABILITIES);
    drop(conn);
    live.shutdown()
}

#[test]
fn agent_configure_atomic_harness_switch_preconditions_replay_and_auth() -> Check {
    let live = spawn_live_host()?;
    let project = live.home.project.clone();
    let agent_id = live.agent.clone();

    let err = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({ "agent": agent_id }),
        Some("cfg-empty"),
        &project,
    )
    .err()
    .ok_or("expected empty configure refusal")?;
    assert_eq!(err.code(), Code::UsageInvalidValue);

    for (key, body) in [
        (
            "cfg-bad-harness",
            json!({ "agent": agent_id, "model": "other", "expected_harness": "claude" }),
        ),
        (
            "cfg-bad-model",
            json!({ "agent": agent_id, "model": "other", "expected_model": "wrong-model" }),
        ),
        (
            "cfg-bad-profile",
            json!({ "agent": agent_id, "model": "other", "expected_profile": "locked" }),
        ),
    ] {
        let err = owner_op(&live.endpoint, "agent.configure", body, Some(key), &project)
            .err()
            .ok_or("expected state-conflict")?;
        assert_eq!(err.code(), Code::StateConflict, "{key}: {err}");
    }

    let same = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({
            "agent": agent_id,
            "harness": "codex",
            "reasoning_effort": "medium",
            "expected_harness": "codex",
            "expected_model": "codex-initial",
            "expected_profile": "default",
        }),
        Some("cfg-same-harness"),
        &project,
    )?;
    assert_eq!(same.value["action"], "configure");
    assert_eq!(same.value["outcome"], "configured");
    assert_eq!(same.value["agent"]["provider"], "codex");
    assert_eq!(same.value["agent"]["model"], "codex-initial");
    assert_eq!(same.value["agent"]["reasoning_effort"], "medium");
    assert_eq!(
        owner_op(
            &live.endpoint,
            "config.get",
            json!({ "key": format!("agent.{agent_id}.base_url") }),
            None,
            &project,
        )?
        .value["value"]["value"],
        "https://api.example.invalid/v1"
    );

    assert_codex_to_claude_switch(&live, &project, &agent_id)?;
    assert_acp_switch_atomicity_and_replay(&live, &project, &agent_id)?;
    assert_bypass_tty_and_seat_refusal(&live, &project, &agent_id)?;
    live.shutdown()
}

#[test]
fn role_lifecycle_rename_preservation_live_events_and_retired_refusal() -> Check {
    let live = spawn_live_host()?;
    let project = live.home.project.clone();

    let created = owner_op(
        &live.endpoint,
        "agent.create",
        json!({ "name": "architect", "provider": "claude", "role": "Systems architect" }),
        Some("create-with-role"),
        &project,
    )?;
    assert_eq!(created.value["agent"]["role"], "Systems architect");
    let created_id: AgentId = serde_json::from_value(created.value["agent"]["id"].clone())?;

    // Subscribe to live `agent.changed` frames before updating role.
    let opts = client_opts(live.endpoint.generation);
    let mut sub_conn = BlockingIpcClient::connect_authenticated(
        &live.endpoint,
        machine_cred()?,
        reply_limit()?,
        &opts,
    )?;
    let call = IpcEnvelope {
        version: se_types::API_VERSION,
        request_id: 1,
        generation: live.endpoint.generation,
        authority: None,
        presence: None,
        cli_selections: None,
        request: IpcRequest::Subscribe(Box::new(SubscribeRequest {
            project_id: Some(project.clone()),
            filter: Some(vec![EventStreamKind::AgentChanged]),
            ..Default::default()
        })),
    };
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let target_id = created_id.clone();
    let reader = std::thread::spawn(move || {
        let mut saw_config = false;
        let res = sub_conn.subscribe_events(call, &opts, |frame| match frame {
            SubscribeFrame::Control(ControlFrame::Heartbeat { .. }) => {
                let _ = ready_tx.send(());
                Ok(true)
            }
            SubscribeFrame::Event(ev) => {
                if ev.kind == EventStreamKind::AgentChanged
                    && ev.payload["change"] == "config"
                    && ev.payload["agent_id"] == target_id.as_str()
                {
                    saw_config = true;
                    return Ok(false);
                }
                Ok(true)
            }
            _ => Ok(true),
        });
        (res, saw_config)
    });
    ready_rx.recv_timeout(Duration::from_secs(5))?;

    let set_role = owner_op(
        &live.endpoint,
        "config.set",
        json!({ "key": format!("agent.{created_id}.role"), "value": "Lead reviewer" }),
        Some("set-role-1"),
        &project,
    )?;
    assert_eq!(set_role.value["previous"]["value"], "Systems architect");
    assert_eq!(set_role.value["value"], "Lead reviewer");

    let (sub_res, saw_config) = reader.join().map_err(|_| "subscriber thread panicked")?;
    sub_res?;
    assert!(
        saw_config,
        "expected live agent.changed (config) frame on role update"
    );

    assert_rename_show_list_and_retired_role_rules(&live, &project, &created_id)?;
    live.shutdown()
}

fn assert_codex_to_claude_switch(
    live: &LiveHost,
    project: &ProjectId,
    agent_id: &AgentId,
) -> Check {
    let switched = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({
            "agent": agent_id,
            "harness": "claude",
            "role": "Security reviewer",
            "expected_harness": "codex",
        }),
        Some("cfg-codex-to-claude"),
        project,
    )?;
    assert_eq!(switched.value["outcome"], "configured");
    assert_eq!(switched.value["agent"]["provider"], "claude");
    assert_eq!(switched.value["agent"]["model"], "claude-default-model");
    assert!(switched.value["agent"].get("reasoning_effort").is_none());
    assert_eq!(switched.value["agent"]["role"], "Security reviewer");
    assert_eq!(
        owner_op(
            &live.endpoint,
            "config.get",
            json!({ "key": format!("agent.{agent_id}.external") }),
            None,
            project,
        )?
        .value["value"]["value"],
        true
    );
    for cleared in [
        "model_provider",
        "base_url",
        "wire_api",
        "context_window",
        "reasoning_effort",
    ] {
        assert_eq!(
            owner_op(
                &live.endpoint,
                "config.get",
                json!({ "key": format!("agent.{agent_id}.{cleared}") }),
                None,
                project,
            )?
            .value["value"]["value"],
            Value::Null,
            "expected {cleared} cleared on harness switch"
        );
    }

    Ok(())
}

fn assert_acp_switch_atomicity_and_replay(
    live: &LiveHost,
    project: &ProjectId,
    agent_id: &AgentId,
) -> Check {
    let to_h1 = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({ "agent": agent_id, "harness": "h1", "profile": "locked", "model": "h1-model" }),
        Some("cfg-to-h1"),
        project,
    )?;
    assert_eq!(to_h1.value["agent"]["provider"], "acp");
    assert_eq!(to_h1.value["agent"]["harness"], "h1");
    assert_eq!(to_h1.value["agent"]["profile"], "locked");

    let refused_h2 = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({ "agent": agent_id, "harness": "h2", "role": "Should not commit" }),
        Some("cfg-to-h2-fail"),
        project,
    );
    assert!(
        refused_h2.is_err(),
        "h2 lacks locked mapping and must refuse"
    );
    let show_after_fail = owner_op(
        &live.endpoint,
        "agent.show",
        json!({ "target_agent_id": agent_id }),
        None,
        project,
    )?;
    assert_eq!(show_after_fail.value["agent"]["value"]["harness"], "h1");
    assert_eq!(show_after_fail.value["agent"]["value"]["profile"], "locked");
    assert_eq!(
        show_after_fail.value["agent"]["value"]["role"],
        "Security reviewer"
    );

    // Same-key retry replays original receipt even after `cfg-to-h1` moved the profile!
    let replayed = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({
            "agent": agent_id,
            "harness": "claude",
            "role": "Security reviewer",
            "expected_harness": "codex",
        }),
        Some("cfg-codex-to-claude"),
        project,
    )?;
    assert_eq!(replayed.value["state"], "replayed");
    assert_eq!(replayed.value["agent"]["provider"], "claude");
    assert_eq!(replayed.value["agent"]["model"], "claude-default-model");
    assert_eq!(replayed.value["agent"]["role"], "Security reviewer");

    Ok(())
}

fn assert_bypass_tty_and_seat_refusal(
    live: &LiveHost,
    project: &ProjectId,
    agent_id: &AgentId,
) -> Check {
    // Custom non-preset bypass profile requires verified human terminal.
    let no_tty = owner_op_with_tty(
        &live.endpoint,
        "agent.configure",
        json!({ "agent": agent_id, "harness": "claude", "profile": "custom-bypass" }),
        Some("cfg-bypass-notty"),
        project,
        false,
    )
    .err()
    .ok_or("expected human-terminal-required")?;
    assert_eq!(no_tty.code(), Code::HumanTerminalRequired);

    let with_tty = owner_op_with_tty(
        &live.endpoint,
        "agent.configure",
        json!({ "agent": agent_id, "harness": "claude", "profile": "custom-bypass" }),
        Some("cfg-bypass-tty"),
        project,
        true,
    )?;
    assert_eq!(with_tty.value["agent"]["profile"], "custom-bypass");

    // Non-owner external seat caller receives `owner-required` on `agent.configure` and `config.set ...role`.
    let (_bridge, approved) = approve_external_seat(live)?;
    let opts = client_opts(live.endpoint.generation);
    let mut seat_conn = BlockingIpcClient::connect_authenticated(
        &live.endpoint,
        ClientCredential::ExternalSession(Secret::new(approved.capability.into_bytes())?),
        reply_limit()?,
        &opts,
    )?;
    for (req_id, name, key, args) in [
        (
            2,
            "agent.configure",
            "seat-cfg-refused",
            json!({ "agent": agent_id, "role": "Hijacked", "idempotency_key": "seat-cfg-refused" }),
        ),
        (
            3,
            "config.set",
            "seat-role-refused",
            json!({
                "key": format!("agent.{agent_id}.role"),
                "value": "Hijacked",
                "idempotency_key": "seat-role-refused"
            }),
        ),
    ] {
        let err = seat_conn
            .exchange(
                IpcEnvelope {
                    version: se_types::API_VERSION,
                    request_id: req_id,
                    generation: live.endpoint.generation,
                    authority: None,
                    presence: None,
                    cli_selections: Some(json!({ "project": project })),
                    request: IpcRequest::Operation(RawOperation {
                        name: name.into(),
                        arguments: args,
                        key: Some(IdempotencyKey::new(key)?),
                    }),
                },
                &opts,
            )
            .err()
            .ok_or("expected owner-required")?;
        assert_eq!(err.code(), Code::OwnerRequired, "{name}: {err}");
    }
    // `session.context` on the seated agent reflects the latest saved role.
    let seat_ctx = seat_conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 4,
            generation: live.endpoint.generation,
            authority: None,
            presence: None,
            cli_selections: Some(json!({ "project": project })),
            request: IpcRequest::Operation(RawOperation {
                name: "session.context".into(),
                arguments: json!({}),
                key: None,
            }),
        },
        &opts,
    )?;
    assert_eq!(seat_ctx.value["identity"]["role"], "Security reviewer");
    drop(seat_conn);
    Ok(())
}

fn assert_rename_show_list_and_retired_role_rules(
    live: &LiveHost,
    project: &ProjectId,
    created_id: &AgentId,
) -> Check {
    // Rename preserves updated role, and clearing + renaming stays cleared.
    let renamed = owner_op(
        &live.endpoint,
        "agent.rename",
        json!({ "agent": created_id, "name": "reviewer-prime" }),
        Some("rename-preserves-role"),
        project,
    )?;
    assert_eq!(renamed.value["agent"]["role"], "Lead reviewer");

    let cleared = owner_op(
        &live.endpoint,
        "config.set",
        json!({ "key": format!("agent.{created_id}.role"), "value": "" }),
        Some("clear-role-empty"),
        project,
    )?;
    assert_eq!(cleared.value["previous"]["value"], "Lead reviewer");
    assert_eq!(cleared.value["value"], Value::Null);

    let renamed2 = owner_op(
        &live.endpoint,
        "agent.rename",
        json!({ "agent": created_id, "name": "reviewer-two" }),
        Some("rename-preserves-cleared"),
        project,
    )?;
    assert!(renamed2.value["agent"].get("role").is_none());

    let re_set = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({ "agent": "reviewer-two", "role": "Release manager" }),
        Some("configure-role-only"),
        project,
    )?;
    assert_eq!(re_set.value["agent"]["role"], "Release manager");
    assert_eq!(
        owner_op(
            &live.endpoint,
            "agent.show",
            json!({ "target_agent_id": created_id }),
            None,
            project,
        )?
        .value["agent"]["value"]["role"],
        "Release manager"
    );
    let list = owner_op(&live.endpoint, "agent.list", json!({}), None, project)?;
    let found = list.value["items"]
        .as_array()
        .and_then(|items| items.iter().find(|r| r["id"] == created_id.as_str()))
        .ok_or("created agent missing from agent.list")?;
    assert_eq!(found["role"], "Release manager");

    // BiDi override in role refused.
    let bad_role = owner_op(
        &live.endpoint,
        "config.set",
        json!({ "key": format!("agent.{created_id}.role"), "value": "bad\u{202e}role" }),
        Some("bad-role-bidi"),
        project,
    )
    .err()
    .ok_or("expected invalid role refusal")?;
    assert_eq!(bad_role.code(), Code::UsageInvalidValue);

    // Retired temporary agent refuses both `agent.configure` and `config.set ...role`.
    let retired_cfg = owner_op(
        &live.endpoint,
        "agent.configure",
        json!({ "agent": live.retired, "role": "Too late" }),
        Some("configure-retired"),
        project,
    )
    .err()
    .ok_or("expected retired refusal on agent.configure")?;
    assert_eq!(retired_cfg.code(), Code::StateConflict);

    let retired_role = owner_op(
        &live.endpoint,
        "config.set",
        json!({ "key": format!("agent.{}.role", live.retired), "value": "Too late" }),
        Some("role-retired"),
        project,
    )
    .err()
    .ok_or("expected retired refusal on config.set role")?;
    assert_eq!(retired_role.code(), Code::StateConflict);

    Ok(())
}

#[test]
fn chief_of_staff_coordination_home_refuses_configure_and_role_set() -> Check {
    let live = spawn_live_host()?;
    let result: Check = (|| {
        // Initialize Chief of Staff in its rootless coordination home (registry op).
        let opts = client_opts(live.endpoint.generation);
        let mut conn = BlockingIpcClient::connect_authenticated(
            &live.endpoint,
            machine_cred()?,
            reply_limit()?,
            &opts,
        )?;
        let init = conn.exchange(
            IpcEnvelope {
                version: se_types::API_VERSION,
                request_id: 1,
                generation: live.endpoint.generation,
                authority: None,
                presence: owner_presence(true).ok(),
                cli_selections: None,
                request: IpcRequest::Operation(RawOperation {
                    name: "chief.init".into(),
                    arguments: json!({ "idempotency_key": "chief-init-n5" }),
                    key: Some(IdempotencyKey::new("chief-init-n5")?),
                }),
            },
            &opts,
        )?;
        let coord_home: ProjectId = serde_json::from_value(init.value["home"]["project"].clone())?;
        let chief_id = init.value["home"]["chief"]["id"]
            .as_str()
            .ok_or("missing chief agent id")?
            .to_owned();

        let cfg_err = owner_op(
            &live.endpoint,
            "agent.configure",
            json!({ "agent": chief_id, "role": "Chief role" }),
            Some("chief-configure-refused"),
            &coord_home,
        )
        .err()
        .ok_or("expected agent.configure against coordination home to refuse")?;
        assert_eq!(
            cfg_err.code(),
            Code::UsageInvalidValue,
            "unexpected error code for agent.configure on coordination home: {cfg_err}"
        );
        assert!(
            cfg_err.to_string().contains("--project")
                && cfg_err.to_string().contains("se chief init"),
            "missing coordination home remedy on agent.configure: {cfg_err}"
        );

        let set_err = owner_op(
            &live.endpoint,
            "config.set",
            json!({ "key": format!("agent.{chief_id}.role"), "value": "Chief role" }),
            Some("chief-role-set-refused"),
            &coord_home,
        )
        .err()
        .ok_or("expected config.set agent.<chief>.role against coordination home to refuse")?;
        assert_eq!(
            set_err.code(),
            Code::UsageInvalidValue,
            "unexpected error code for config.set role on coordination home: {set_err}"
        );
        assert!(
            set_err.to_string().contains("--project")
                && set_err.to_string().contains("se chief init"),
            "missing coordination home remedy on config.set role: {set_err}"
        );
        Ok(())
    })();
    live.shutdown()?;
    result
}
