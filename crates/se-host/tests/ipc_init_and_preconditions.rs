#![cfg(feature = "listener")]
#[path = "support/wave2_host_fixture.rs"]
mod host;
use host::{fixture::*, *};
use se_host::{
    client::{
        BlockingConnection, BlockingIpcClient, ClientOptions, lease::ClientCredential,
        presence::OwnerPresence, wire::DEFAULT_REPLY_BYTES,
    },
    external::{
        ActivityState, ExternalApproveOutput, ExternalClaimApproved, ExternalClaimBootstrap,
        ExternalClaimOpenOutput, ExternalMailWaitOutput, ExternalRequest,
        ExternalSessionActivityOutput,
    },
    *,
};
use se_store::*;
use se_types::{AgentId, Code, IdempotencyKey, NativePath, ProjectId, Secret, SessionId};
use std::{
    num::NonZeroU32,
    path::Path,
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

fn owner_presence_with_tty(
    stdin_console: bool,
) -> Result<OwnerPresence, Box<dyn std::error::Error>> {
    let peer = se_proc::native_ipc::observe_ipc_self()?;
    let owner = match peer.principal() {
        se_proc::native_ipc::IpcPrincipal::Unix { uid } => uid.to_string(),
        se_proc::native_ipc::IpcPrincipal::Windows { sid } => sid.clone(),
    };
    Ok(serde_json::from_value(serde_json::json!({
        "os_owner": owner,
        "stdin_console": stdin_console,
        "stdout_console": stdin_console,
        "session_present": false,
        "provider_marker_present": false,
        "outside_agent_tree": true,
    }))?)
}

#[test]
fn owner_console_and_mail_selectors_keep_their_strict_wire_shape() -> Check {
    use se_core::ops::CliSelections;
    use serde_json::{from_value, json, to_value};
    let mut presence = to_value(owner_presence_with_tty(true)?)?;
    presence["stdout_console"] = json!(false);
    assert_eq!(
        to_value(from_value::<OwnerPresence>(presence.clone())?)?,
        presence
    );
    presence["console"] = json!(true);
    assert!(from_value::<OwnerPresence>(presence).is_err());
    let mut mail = json!({"mail_list": true, "mail_follow": true});
    let selected = from_value::<CliSelections>(mail.clone())?;
    selected.validate()?;
    assert_eq!(to_value(selected)?["mail_follow"], true);
    mail["mail_list"] = json!(false);
    assert!(
        from_value::<CliSelections>(mail.clone())?
            .validate()
            .is_err()
    );
    mail["mail"] = json!({});
    assert!(from_value::<CliSelections>(mail).is_err());
    Ok(())
}

fn owner_presence() -> Result<OwnerPresence, Box<dyn std::error::Error>> {
    owner_presence_with_tty(true)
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
                Some(request("seed-external-preconditions")?),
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

fn owner_op_with_presence(
    endpoint: &EndpointRecord,
    name: &str,
    arguments: serde_json::Value,
    key: Option<&str>,
    project: Option<&ProjectId>,
    presence: Option<OwnerPresence>,
) -> se_types::Result<OperationOutput> {
    let opts = client_opts(endpoint.generation);
    let mut conn = BlockingIpcClient::connect_authenticated(
        endpoint,
        ClientCredential::Machine(Secret::new(vec![23; 32])?),
        reply_limit()?,
        &opts,
    )?;
    let cli_selections = project.map(|id| serde_json::json!({ "project": id }));
    conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence,
            cli_selections,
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
    arguments: serde_json::Value,
    key: Option<&str>,
    project: Option<&ProjectId>,
) -> se_types::Result<OperationOutput> {
    owner_op_with_presence(
        endpoint,
        name,
        arguments,
        key,
        project,
        owner_presence().ok(),
    )
}

fn owner_external(
    endpoint: &EndpointRecord,
    req: ExternalRequest,
) -> se_types::Result<OperationOutput> {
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
            presence: owner_presence().ok(),
            cli_selections: None,
            request: IpcRequest::External(Box::new(req)),
        },
        &opts,
    )
}

fn seat_external(
    conn: &mut BlockingConnection,
    generation: se_types::Generation,
    request_id: u64,
    req: ExternalRequest,
) -> se_types::Result<OperationOutput> {
    let opts = client_opts(generation);
    conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id,
            generation,
            authority: None,
            presence: None,
            cli_selections: None,
            request: IpcRequest::External(Box::new(req)),
        },
        &opts,
    )
}

#[test]
fn server_hello_advertises_init_external_and_precondition_capabilities() -> Check {
    let host = spawn_live_host()?;
    let opts = client_opts(host.endpoint.generation);
    let conn = BlockingIpcClient::connect_authenticated_with_capabilities(
        &host.endpoint,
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
    for expected in [
        CAPABILITY_PROJECT_INIT_OPTIONS,
        CAPABILITY_AGENT_EXTERNAL_CONFIG,
        CAPABILITY_SESSION_PRECONDITIONS,
    ] {
        assert!(
            caps.iter().any(|cap| cap == expected),
            "ServerHello missing capability {expected}; got {caps:?}"
        );
    }
    let legacy = BlockingIpcClient::connect_authenticated(
        &host.endpoint,
        machine_cred()?,
        reply_limit()?,
        &opts,
    )?;
    assert!(
        legacy.negotiated().capabilities.is_none(),
        "legacy handshake must omit capabilities"
    );
    host.shutdown()
}

fn verify_builtin_harness_init(endpoint: &EndpointRecord, repo: &Path, harness: &str) -> Check {
    let key1 = format!("ipc-init-{harness}-1");
    let key2 = format!("ipc-init-{harness}-2");
    let out1 = owner_op(
        endpoint,
        "project.init",
        serde_json::json!({
            "harness": harness,
            "repo": repo.display().to_string(),
            "agent": "main",
            "idempotency_key": key1
        }),
        Some(&key1),
        None,
    )?;
    assert_eq!(out1.value["agent"]["provider"], harness);
    assert!(out1.value["agent"]["harness"].is_null());
    let out2 = owner_op(
        endpoint,
        "project.init",
        serde_json::json!({
            "harness": harness,
            "repo": repo.display().to_string(),
            "agent": "main",
            "idempotency_key": key2
        }),
        Some(&key2),
        None,
    )?;
    assert_eq!(out2.value["outcome"], "already-present");
    assert_eq!(out2.value["agent"]["provider"], harness);
    Ok(())
}

fn verify_profile_and_external_init(host: &LiveHost, repo_ext: &Path, repo_claude: &Path) -> Check {
    let ext_out = owner_op(
        &host.endpoint,
        "project.init",
        serde_json::json!({
            "harness": "claude",
            "repo": repo_ext.display().to_string(),
            "agent": "main",
            "profile": "locked",
            "external": true,
            "idempotency_key": "ipc-init-ext-1"
        }),
        Some("ipc-init-ext-1"),
        None,
    )?;
    let ext_project: ProjectId = ext_out.value["project"]["id"]
        .as_str()
        .ok_or("missing project id")?
        .parse()?;
    let ext_agent = ext_out.value["agent"]["id"]
        .as_str()
        .ok_or("missing agent id")?;
    assert_eq!(
        ext_out.value["agent"]["permission_profile"]["name"],
        "locked"
    );

    let cfg_path = host.home.home.join("config.toml");
    if cfg_path.exists() {
        let parsed: se_config::config_policy::ConfigFile =
            toml::from_str(&std::fs::read_to_string(&cfg_path)?)?;
        assert_ne!(parsed.providers.claude.profile, "locked");
    }
    let get_ext = owner_op(
        &host.endpoint,
        "config.get",
        serde_json::json!({ "key": format!("agent.{ext_agent}.external") }),
        None,
        Some(&ext_project),
    )?;
    assert_eq!(get_ext.value["value"]["value"], true);

    let ext_reinit = owner_op(
        &host.endpoint,
        "project.init",
        serde_json::json!({
            "harness": "claude",
            "repo": repo_ext.display().to_string(),
            "agent": "main",
            "profile": "default",
            "external": true,
            "idempotency_key": "ipc-init-ext-2"
        }),
        Some("ipc-init-ext-2"),
        None,
    )?;
    assert_eq!(
        ext_reinit.value["agent"]["permission_profile"]["name"],
        "default"
    );

    let flip_err = owner_op(
        &host.endpoint,
        "project.init",
        serde_json::json!({
            "harness": "claude",
            "repo": repo_claude.display().to_string(),
            "agent": "main",
            "external": true,
            "idempotency_key": "ipc-init-claude-ext-fail"
        }),
        Some("ipc-init-claude-ext-fail"),
        None,
    )
    .err()
    .ok_or("re-init with external=true on non-external agent must refuse")?;
    assert!(
        flip_err
            .to_string()
            .contains("config set agent.main.external true")
    );
    Ok(())
}

#[test]
fn ipc_project_init_builtin_harnesses_profile_and_external() -> Check {
    let host = spawn_live_host()?;
    let repo_claude = host.home.home.join("repo-claude");
    let repo_codex = host.home.home.join("repo-codex");
    let repo_ext = host.home.home.join("repo-ext");
    std::fs::create_dir_all(&repo_claude)?;
    std::fs::create_dir_all(&repo_codex)?;
    std::fs::create_dir_all(&repo_ext)?;

    verify_builtin_harness_init(&host.endpoint, &repo_claude, "claude")?;
    verify_builtin_harness_init(&host.endpoint, &repo_codex, "codex")?;

    let conflict = owner_op(
        &host.endpoint,
        "project.init",
        serde_json::json!({
            "provider": "codex",
            "harness": "claude",
            "repo": repo_claude.display().to_string(),
            "agent": "main",
            "idempotency_key": "ipc-init-conflict"
        }),
        Some("ipc-init-conflict"),
        None,
    );
    assert!(conflict.is_err(), "conflicting provider+harness must fail");

    let both_err = owner_op(
        &host.endpoint,
        "project.init",
        serde_json::json!({
            "harness": "claude",
            "repo": repo_ext.display().to_string(),
            "agent": "main",
            "preset": "full",
            "profile": "locked",
            "idempotency_key": "ipc-init-both-preset-profile"
        }),
        Some("ipc-init-both-preset-profile"),
        None,
    );
    assert!(both_err.is_err(), "preset + different profile must refuse");

    verify_profile_and_external_init(&host, &repo_ext, &repo_claude)?;
    host.shutdown()
}

fn open_approved_external_seat(
    host: &LiveHost,
) -> Result<(BlockingConnection, BlockingConnection, SessionId), Box<dyn std::error::Error>> {
    let opts = client_opts(host.endpoint.generation);
    let mut witness = BlockingIpcClient::connect_authenticated(
        &host.endpoint,
        ClientCredential::ExternalClaim(Box::new(ExternalClaimBootstrap {
            project: Some(host.home.project.clone()),
            cwd: NativePath::from_local(host.home.home.clone())?,
            agent: host.external_agent.to_string(),
            connection_nonce: [7; 32],
        })),
        reply_limit()?,
        &opts,
    )?;
    let opened: ExternalClaimOpenOutput = serde_json::from_value(
        seat_external(
            &mut witness,
            host.endpoint.generation,
            1,
            ExternalRequest::ClaimOpen,
        )?
        .value,
    )?;
    let claim_id = opened.claim_id.clone();
    let endpoint_for_approve = host.endpoint.clone();
    let approve_thread = std::thread::spawn(move || -> Result<ExternalApproveOutput, String> {
        let out = owner_external(&endpoint_for_approve, ExternalRequest::Approve { claim_id })
            .map_err(|e| e.to_string())?;
        serde_json::from_value(out.value).map_err(|e| e.to_string())
    });
    let approved_bridge: ExternalClaimApproved = serde_json::from_value(
        seat_external(
            &mut witness,
            host.endpoint.generation,
            2,
            ExternalRequest::ClaimWait {
                claim_id: opened.claim_id,
            },
        )?
        .value,
    )?;
    let approved = approve_thread
        .join()
        .map_err(|_| "approve thread panicked")??;
    assert_eq!(approved.session_id, approved_bridge.session_id);
    let seat = BlockingIpcClient::connect_authenticated(
        &host.endpoint,
        ClientCredential::ExternalSession(Secret::new(approved_bridge.capability.into_bytes())?),
        reply_limit()?,
        &opts,
    )?;
    Ok((witness, seat, approved.session_id))
}

fn verify_seat_session_preconditions(
    host: &LiveHost,
    seat: &mut BlockingConnection,
    active_session: &SessionId,
    wrong_session: &SessionId,
) -> Check {
    let busy: ExternalSessionActivityOutput = serde_json::from_value(
        seat_external(
            seat,
            host.endpoint.generation,
            1,
            ExternalRequest::SessionActivity {
                project: Some(host.home.project.clone()),
                agent: None,
                session_id: Some(active_session.clone()),
                state: ActivityState::Busy,
            },
        )?
        .value,
    )?;
    assert_eq!(&busy.session_id, active_session);

    let bad_act = seat_external(
        seat,
        host.endpoint.generation,
        2,
        ExternalRequest::SessionActivity {
            project: Some(host.home.project.clone()),
            agent: None,
            session_id: Some(wrong_session.clone()),
            state: ActivityState::Idle,
        },
    )
    .err()
    .ok_or("mismatched session_id on external session_activity must refuse")?;
    assert_eq!(bad_act.code(), Code::StateConflict);

    let ok_wait: ExternalMailWaitOutput = serde_json::from_value(
        seat_external(
            seat,
            host.endpoint.generation,
            3,
            ExternalRequest::MailWait {
                project: Some(host.home.project.clone()),
                agent: None,
                session_id: Some(active_session.clone()),
                after: None,
                timeout_ms: Some(50),
            },
        )?
        .value,
    )?;
    assert_eq!(ok_wait.session_id.as_ref(), Some(active_session));

    let bad_wait = seat_external(
        seat,
        host.endpoint.generation,
        4,
        ExternalRequest::MailWait {
            project: Some(host.home.project.clone()),
            agent: None,
            session_id: Some(wrong_session.clone()),
            after: None,
            timeout_ms: Some(50),
        },
    )
    .err()
    .ok_or("mismatched session_id on external mail_wait must refuse")?;
    assert_eq!(bad_wait.code(), Code::StateConflict);

    let opts = client_opts(host.endpoint.generation);
    let agent_toggle = seat
        .exchange(
            IpcEnvelope {
                version: se_types::API_VERSION,
                request_id: 5,
                generation: host.endpoint.generation,
                authority: None,
                presence: None,
                cli_selections: None,
                request: IpcRequest::Operation(RawOperation {
                    name: "config.set".into(),
                    arguments: serde_json::json!({
                        "key": format!("agent.{}.external", host.external_agent),
                        "value": "false",
                        "idempotency_key": "seat-try-toggle-external"
                    }),
                    key: Some(IdempotencyKey::new("seat-try-toggle-external")?),
                }),
            },
            &opts,
        )
        .err()
        .ok_or("external seat must not toggle its own external flag")?;
    assert_eq!(agent_toggle.code(), Code::OwnerRequired);
    Ok(())
}

fn verify_owner_session_preconditions(
    host: &LiveHost,
    active_session: &SessionId,
    wrong_session: &SessionId,
) -> Check {
    let owner_idle: ExternalSessionActivityOutput = serde_json::from_value(
        owner_external(
            &host.endpoint,
            ExternalRequest::SessionActivity {
                project: Some(host.home.project.clone()),
                agent: Some(host.external_agent.to_string()),
                session_id: Some(active_session.clone()),
                state: ActivityState::Idle,
            },
        )?
        .value,
    )?;
    assert!(owner_idle.turn_ended);

    let owner_bad_act = owner_external(
        &host.endpoint,
        ExternalRequest::SessionActivity {
            project: Some(host.home.project.clone()),
            agent: Some(host.external_agent.to_string()),
            session_id: Some(wrong_session.clone()),
            state: ActivityState::Busy,
        },
    )
    .err()
    .ok_or("mismatched session_id on owner session_activity must refuse")?;
    assert_eq!(owner_bad_act.code(), Code::StateConflict);

    let owner_wait: ExternalMailWaitOutput = serde_json::from_value(
        owner_external(
            &host.endpoint,
            ExternalRequest::MailWait {
                project: Some(host.home.project.clone()),
                agent: Some(host.external_agent.to_string()),
                session_id: Some(active_session.clone()),
                after: None,
                timeout_ms: Some(50),
            },
        )?
        .value,
    )?;
    assert_eq!(owner_wait.session_id.as_ref(), Some(active_session));

    let owner_bad_wait = owner_external(
        &host.endpoint,
        ExternalRequest::MailWait {
            project: Some(host.home.project.clone()),
            agent: Some(host.external_agent.to_string()),
            session_id: Some(wrong_session.clone()),
            after: None,
            timeout_ms: Some(50),
        },
    )
    .err()
    .ok_or("mismatched session_id on owner mail_wait must refuse")?;
    assert_eq!(owner_bad_wait.code(), Code::StateConflict);
    Ok(())
}

#[test]
fn ipc_external_session_activity_and_mail_wait_preconditions() -> Check {
    let host = spawn_live_host()?;
    let (witness, mut seat, active_session) = open_approved_external_seat(&host)?;
    let wrong_session = SessionId::from_parts(1_700_000_000_000, [0x99; 10])?;
    assert_ne!(active_session, wrong_session);

    verify_seat_session_preconditions(&host, &mut seat, &active_session, &wrong_session)?;
    verify_owner_session_preconditions(&host, &active_session, &wrong_session)?;

    owner_external(
        &host.endpoint,
        ExternalRequest::Revoke {
            project: Some(host.home.project.clone()),
            agent: host.external_agent.to_string(),
        },
    )?;
    drop(seat);
    drop(witness);

    let no_lease_wait = owner_external(
        &host.endpoint,
        ExternalRequest::MailWait {
            project: Some(host.home.project.clone()),
            agent: Some(host.external_agent.to_string()),
            session_id: Some(active_session.clone()),
            after: None,
            timeout_ms: Some(50),
        },
    )
    .err()
    .ok_or("owner mail_wait with session_id must refuse when no live lease exists")?;
    assert_eq!(no_lease_wait.code(), Code::StateConflict);

    let no_lease_act = owner_external(
        &host.endpoint,
        ExternalRequest::SessionActivity {
            project: Some(host.home.project.clone()),
            agent: Some(host.external_agent.to_string()),
            session_id: Some(active_session),
            state: ActivityState::Busy,
        },
    )
    .err()
    .ok_or("owner session_activity with session_id must refuse when no live lease exists")?;
    assert_eq!(no_lease_act.code(), Code::StateConflict);

    let seat_only_wait: ExternalMailWaitOutput = serde_json::from_value(
        owner_external(
            &host.endpoint,
            ExternalRequest::MailWait {
                project: Some(host.home.project.clone()),
                agent: Some(host.external_agent.to_string()),
                session_id: None,
                after: None,
                timeout_ms: Some(50),
            },
        )?
        .value,
    )?;
    assert!(seat_only_wait.session_id.is_none());
    host.shutdown()
}

fn start_live_host_from_fixture(
    f: Fixture,
    config: Option<(se_config::config_policy::ConfigFile, std::path::PathBuf)>,
) -> Result<LiveHost, Box<dyn std::error::Error>> {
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
        if let Some((parsed, path)) = config {
            runtime.configure_file(parsed, path)?;
        }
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
        external_agent: f.a.clone(),
        home: f,
    })
}

#[test]
fn ipc_project_init_custom_bypass_profile_requires_human_terminal() -> Check {
    let f = Fixture::new()?;
    seed(&f)?;
    let cfg_path = f.options.state_directory.join("config.toml");
    let raw_cfg = "version = 1\n[profiles.custom-bypass]\nsandbox = \"workspace-write\"\nnetwork = true\nbypass = true\n";
    std::fs::write(&cfg_path, raw_cfg)?;
    let parsed_cfg: se_config::config_policy::ConfigFile = toml::from_str(raw_cfg)?;
    let host = start_live_host_from_fixture(f, Some((parsed_cfg, cfg_path)))?;
    let repo = host.home.home.join("repo-custom-bypass");
    std::fs::create_dir_all(&repo)?;

    let refused = owner_op_with_presence(
        &host.endpoint,
        "project.init",
        serde_json::json!({
            "harness": "claude",
            "repo": repo.display().to_string(),
            "agent": "main",
            "profile": "custom-bypass",
            "idempotency_key": "ipc-init-bypass-no-tty"
        }),
        Some("ipc-init-bypass-no-tty"),
        None,
        Some(owner_presence_with_tty(false)?),
    )
    .err()
    .ok_or("custom non-preset bypass profile without human terminal must refuse")?;
    assert_eq!(refused.code(), Code::HumanTerminalRequired);

    let allowed = owner_op_with_presence(
        &host.endpoint,
        "project.init",
        serde_json::json!({
            "harness": "claude",
            "repo": repo.display().to_string(),
            "agent": "main",
            "profile": "custom-bypass",
            "idempotency_key": "ipc-init-bypass-with-tty"
        }),
        Some("ipc-init-bypass-with-tty"),
        None,
        Some(owner_presence_with_tty(true)?),
    )?;
    assert_eq!(
        allowed.value["agent"]["permission_profile"]["name"],
        "custom-bypass"
    );
    host.shutdown()
}

#[test]
fn ipc_managed_session_mail_wait_preconditions() -> Check {
    let f = Fixture::new()?;
    seed(&f)?;
    let managed_session = session::session()?;
    let token = "managed-mail-wait:synthetic-session-credential";
    let issued = credential(
        &managed_session,
        "session",
        token,
        now()? + 300_000_000,
        now()? + 60_000_000,
    )?;
    let EventBody::CredentialIssued {
        credential: cred_id,
        ..
    } = &issued
    else {
        return Err("expected CredentialIssued".into());
    };
    let cred_id = *cred_id;
    {
        let (mut d, lease) = direct(&f)?;
        d.append(
            f.batch(
                f.owner_project(),
                Some(request("seed-managed-mail-wait")?),
                vec![
                    session::prepared(&f, &managed_session, &f.a),
                    issued,
                    session::activated(&managed_session)?,
                    EventBody::CredentialActivated {
                        credential: cred_id,
                        session: managed_session.clone(),
                        expected: revision(1)?,
                        first_request: Some(session::record()?),
                    },
                ],
            )?,
            &*lease,
        )?;
        d.close()?;
    }
    let host = start_live_host_from_fixture(f, None)?;

    let opts = client_opts(host.endpoint.generation);
    let mut conn = BlockingIpcClient::connect_authenticated(
        &host.endpoint,
        ClientCredential::Session(Secret::new(token.as_bytes().to_vec())?),
        reply_limit()?,
        &opts,
    )?;
    let matched: ExternalMailWaitOutput = serde_json::from_value(
        seat_external(
            &mut conn,
            host.endpoint.generation,
            1,
            ExternalRequest::MailWait {
                project: Some(host.home.project.clone()),
                agent: None,
                session_id: Some(managed_session.clone()),
                after: None,
                timeout_ms: Some(25),
            },
        )?
        .value,
    )?;
    assert_eq!(matched.status, "empty");
    assert_eq!(matched.session_id.as_ref(), Some(&managed_session));

    let wrong_session = SessionId::from_parts(1_700_000_000_000, [0x77; 10])?;
    assert_ne!(wrong_session, managed_session);
    let mismatched = seat_external(
        &mut conn,
        host.endpoint.generation,
        2,
        ExternalRequest::MailWait {
            project: Some(host.home.project.clone()),
            agent: None,
            session_id: Some(wrong_session),
            after: None,
            timeout_ms: Some(25),
        },
    )
    .err()
    .ok_or("managed session mail_wait with mismatched session_id must refuse")?;
    assert_eq!(mismatched.code(), Code::StateConflict);
    drop(conn);
    host.shutdown()
}
