#![cfg(all(feature = "listener", target_os = "linux"))]
#[path = "support/wave2_host_fixture.rs"]
mod host;
#[path = "../../se-store/tests/support/host_fixture.rs"]
#[allow(
    dead_code,
    reason = "shared host writer setup for seeding verified sessions"
)]
mod native_host;
use host::{fixture::*, *};
use se_config::config_policy::{
    ConfigFile,
    harness::{Driver, HarnessDescriptor, PermissionChoice},
};
use se_host::{
    client::{
        BlockingIpcClient, ClientOptions, lease::ClientCredential, wire::DEFAULT_REPLY_BYTES,
    },
    *,
};
use se_store::*;
use se_types::{AgentId, IdempotencyKey, NativePath, ProjectId, Secret, SessionId};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

fn test_config() -> ConfigFile {
    let mut cfg = ConfigFile::default();
    for name in ["h1", "h2"] {
        cfg.harnesses.insert(
            name.into(),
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
    }
    cfg
}

fn build_process_identity(
    agent: &AgentId,
    session: &SessionId,
    lifecycle: &se_types::LifecycleId,
    salt: u8,
) -> Result<Box<ProcessIdentityRecord>, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let pid_raw = 4_000_000 + u32::from(salt);
    let boot_bytes = [3u8; 16];
    let boot_id = se_types::BootId::new(uuid::Uuid::from_bytes(boot_bytes).to_string())?;
    let machine_id = se_types::MachineId::new("test-machine-b2")?;
    let owner_proc = se_proc::ProcessIdentity {
        machine: machine_id.clone(),
        boot: se_proc::BootIdentity::Linux {
            boot_id: boot_bytes,
        },
        start: se_proc::StartIdentity::Linux { start_ticks: 10 },
        pid: se_proc::ProcessId(100),
        image: exe.clone(),
    };
    let root_proc = se_proc::ProcessIdentity {
        machine: machine_id.clone(),
        boot: se_proc::BootIdentity::Linux {
            boot_id: boot_bytes,
        },
        start: se_proc::StartIdentity::Linux { start_ticks: 20 },
        pid: se_proc::ProcessId(pid_raw),
        image: exe.clone(),
    };
    let record = se_proc::ProcessRecord {
        macos_boot_session: None,
        format_version: 1,
        lifecycle: lifecycle.clone(),
        host: se_proc::HostInstanceId([7; 16]),
        owner: owner_proc,
        generation: se_proc::GenerationId::new(1)?,
        root: root_proc.clone(),
        scope: se_proc::ScopeIdentity::LinuxTracked {
            process_group: root_proc.pid,
            root: root_proc,
        },
        tracked_obligations: None,
        guarantee: se_proc::ContainmentGuarantee::Uncontained {
            reason: se_proc::UncontainedReason::NoUserManager,
        },
        entry: se_proc::EntryMethod::LinuxProcessGroup,
        state: se_proc::LifecycleState::Running,
        ownership_release: None,
        exit_status: None,
        observed_at_unix_ns: 2,
        argv_sha256: [salt; 32],
    };
    let checkpoint = se_proc::Checkpoint {
        format_version: 1,
        lifecycle: lifecycle.clone(),
        principal: se_proc::CheckpointPrincipal::Agent(agent.clone()),
        session: Some(session.clone()),
        root_identity: se_proc::RootPublication::Identified,
        checkpoint: se_proc::CheckpointKind::Process(record),
    };
    let custody_bytes = se_proc::encode_checkpoint(&checkpoint)?;
    let instance = se_types::ProcessInstance::from_observation(se_types::ProcessFields {
        machine: machine_id,
        boot: boot_id,
        pid: NonZeroU32::new(pid_raw).ok_or("pid")?,
        started: se_types::StartIdentity::Linux { start_ticks: 20 },
        executable: NativePath::from_local(exe)?,
        argv_sha256: se_types::Sha256::from_bytes([salt; 32]),
    })?;
    Ok(Box::new(ProcessIdentityRecord {
        record: lifecycle.clone(),
        principal: Actor::Agent(agent.clone()),
        session: Some(session.clone()),
        root_identity: RootIdentityState::Identified,
        instance: RecordedIdentity::Present(instance),
        custody: NativeCustody {
            format_version: 1,
            record: custody_bytes,
        },
        containment: ContainmentFact::NotLaunched,
    }))
}

struct VerifiedSeed<'a> {
    agent: &'a AgentId,
    provider: Provider,
    harness: Option<&'a str>,
    conversation: &'a str,
    salt: u8,
}

type EvidenceParts = (Option<NativePath>, Vec<u8>, Vec<u8>);

fn build_evidence(
    f: &Fixture,
    seed: &VerifiedSeed<'_>,
    session: &SessionId,
) -> Result<EvidenceParts, Box<dyn std::error::Error>> {
    if seed.provider == Provider::Acp {
        let meta = serde_json::to_vec(&json!({
            "schema": "se.acp-completed-source/v1",
            "project": f.project.as_str(),
            "agent": seed.agent.as_str(),
            "session": session.as_str(),
            "conversation": seed.conversation,
            "root": f.home.to_string_lossy(),
        }))?;
        Ok((None, meta, b"acp canonical turn".to_vec()))
    } else {
        let path = f.home.join(format!("verified-{}.jsonl", seed.salt));
        let payload = b"verified transcript line\n".to_vec();
        std::fs::write(&path, &payload)?;
        let pin = se_proc::NativeSourcePin::open(&path)?.ok_or("missing transcript file")?;
        Ok((
            Some(NativePath::from_local(path)?),
            pin.identity().to_vec(),
            payload,
        ))
    }
}

struct CaptureEndContext {
    session: SessionId,
    lifecycle: se_types::LifecycleId,
    proc_identity: Box<ProcessIdentityRecord>,
    source_id: RecordId,
    evidence: EvidenceParts,
    start_event: se_types::EventId,
}

fn submit_capture_and_end(
    rt: &tokio::runtime::Runtime,
    client: &se_store::SqliteClient,
    f: &Fixture,
    seed: &VerifiedSeed<'_>,
    ctx: CaptureEndContext,
) -> Check {
    use sha2::{Digest, Sha256};

    let CaptureEndContext {
        session,
        lifecycle,
        proc_identity,
        source_id,
        evidence: (evidence_path, incarnation, payload_bytes),
        start_event,
    } = ctx;
    let session = &session;
    let digest: [u8; 32] = Sha256::digest(&payload_bytes).into();
    let len = payload_bytes.len() as u64;
    let turn_id = RecordId::from_parts(1_700_000_000_800 + u64::from(seed.salt), [seed.salt; 10])?;
    let rev1 = Expected::Revision(se_store::Revision {
        value: std::num::NonZeroU64::MIN,
    });
    let rev2 = Expected::Revision(se_store::Revision {
        value: std::num::NonZeroU64::new(2).ok_or("rev 2")?,
    });
    let mut seat_adm = f.admission(
        Scope::Project(f.project.clone()),
        Actor::Agent(seed.agent.clone()),
    );
    seat_adm.session = Some(session.clone());
    let mut capture_batch = f.batch(
        seat_adm,
        None,
        vec![
            EventBody::SessionTurn {
                turn: turn_id,
                agent: seed.agent.clone(),
                session: session.clone(),
                provider: seed.provider,
                vendor_ref: format!("turn-{}", seed.salt),
                role: Role::Assistant,
                text: InputText::Inline("verified turn reply".into()),
                evidence: SourceEvidence {
                    path: evidence_path,
                    incarnation: incarnation.clone(),
                    offset: 0,
                    length: len,
                    sha256: Some(digest),
                },
            },
            EventBody::CaptureProgress {
                source: source_id,
                expected: rev1,
                incarnation,
                old_offset: 0,
                new_offset: len,
                last_turn: turn_id,
                replay_evidence: None,
            },
            EventBody::CaptureVerified {
                source: source_id,
                session: session.clone(),
                offset: len,
            },
        ],
    )?;
    for event in &mut capture_batch.events {
        event.header.session = Some(session.clone());
    }
    rt.block_on(client.submit(capture_batch)?)?;

    let end_batch = f.batch(
        f.owner_project(),
        Some(request(&format!("verified-end-{}", seed.salt))?),
        vec![
            EventBody::ProcessTransition {
                process: lifecycle,
                identity: proc_identity,
                expected: rev1,
                from: ProcessState::Running,
                to: ProcessState::Exited,
                observation: start_event,
                recovery_reason: None,
                outcome: "exited cleanly".into(),
                containment: ContainmentFact::NotLaunched,
            },
            EventBody::SessionEnded {
                session: session.clone(),
                expected: rev2,
                reason: InputText::Inline("stopped".into()),
                final_turn: None,
                final_cursor: None,
            },
        ],
    )?;
    rt.block_on(client.submit(end_batch)?)?;
    Ok(())
}

fn seed_verified_stopped_session(
    rt: &tokio::runtime::Runtime,
    client: &se_store::SqliteClient,
    f: &Fixture,
    seed: &VerifiedSeed<'_>,
) -> Result<SessionId, Box<dyn std::error::Error>> {
    let s = u64::from(seed.salt);
    let session = SessionId::from_parts(1_700_000_000_500 + s, [seed.salt; 10])?;
    let lifecycle = se_types::LifecycleId::from_parts(1_700_000_000_600 + s, [seed.salt; 10])?;
    let source_id =
        se_core::ops::process_commit::session_credential_id(&session, "capture-source")?;
    let proc_identity = build_process_identity(seed.agent, &session, &lifecycle, seed.salt)?;
    let evidence = build_evidence(f, seed, &session)?;
    let rev1 = Expected::Revision(se_store::Revision {
        value: std::num::NonZeroU64::MIN,
    });
    let start_batch = f.batch(
        f.owner_project(),
        Some(request(&format!("verified-start-{}", seed.salt))?),
        vec![
            EventBody::SessionPrepared {
                session: session.clone(),
                agent: seed.agent.clone(),
                provider: seed.provider,
                harness: SessionHarness::Recorded(seed.harness.map(str::to_owned)),
                surface: Some(SessionSurface::Headless),
                native_ref: seed.conversation.into(),
                consent: Consent::Capture,
                generation: 1,
                expected: Expected::Absent,
            },
            EventBody::ProcessRegistered {
                identity: proc_identity.clone(),
                initial: ProcessState::Running,
            },
            EventBody::SessionActivated {
                session: session.clone(),
                expected: rev1,
                incumbent: None,
                process: Some(lifecycle.clone()),
                containment: ContainmentFact::NotLaunched,
                witnesses: vec![],
            },
            EventBody::CaptureSource {
                source: source_id,
                session: session.clone(),
                consent: Consent::Capture,
                native_ref: seed.conversation.into(),
                incarnation: evidence.1.clone(),
                expected: Expected::Absent,
            },
        ],
    )?;
    let start_receipt = rt.block_on(client.submit(start_batch)?)?;
    submit_capture_and_end(
        rt,
        client,
        f,
        seed,
        CaptureEndContext {
            session: session.clone(),
            lifecycle,
            proc_identity,
            source_id,
            evidence,
            start_event: start_receipt.primary_event,
        },
    )?;
    Ok(session)
}

fn seed_agents_and_sessions(
    f: &Fixture,
    rt: &tokio::runtime::Runtime,
) -> Result<(AgentId, AgentId), Box<dyn std::error::Error>> {
    let claude_agent = f.b.clone();
    let acp_agent = AgentId::from_parts(1_700_000_000_988, [88; 10])?;
    let profile_of = |provider: Provider, harness: Option<&str>| Profile {
        provider_settings: Default::default(),
        provider,
        harness: harness.map(str::to_owned),
        model: None,
        permission: PermissionProfile::WorkspaceWrite,
        named_profile: "default".into(),
        effort: None,
        external: false,
    };
    let (mut direct, lease) = direct(f)?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("seed-b2-agents")?),
            vec![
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
                    agent: f.a.clone(),
                    profile: profile_of(Provider::Claude, None),
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: claude_agent.clone(),
                    profile: profile_of(Provider::Claude, None),
                    expected: Expected::Absent,
                },
                EventBody::PrincipalRegistered {
                    principal: Actor::Agent(acp_agent.clone()),
                    kind: PrincipalKind::Agent,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: "acp-worker".into(),
                    role: String::new(),
                    ephemeral: None,
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: acp_agent.clone(),
                    profile: profile_of(Provider::Acp, Some("h1")),
                    expected: Expected::Absent,
                },
            ],
        )?,
        &*lease,
    )?;
    direct.close()?;
    drop(lease);

    let (host, lease) = native_host::host_from_existing(f)?;
    let writer = host.start_writer(native_host::options(64)?, lease)?;
    let client = writer.client();
    seed_verified_stopped_session(
        rt,
        &client,
        f,
        &VerifiedSeed {
            agent: &claude_agent,
            provider: Provider::Claude,
            harness: None,
            conversation: "claude-conv-b2",
            salt: 61,
        },
    )?;
    seed_verified_stopped_session(
        rt,
        &client,
        f,
        &VerifiedSeed {
            agent: &acp_agent,
            provider: Provider::Acp,
            harness: Some("h1"),
            conversation: "acp-conv-b2",
            salt: 62,
        },
    )?;
    drop(client);
    let drained = rt.block_on(writer.drain(Duration::from_secs(5)))?;
    drop(drained);
    Ok((claude_agent, acp_agent))
}

fn owner_call(
    endpoint: &EndpointRecord,
    project: &ProjectId,
    name: &str,
    mut arguments: Value,
    key: Option<&str>,
) -> se_types::Result<OperationOutput> {
    if let (Some(k), Some(obj)) = (key, arguments.as_object_mut()) {
        obj.entry("idempotency_key").or_insert_with(|| json!(k));
    }
    let opts = ClientOptions {
        expected_generation: Some(endpoint.generation),
        timeout: Duration::from_secs(15),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let mut conn = BlockingIpcClient::connect_authenticated(
        endpoint,
        ClientCredential::Machine(Secret::new(vec![23; 32])?),
        NonZeroU32::new(DEFAULT_REPLY_BYTES)
            .ok_or_else(|| se_types::SeError::invalid("limit", "nonzero"))?,
        &opts,
    )?;
    conn.exchange(
        IpcEnvelope {
            version: se_types::API_VERSION,
            request_id: 1,
            generation: endpoint.generation,
            authority: None,
            presence: None,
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

fn verify_before_and_after_switch(
    endpoint: &EndpointRecord,
    project: &ProjectId,
    claude_agent: &AgentId,
    acp_agent: &AgentId,
) -> Check {
    for (target_id, label) in [(claude_agent, "claude"), (acp_agent, "acp-h1")] {
        let show = owner_call(
            endpoint,
            project,
            "agent.show",
            json!({ "target_agent_id": target_id }),
            None,
        )?;
        let resume = &show.value["agent"]["value"]["resume"];
        assert_eq!(resume["ready"], true, "{label} before switch: {resume}");
        assert_eq!(resume["mode"], "resume", "{label} before switch: {resume}");
        let argv = resume["argv"]
            .as_array()
            .ok_or("missing argv before switch")?;
        assert!(
            argv.iter().any(|a| a == "--resume"),
            "{label} before switch: {resume}"
        );
    }

    let _ = owner_call(
        endpoint,
        project,
        "agent.configure",
        json!({ "agent": claude_agent, "harness": "codex" }),
        Some("b2-switch-claude-codex"),
    )?;
    let _ = owner_call(
        endpoint,
        project,
        "agent.configure",
        json!({ "agent": acp_agent, "harness": "h2" }),
        Some("b2-switch-h1-h2"),
    )?;

    for (target_id, label) in [(claude_agent, "claude->codex"), (acp_agent, "h1->h2")] {
        let show = owner_call(
            endpoint,
            project,
            "agent.show",
            json!({ "target_agent_id": target_id }),
            None,
        )?;
        let resume = &show.value["agent"]["value"]["resume"];
        assert_eq!(resume["ready"], false, "{label} after switch: {resume}");
        assert_eq!(resume["mode"], "new", "{label} after switch: {resume}");
        let cmd = resume["command"]
            .as_str()
            .ok_or("missing command after switch")?;
        assert!(
            !cmd.contains("--resume"),
            "{label} command must omit --resume: {cmd}"
        );
        let argv = resume["argv"]
            .as_array()
            .ok_or("missing argv after switch")?;
        assert!(
            !argv.iter().any(|a| a == "--resume"),
            "{label} argv: {resume}"
        );
    }

    let list = owner_call(endpoint, project, "agent.list", json!({}), None)?;
    let items = list.value["items"].as_array().ok_or("missing list items")?;
    for (target_id, label) in [(claude_agent, "claude->codex"), (acp_agent, "h1->h2")] {
        let row = items
            .iter()
            .find(|r| r["id"] == target_id.as_str())
            .ok_or("switched agent missing from agent.list")?;
        assert_eq!(row["resume"]["ready"], false, "{label} list: {row}");
        assert_eq!(row["resume"]["mode"], "new", "{label} list: {row}");
        let argv = row["resume"]["argv"]
            .as_array()
            .ok_or("missing list argv")?;
        assert!(
            !argv.iter().any(|a| a == "--resume"),
            "{label} list argv: {row}"
        );
    }
    Ok(())
}

#[test]
fn agent_show_and_list_keep_fresh_launch_advice_after_harness_switch_with_verified_capture() -> Check
{
    let f = Fixture::new()?;
    seed(&f)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let (claude_agent, acp_agent) = seed_agents_and_sessions(&f, &rt)?;
    std::fs::write(
        f.options.state_directory.join("config.toml"),
        toml::to_string_pretty(&test_config())?,
    )?;
    let initialized = initialize_host_process()?;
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
    let result = verify_before_and_after_switch(&endpoint, &f.project, &claude_agent, &acp_agent);
    stop.request();
    let exit = rt.block_on(task)?;
    let mut report = rt.block_on(exit.finish(&bound()?));
    let _ = rt.block_on(report.runtime.drain_storage(&bound()?));
    result
}
