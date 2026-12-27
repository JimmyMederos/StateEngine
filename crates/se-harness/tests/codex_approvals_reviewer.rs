#![cfg(feature = "listener")]

#[cfg(unix)]
#[path = "../../test-support/directory.rs"]
mod directory;

use se_config::config_policy::{
    Approval, EffectiveSandbox, LaunchPermissions, Preset, ResolvedProfile,
};
use se_harness::{
    HarnessRequest, SessionIdentity,
    codex_input::{CodexLaunch, thread, verify_thread},
};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_types::{
    AgentId, Body, Detail, IdempotencyKey, NativePath, ProjectId, ProviderSessionId, Read, Secret,
    SessionId,
};
use serde_json::{Value, json};
use std::path::Path;

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn make_request(
    dir: &Path,
    approval: Approval,
    resume: Read<ProviderSessionId>,
) -> Check<(HarnessRequest, ResolvedProfile)> {
    let resolved = ResolvedProfile {
        name: "default".into(),
        sandbox: EffectiveSandbox::WorkspaceWrite,
        approval,
        network: false,
        bypass: false,
        preset: Preset::Default,
    };
    let request = HarnessRequest {
        permissions: LaunchPermissions {
            preset: Preset::Default,
            network: false,
            ..Default::default()
        },
        resolved: resolved.clone(),
        identity: SessionIdentity {
            project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(dir.join("codex"))?,
        cwd: NativePath::from_local(dir.to_path_buf())?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Codex,
            model: None,
            permission: se_store::PermissionProfile::WorkspaceWrite,
            harness: None,
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::Workspace {
                roots: vec![dir.to_path_buf()],
                scratch: dir.to_path_buf(),
            },
            network: NetworkPolicy::Offline,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume,
        transcript_roots: Vec::new(),
        replay: None,
        initial_input: Body::new("work")?,
        launch_credential: Secret::new(vec![1; 32])?,
        mcp_bearer: Secret::new(vec![2; 32])?,
        key: IdempotencyKey::new("codex-approvals-reviewer")?,
        sign_in: None,
        agent_role: None,
        project_instructions: None,
    };
    Ok((request, resolved))
}

fn thread_reply(
    cwd: &Path,
    approval_policy: &str,
    thread_id: &str,
    forked_from: Option<&str>,
    reviewer: Option<Value>,
) -> Value {
    let mut thread_obj = json!({"id": thread_id});
    if let Some(parent) = forked_from {
        thread_obj["forkedFromId"] = json!(parent);
    }
    let mut reply = json!({
        "thread": thread_obj,
        "cwd": cwd.to_str().unwrap_or_default(),
        "approvalPolicy": approval_policy,
        "sandbox": {
            "type": "workspaceWrite",
            "writableRoots": [],
            "networkAccess": false,
            "excludeTmpdirEnvVar": true,
            "excludeSlashTmp": true,
        },
    });
    if let Some(reviewer) = reviewer {
        reply["approvalsReviewer"] = reviewer;
    }
    reply
}

#[test]
fn codex_thread_start_and_resume_request_user_approvals_reviewer() -> Check {
    let dir = std::env::current_dir()?;
    for approval in [Approval::OnRequest, Approval::Untrusted, Approval::Never] {
        let (start_req, start_res) = make_request(
            &dir,
            approval,
            Read::Absent {
                checked: "fresh".into(),
            },
        )?;
        let (method, params) = thread(&CodexLaunch {
            request: &start_req,
            resolved: &start_res,
            mcp_port: 21345,
            socket: None,
        })?;
        assert_eq!(method, "thread/start");
        assert_eq!(params["approvalsReviewer"], "user");

        let saved = ProviderSessionId::new("thread-saved")?;
        let (resume_req, resume_res) =
            make_request(&dir, approval, Read::Present { value: saved })?;
        let (method, params) = thread(&CodexLaunch {
            request: &resume_req,
            resolved: &resume_res,
            mcp_port: 21345,
            socket: None,
        })?;
        assert_eq!(method, "thread/resume");
        assert_eq!(params["approvalsReviewer"], "user");
    }
    Ok(())
}

#[test]
fn verify_thread_accepts_user_reviewer_when_asking() -> Check {
    let dir = std::env::current_dir()?;
    let saved = ProviderSessionId::new("thread-parent")?;

    for (approval, wire_policy) in [
        (Approval::OnRequest, "on-request"),
        (Approval::Untrusted, "untrusted"),
    ] {
        let (start_req, start_res) = make_request(
            &dir,
            approval,
            Read::Absent {
                checked: "fresh".into(),
            },
        )?;
        let start_plan = CodexLaunch {
            request: &start_req,
            resolved: &start_res,
            mcp_port: 21345,
            socket: None,
        };
        let reply = thread_reply(&dir, wire_policy, "thread-1", None, Some(json!("user")));
        assert_eq!(
            verify_thread(&start_plan, &reply, None)?.as_str(),
            "thread-1"
        );

        let (resume_req, resume_res) = make_request(
            &dir,
            approval,
            Read::Present {
                value: saved.clone(),
            },
        )?;
        let resume_plan = CodexLaunch {
            request: &resume_req,
            resolved: &resume_res,
            mcp_port: 21345,
            socket: None,
        };
        let fork_reply = thread_reply(
            &dir,
            wire_policy,
            "thread-child",
            Some(saved.as_str()),
            Some(json!("user")),
        );
        assert_eq!(
            verify_thread(&resume_plan, &fork_reply, Some(&saved))?.as_str(),
            "thread-child"
        );
    }
    Ok(())
}

#[test]
fn verify_thread_refuses_non_user_or_omitted_reviewer_when_asking() -> Check {
    let dir = std::env::current_dir()?;
    let saved = ProviderSessionId::new("thread-parent")?;

    for (approval, wire_policy) in [
        (Approval::OnRequest, "on-request"),
        (Approval::Untrusted, "untrusted"),
    ] {
        let (start_req, start_res) = make_request(
            &dir,
            approval,
            Read::Absent {
                checked: "fresh".into(),
            },
        )?;
        let start_plan = CodexLaunch {
            request: &start_req,
            resolved: &start_res,
            mcp_port: 21345,
            socket: None,
        };
        let (resume_req, resume_res) = make_request(
            &dir,
            approval,
            Read::Present {
                value: saved.clone(),
            },
        )?;
        let resume_plan = CodexLaunch {
            request: &resume_req,
            resolved: &resume_res,
            mcp_port: 21345,
            socket: None,
        };

        for bad in [
            None,
            Some(json!("auto_review")),
            Some(json!("guardian_subagent")),
            Some(Value::Null),
            Some(json!(true)),
            Some(json!(42)),
            Some(json!({"reviewer": "user"})),
        ] {
            let expected_echo = bad
                .as_ref()
                .map_or_else(|| "nothing".to_owned(), Value::to_string);
            let cases = [
                (
                    &start_plan,
                    thread_reply(&dir, wire_policy, "thread-1", None, bad.clone()),
                    None,
                ),
                (
                    &resume_plan,
                    thread_reply(&dir, wire_policy, "thread-child", Some(saved.as_str()), bad),
                    Some(&saved),
                ),
            ];
            for (plan, reply, forked) in cases {
                let err = verify_thread(plan, &reply, forked)
                    .err()
                    .ok_or("non-user approvalsReviewer must refuse when asking")?;
                assert!(
                    matches!(err.body.detail(), Detail::ProviderIncompatible(_)),
                    "expected incompatible error, got {err:?}"
                );
                let message = err.to_string();
                assert!(
                    message.contains("approvalsReviewer") && message.contains(&expected_echo),
                    "error must name approvalsReviewer and echoed {expected_echo}: {message}"
                );
                let Detail::ProviderIncompatible(info) = err.body.detail() else {
                    return Err("expected ProviderIncompatible detail".into());
                };
                assert!(
                    info.next_step.contains("close any other client")
                        && info.next_step.contains("fresh or forked thread"),
                    "next_step should guide recovery: {}",
                    info.next_step
                );
            }
        }
    }
    Ok(())
}

#[test]
fn verify_thread_allows_any_reviewer_when_approval_never() -> Check {
    let dir = std::env::current_dir()?;
    let (never_req, never_res) = make_request(
        &dir,
        Approval::Never,
        Read::Absent {
            checked: "fresh".into(),
        },
    )?;
    let never_plan = CodexLaunch {
        request: &never_req,
        resolved: &never_res,
        mcp_port: 21345,
        socket: None,
    };
    for reviewer in [
        Some(json!("auto_review")),
        Some(json!("guardian_subagent")),
        Some(json!("user")),
        None,
    ] {
        assert_eq!(
            verify_thread(
                &never_plan,
                &thread_reply(&dir, "never", "thread-never", None, reviewer),
                None,
            )?
            .as_str(),
            "thread-never"
        );
    }
    Ok(())
}

#[cfg(unix)]
mod handshake {
    use super::*;
    use crate::directory;
    use futures_util::{SinkExt, StreamExt};
    use se_config::config_policy::ConfigFile;
    use se_harness::{
        BlockingPool, CallContext, CodexHarness, Harness, HarnessKind, HostFuture, ProbeRequest,
        ProviderIo, ProviderIoPlatform, ProviderStream, ProviderTransport, StreamRead, StreamWrite,
        startup_timing::Timing,
    };
    use se_proc::OwnedProcess;
    use se_types::{Generation, LifecycleId};
    use std::{
        num::NonZeroU32,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::net::UnixListener;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    struct EofIo;

    impl ProviderIoPlatform for EofIo {
        fn open(&self, _: &OwnedProcess, _: &SessionIdentity) -> se_types::Result<ProviderIo> {
            Err(se_types::SeError::invalid("test io", "socket transport"))
        }
        fn read<'a>(
            &'a self,
            _: &'a ProviderTransport,
            _: ProviderStream,
            _: NonZeroU32,
            _: CallContext,
        ) -> HostFuture<'a, StreamRead> {
            Box::pin(async { Ok(StreamRead::Eof) })
        }
        fn write<'a>(
            &'a self,
            _: &'a ProviderTransport,
            bytes: Vec<u8>,
            _: CallContext,
        ) -> HostFuture<'a, StreamWrite> {
            Box::pin(async move {
                Ok(StreamWrite {
                    completed_bytes: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                    failure: None,
                })
            })
        }
        fn finish_input<'a>(
            &'a self,
            _: &'a ProviderTransport,
            _: CallContext,
        ) -> HostFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn close<'a>(&'a self, _: &'a ProviderTransport, _: CallContext) -> HostFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    struct Scenario {
        approval: Approval,
        resume: Read<ProviderSessionId>,
        thread_read_status: &'static str,
        echoed_reviewer: Option<Value>,
        reply_thread_id: &'static str,
        reply_forked_from: Option<&'static str>,
        recovery_reply: Option<(&'static str, Option<Value>)>,
    }

    struct ServerReplyConfig {
        cwd: PathBuf,
        policy: &'static str,
        status: &'static str,
        reviewer: Option<Value>,
        thread_id: &'static str,
        forked_from: Option<&'static str>,
        recovery_reply: Option<(&'static str, Option<Value>)>,
    }

    type RecordedRequests = Arc<Mutex<Vec<(String, Value)>>>;

    struct HandshakeRun {
        harness: CodexHarness,
        request: HarnessRequest,
        outcome: se_types::Result<se_harness::LaunchOutcome>,
        seen: Vec<(String, Value)>,
        recorded: RecordedRequests,
        server: tokio::task::JoinHandle<()>,
        _root: directory::PrivateDirectory,
    }

    fn build_rpc_reply(cfg: &ServerReplyConfig, id: Value, method: &str, params: &Value) -> Value {
        match method {
            "initialize" => json!({"id": id, "result": {"userAgent": "codex-test"}}),
            "config/read" => json!({
                "id": id,
                "error": {"code": -32601, "message": "method not found"}
            }),
            "thread/read" => json!({
                "id": id,
                "result": {"thread": {"status": {"type": cfg.status}}}
            }),
            "thread/resume" if params.get("config").is_none() => {
                let (pol, rev) = cfg
                    .recovery_reply
                    .clone()
                    .unwrap_or((cfg.policy, cfg.reviewer.clone()));
                let mut res = json!({
                    "thread": {
                        "id": cfg.thread_id,
                        "turns": [],
                        "status": {"type": "idle"},
                    },
                    "approvalPolicy": pol,
                });
                if let Some(rev) = rev {
                    res["approvalsReviewer"] = rev;
                }
                json!({"id": id, "result": res})
            }
            "thread/start" | "thread/resume" | "thread/fork" => json!({
                "id": id,
                "result": thread_reply(
                    &cfg.cwd,
                    cfg.policy,
                    cfg.thread_id,
                    cfg.forked_from,
                    cfg.reviewer.clone(),
                )
            }),
            "turn/start" => json!({"id": id, "result": {"turn": {"id": "turn-1"}}}),
            _ => json!({"id": id, "result": {}}),
        }
    }

    fn spawn_ws_server(
        listener: UnixListener,
        reply_cwd: PathBuf,
        scenario: &Scenario,
    ) -> (RecordedRequests, tokio::task::JoinHandle<()>) {
        let recorded = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let recorded_server = recorded.clone();
        let cfg = ServerReplyConfig {
            cwd: reply_cwd,
            policy: match scenario.approval {
                Approval::Never => "never",
                Approval::OnRequest => "on-request",
                Approval::Untrusted => "untrusted",
            },
            status: scenario.thread_read_status,
            reviewer: scenario.echoed_reviewer.clone(),
            thread_id: scenario.reply_thread_id,
            forked_from: scenario.reply_forked_from,
            recovery_reply: scenario.recovery_reply.clone(),
        };
        let max_conns = if cfg.recovery_reply.is_some() { 2 } else { 1 };
        let server = tokio::spawn(async move {
            for _ in 0..max_conns {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    continue;
                };
                let (mut writer, mut reader) = ws.split();
                while let Some(Ok(frame)) = reader.next().await {
                    let text = match frame {
                        WsMessage::Text(text) => text,
                        WsMessage::Close(_) => break,
                        _ => continue,
                    };
                    let Ok(message): Result<Value, _> = serde_json::from_str(&text) else {
                        break;
                    };
                    let method = message["method"].as_str().unwrap_or_default().to_owned();
                    let params = message.get("params").cloned().unwrap_or(Value::Null);
                    if let Ok(mut log) = recorded_server.lock() {
                        log.push((method.clone(), params.clone()));
                    }
                    let Some(id) = message.get("id").cloned() else {
                        continue;
                    };
                    let response = build_rpc_reply(&cfg, id, &method, &params);
                    if writer
                        .send(WsMessage::text(response.to_string()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        });
        (recorded, server)
    }

    async fn run_handshake(scenario: Scenario) -> Check<HandshakeRun> {
        let root = directory::private_directory()?;
        let state_home = root.join("state");
        let socket_root = root.join("sock");
        let login_dir = root.join("login");
        let work_dir = root.join("work");
        for dir in [&state_home, &socket_root, &login_dir, &work_dir] {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let fake_codex = root.join("codex");
        std::fs::write(
            &fake_codex,
            "#!/bin/sh
echo 'codex-cli 0.152.0'
",
        )?;
        std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o700))?;

        let (mut request, _) = make_request(&work_dir, scenario.approval, scenario.resume.clone())?;
        request.executable = NativePath::from_local(fake_codex.clone())?;

        let harness = CodexHarness::new(
            Arc::new(EofIo),
            BlockingPool::new(tokio::runtime::Handle::current()),
            state_home,
            socket_root,
            21345,
            ConfigFile::default(),
        );
        let cx = CallContext::new(Generation::new(1)?, Duration::from_secs(10));
        harness
            .probe(
                ProbeRequest {
                    kind: HarnessKind::CodexAppServer,
                    command: fake_codex,
                },
                cx.clone(),
            )
            .await?;
        harness.prepare_socket(&request, &cx).await?;

        let login_file = harness.login_record(&request.identity.session, &login_dir)?;
        let login_path = login_file.path.to_local()?;
        if let Some(parent) = login_path.parent() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        std::fs::write(&login_path, login_file.contents.expose())?;
        std::fs::set_permissions(&login_path, std::fs::Permissions::from_mode(0o600))?;

        let runtime_record = login_path
            .parent()
            .ok_or("missing launch dir")?
            .join("codex-runtime.json");
        let record_json: Value = serde_json::from_slice(&std::fs::read(&runtime_record)?)?;
        let socket_native: NativePath = serde_json::from_value(record_json["socket"].clone())?;
        let socket_path = socket_native.to_local()?;
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

        let (recorded, server) = spawn_ws_server(listener, work_dir, &scenario);
        let lifecycle = LifecycleId::from_parts(1_700_000_000_000, [9; 10])?;
        let mut timing = Timing::new(&request.resume);
        let outcome = harness
            .attach_transport(
                &request,
                ProviderTransport::console(),
                lifecycle,
                cx,
                &mut timing,
            )
            .await;
        let seen = recorded.lock().map_err(|_| "recorded lock")?.clone();
        Ok(HandshakeRun {
            harness,
            request,
            outcome,
            seen,
            recorded,
            server,
            _root: root,
        })
    }

    async fn assert_handshake_refused(
        expected_method: &str,
        scenario: Scenario,
        expected_echo: &str,
    ) -> Check {
        let run = run_handshake(scenario).await?;
        let err = run
            .outcome
            .err()
            .ok_or("mismatched or omitted approvalsReviewer must fail attach_transport")?;
        assert!(
            matches!(err.body.detail(), Detail::ProviderIncompatible(_)),
            "expected incompatible refusal for {expected_method}, got {err:?}"
        );
        let message = err.to_string();
        assert!(
            message.contains("approvalsReviewer") && message.contains(expected_echo),
            "refusal for {expected_method} must name approvalsReviewer and {expected_echo}: {message}"
        );
        let req = run
            .seen
            .iter()
            .find(|(m, _)| m == expected_method)
            .ok_or("expected thread request missing")?;
        assert_eq!(req.1["approvalsReviewer"], "user");
        assert!(
            !run.seen.iter().any(|(m, _)| m == "turn/start"),
            "no turn/start may be sent after reviewer mismatch on {expected_method}"
        );
        run.server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn handshake_start_sends_user_approvals_reviewer_and_starts_turn() -> Check {
        let cx = CallContext::new(Generation::new(1)?, Duration::from_secs(10));
        let run = run_handshake(Scenario {
            approval: Approval::OnRequest,
            resume: Read::Absent {
                checked: "fresh".into(),
            },
            thread_read_status: "idle",
            echoed_reviewer: Some(json!("user")),
            reply_thread_id: "thread-start-1",
            reply_forked_from: None,
            recovery_reply: None,
        })
        .await?;
        let outcome = run.outcome?;
        let start_req = run
            .seen
            .iter()
            .find(|(method, _)| method == "thread/start")
            .ok_or("missing thread/start request")?;
        assert_eq!(start_req.1["approvalsReviewer"], "user");
        outcome.binding.start_initial(cx).await?;
        let after = run.recorded.lock().map_err(|_| "recorded lock")?.clone();
        assert!(after.iter().any(|(method, _)| method == "turn/start"));
        drop(outcome);
        run.server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn handshake_resume_sends_user_approvals_reviewer() -> Check {
        let saved = ProviderSessionId::new("thread-saved")?;
        let run = run_handshake(Scenario {
            approval: Approval::Untrusted,
            resume: Read::Present { value: saved },
            thread_read_status: "idle",
            echoed_reviewer: Some(json!("user")),
            reply_thread_id: "thread-saved",
            reply_forked_from: None,
            recovery_reply: None,
        })
        .await?;
        let outcome = run.outcome?;
        let resume_req = run
            .seen
            .iter()
            .find(|(method, _)| method == "thread/resume")
            .ok_or("missing thread/resume request")?;
        assert_eq!(resume_req.1["approvalsReviewer"], "user");
        drop(outcome);
        run.server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn handshake_fork_sends_user_approvals_reviewer() -> Check {
        let saved = ProviderSessionId::new("thread-saved")?;
        let run = run_handshake(Scenario {
            approval: Approval::OnRequest,
            resume: Read::Present { value: saved },
            thread_read_status: "systemError",
            echoed_reviewer: Some(json!("user")),
            reply_thread_id: "thread-forked",
            reply_forked_from: Some("thread-saved"),
            recovery_reply: None,
        })
        .await?;
        let outcome = run.outcome?;
        let fork_req = run
            .seen
            .iter()
            .find(|(method, _)| method == "thread/fork")
            .ok_or("missing thread/fork request")?;
        assert_eq!(fork_req.1["approvalsReviewer"], "user");
        drop(outcome);
        run.server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn handshake_refuses_mismatched_or_omitted_reviewer_without_starting_turn() -> Check {
        let saved = ProviderSessionId::new("thread-saved")?;
        assert_handshake_refused(
            "thread/start",
            Scenario {
                approval: Approval::OnRequest,
                resume: Read::Absent {
                    checked: "fresh".into(),
                },
                thread_read_status: "idle",
                echoed_reviewer: Some(json!("auto_review")),
                reply_thread_id: "thread-bad-1",
                reply_forked_from: None,
                recovery_reply: None,
            },
            "\"auto_review\"",
        )
        .await?;
        assert_handshake_refused(
            "thread/start",
            Scenario {
                approval: Approval::OnRequest,
                resume: Read::Absent {
                    checked: "fresh".into(),
                },
                thread_read_status: "idle",
                echoed_reviewer: None,
                reply_thread_id: "thread-bad-omitted",
                reply_forked_from: None,
                recovery_reply: None,
            },
            "nothing",
        )
        .await?;
        assert_handshake_refused(
            "thread/resume",
            Scenario {
                approval: Approval::Untrusted,
                resume: Read::Present {
                    value: saved.clone(),
                },
                thread_read_status: "idle",
                echoed_reviewer: Some(json!("guardian_subagent")),
                reply_thread_id: "thread-saved",
                reply_forked_from: None,
                recovery_reply: None,
            },
            "\"guardian_subagent\"",
        )
        .await?;
        assert_handshake_refused(
            "thread/fork",
            Scenario {
                approval: Approval::OnRequest,
                resume: Read::Present { value: saved },
                thread_read_status: "systemError",
                echoed_reviewer: Some(json!(true)),
                reply_thread_id: "thread-forked",
                reply_forked_from: Some("thread-saved"),
                recovery_reply: None,
            },
            "true",
        )
        .await
    }

    #[tokio::test]
    async fn handshake_allows_auto_review_when_approval_never() -> Check {
        let cx = CallContext::new(Generation::new(1)?, Duration::from_secs(10));
        let run = run_handshake(Scenario {
            approval: Approval::Never,
            resume: Read::Absent {
                checked: "fresh".into(),
            },
            thread_read_status: "idle",
            echoed_reviewer: Some(json!("auto_review")),
            reply_thread_id: "thread-never",
            reply_forked_from: None,
            recovery_reply: None,
        })
        .await?;
        let outcome = run.outcome?;
        outcome.binding.start_initial(cx).await?;
        let after = run.recorded.lock().map_err(|_| "recorded lock")?.clone();
        assert!(after.iter().any(|(method, _)| method == "turn/start"));
        drop(outcome);
        run.server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn recovery_enforces_user_approvals_reviewer() -> Check {
        let cases = [
            (
                "on-request",
                Some(json!("auto_review")),
                Some("\"auto_review\""),
            ),
            ("on-request", None, Some("nothing")),
            (
                "untrusted",
                Some(json!("guardian_subagent")),
                Some("\"guardian_subagent\""),
            ),
            ("on-request", Some(json!("user")), None),
            ("never", Some(json!("auto_review")), None),
            ("never", None, None),
        ];
        for (recovery_policy, recovery_reviewer, expected_err_echo) in cases {
            let run = run_handshake(Scenario {
                approval: Approval::OnRequest,
                resume: Read::Absent {
                    checked: "fresh".into(),
                },
                thread_read_status: "idle",
                echoed_reviewer: Some(json!("user")),
                reply_thread_id: "thread-recover-1",
                reply_forked_from: None,
                recovery_reply: Some((recovery_policy, recovery_reviewer)),
            })
            .await?;
            let initial = run.outcome?;
            let conversation = initial.witness.conversation.clone();
            let cx = CallContext::new(Generation::new(2)?, Duration::from_secs(10));
            run.harness
                .close_binding(&initial.binding, cx.clone())
                .await?;
            drop(initial);

            let recovered = run
                .harness
                .recover(&run.request.identity, &conversation, None, false, cx)
                .await;
            let all = run.recorded.lock().map_err(|_| "recorded lock")?.clone();
            let resume_req = all
                .iter()
                .find(|(m, p)| m == "thread/resume" && p.get("config").is_none())
                .ok_or("missing recovery thread/resume request")?;
            assert_eq!(resume_req.1["threadId"], conversation.as_str());
            assert_eq!(resume_req.1["approvalsReviewer"], "user");

            match expected_err_echo {
                Some(echo) => {
                    let err = recovered
                        .err()
                        .ok_or("recovery must refuse mismatched or omitted reviewer")?;
                    assert!(
                        matches!(err.body.detail(), Detail::ProviderIncompatible(_)),
                        "expected incompatible recovery refusal, got {err:?}"
                    );
                    let message = err.to_string();
                    assert!(
                        message.contains("approvalsReviewer") && message.contains(echo),
                        "recovery refusal must name approvalsReviewer and {echo}: {message}"
                    );
                }
                None => drop(recovered?),
            }
            run.server.abort();
        }
        Ok(())
    }
}
