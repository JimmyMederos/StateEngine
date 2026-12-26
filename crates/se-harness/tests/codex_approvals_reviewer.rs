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
fn verify_thread_accepts_user_and_legacy_omission_when_asking() -> Check {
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
        for reviewer in [Some(json!("user")), None] {
            let reply = thread_reply(&dir, wire_policy, "thread-1", None, reviewer);
            assert_eq!(
                verify_thread(&start_plan, &reply, None)?.as_str(),
                "thread-1"
            );
        }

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
fn verify_thread_refuses_non_user_reviewer_when_asking() -> Check {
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
            json!("auto_review"),
            json!("guardian_subagent"),
            Value::Null,
            json!(true),
            json!(42),
            json!({"reviewer": "user"}),
        ] {
            let expected_echo = bad.to_string();
            let cases = [
                (
                    &start_plan,
                    thread_reply(&dir, wire_policy, "thread-1", None, Some(bad.clone())),
                    None,
                ),
                (
                    &resume_plan,
                    thread_reply(
                        &dir,
                        wire_policy,
                        "thread-child",
                        Some(saved.as_str()),
                        Some(bad),
                    ),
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
    }

    type RecordedRequests = Arc<Mutex<Vec<(String, Value)>>>;

    struct HandshakeRun {
        outcome: se_types::Result<se_harness::LaunchOutcome>,
        seen: Vec<(String, Value)>,
        recorded: RecordedRequests,
        server: tokio::task::JoinHandle<()>,
        _root: directory::PrivateDirectory,
    }

    fn spawn_ws_server(
        listener: UnixListener,
        reply_cwd: PathBuf,
        scenario: &Scenario,
    ) -> (RecordedRequests, tokio::task::JoinHandle<()>) {
        let recorded = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let recorded_server = recorded.clone();
        let reply_policy = match scenario.approval {
            Approval::Never => "never",
            Approval::OnRequest => "on-request",
            Approval::Untrusted => "untrusted",
        };
        let status = scenario.thread_read_status;
        let echoed_reviewer = scenario.echoed_reviewer.clone();
        let reply_thread_id = scenario.reply_thread_id;
        let reply_forked_from = scenario.reply_forked_from;

        let server = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                return;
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
                    log.push((method.clone(), params));
                }
                let Some(id) = message.get("id").cloned() else {
                    continue;
                };
                let response = match method.as_str() {
                    "initialize" => json!({"id": id, "result": {"userAgent": "codex-test"}}),
                    "config/read" => json!({
                        "id": id,
                        "error": {"code": -32601, "message": "method not found"}
                    }),
                    "thread/read" => json!({
                        "id": id,
                        "result": {"thread": {"status": {"type": status}}}
                    }),
                    "thread/start" | "thread/resume" | "thread/fork" => json!({
                        "id": id,
                        "result": thread_reply(
                            &reply_cwd,
                            reply_policy,
                            reply_thread_id,
                            reply_forked_from,
                            echoed_reviewer.clone(),
                        )
                    }),
                    "turn/start" => json!({"id": id, "result": {"turn": {"id": "turn-1"}}}),
                    _ => json!({"id": id, "result": {}}),
                };
                if writer
                    .send(WsMessage::text(response.to_string()))
                    .await
                    .is_err()
                {
                    break;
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
        std::fs::write(&fake_codex, "#!/bin/sh\necho 'codex-cli 0.152.0'\n")?;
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
            outcome,
            seen,
            recorded,
            server,
            _root: root,
        })
    }

    #[tokio::test]
    async fn handshake_start_resume_and_fork_send_user_approvals_reviewer() -> Check {
        let cx = CallContext::new(Generation::new(1)?, Duration::from_secs(10));

        // 1. Fresh thread/start with explicit `"user"` echo -> succeeds and starts initial turn.
        let run = run_handshake(Scenario {
            approval: Approval::OnRequest,
            resume: Read::Absent {
                checked: "fresh".into(),
            },
            thread_read_status: "idle",
            echoed_reviewer: Some(json!("user")),
            reply_thread_id: "thread-start-1",
            reply_forked_from: None,
        })
        .await?;
        let outcome = run.outcome?;
        let start_req = run
            .seen
            .iter()
            .find(|(method, _)| method == "thread/start")
            .ok_or("missing thread/start request")?;
        assert_eq!(start_req.1["approvalsReviewer"], "user");
        outcome.binding.start_initial(cx.clone()).await?;
        let after = run.recorded.lock().map_err(|_| "recorded lock")?.clone();
        assert!(after.iter().any(|(method, _)| method == "turn/start"));
        drop(outcome);
        run.server.abort();

        // 2. Resume (`thread/read` reports idle) -> sends `"thread/resume"` with `"user"`.
        let saved = ProviderSessionId::new("thread-saved")?;
        let run = run_handshake(Scenario {
            approval: Approval::Untrusted,
            resume: Read::Present {
                value: saved.clone(),
            },
            thread_read_status: "idle",
            echoed_reviewer: None,
            reply_thread_id: "thread-saved",
            reply_forked_from: None,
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

        // 3. Fork (`thread/read` reports systemError) -> sends `"thread/fork"` with `"user"`.
        let run = run_handshake(Scenario {
            approval: Approval::OnRequest,
            resume: Read::Present { value: saved },
            thread_read_status: "systemError",
            echoed_reviewer: Some(json!("user")),
            reply_thread_id: "thread-forked",
            reply_forked_from: Some("thread-saved"),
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
    async fn handshake_refuses_mismatched_approvals_reviewer_without_starting_turn() -> Check {
        let saved = ProviderSessionId::new("thread-saved")?;
        let cases = [
            (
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
                },
                "\"auto_review\"",
            ),
            (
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
                },
                "\"guardian_subagent\"",
            ),
            (
                "thread/fork",
                Scenario {
                    approval: Approval::OnRequest,
                    resume: Read::Present { value: saved },
                    thread_read_status: "systemError",
                    echoed_reviewer: Some(json!(true)),
                    reply_thread_id: "thread-forked",
                    reply_forked_from: Some("thread-saved"),
                },
                "true",
            ),
        ];

        for (expected_method, scenario, expected_echo) in cases {
            let run = run_handshake(scenario).await?;
            let err = run
                .outcome
                .err()
                .ok_or("mismatched approvalsReviewer must fail attach_transport")?;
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
                .find(|(method, _)| method == expected_method)
                .ok_or("expected thread request missing")?;
            assert_eq!(req.1["approvalsReviewer"], "user");
            assert!(
                !run.seen.iter().any(|(method, _)| method == "turn/start"),
                "no turn/start may be sent after reviewer mismatch on {expected_method}"
            );
            run.server.abort();
        }
        Ok(())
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
}
