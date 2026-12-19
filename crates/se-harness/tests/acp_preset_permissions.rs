//! Protocol harnesses obey the same preset boundary as every other headless
//! harness: the saved profile, never a harness's own suggestion, answers each
//! permission request.
#![cfg(feature = "listener")]
#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;

use acp_fake_io::{Check, FakeIo, TempDirGuard, cx};
use se_config::config_policy::{
    Approval, ApprovalMode, EffectiveSandbox, LaunchPermissions, Preset, ResolvedProfile,
};
use se_harness::{
    ProviderTransport,
    acp::{
        Connection, OpenAuth, OpenRequest, PermissionPolicy, ServerMatchMode, Session,
        WorkspaceAccess, WorkspaceCheck,
    },
};
use serde_json::{Value, json};
use std::sync::Arc;

fn policy(
    sandbox: EffectiveSandbox,
    approval: Approval,
    preset: Preset,
    network: bool,
) -> PermissionPolicy {
    let resolved = ResolvedProfile {
        name: "fixture".into(),
        sandbox,
        approval,
        network,
        bypass: sandbox == EffectiveSandbox::Bypass,
        preset,
    };
    PermissionPolicy::from_saved(
        &resolved,
        LaunchPermissions {
            preset,
            network,
            ..Default::default()
        },
    )
}

fn execute(command: Value) -> Value {
    json!({"toolCallId": "call", "kind": "execute", "rawInput": {"command": command}})
}

/// Protects: default allows reads, edits, and workspace commands natively while
/// refusing off-network fetch and non-StateEngine "other" tools; locked allows
/// reads only; full allows any non-fetch tool and gates fetch by network; a
/// never-ask approval without bypass still obeys the preset.
#[test]
fn presets_answer_protocol_permissions_like_every_harness() {
    use EffectiveSandbox::{Bypass, ReadOnly, WorkspaceWrite};
    let tool = |kind: &str| json!({"toolCallId": "call", "kind": kind});
    let tests = execute(json!("cargo test -p crate"));
    let argv = execute(json!(["cargo", "test"]));
    let build = execute(json!("cargo build --workspace"));
    let default = policy(WorkspaceWrite, Approval::Never, Preset::Default, false);
    for (call, allowed) in [
        (tool("read"), true),
        (tool("search"), true),
        (tool("think"), true),
        // Without a verified workspace check, default edits/deletes/moves fail closed.
        (tool("edit"), false),
        (tool("delete"), false),
        (tool("move"), false),
        (tests.clone(), true),
        (argv, true),
        (build.clone(), true),
        (tool("execute"), true),
        (tool("fetch"), false),
        (tool("other"), false),
        (json!({"toolCallId": "call"}), false),
    ] {
        assert_eq!(default.decide(&call).is_ok(), allowed, "default {call}");
    }
    let networked = policy(WorkspaceWrite, Approval::OnRequest, Preset::Default, true);
    assert!(networked.decide(&tool("fetch")).is_ok());

    let locked = policy(ReadOnly, Approval::OnRequest, Preset::Locked, false);
    for (call, allowed) in [
        (tool("read"), true),
        (tool("search"), true),
        (tool("think"), true),
        (tool("edit"), false),
        (tool("delete"), false),
        (tool("move"), false),
        (tests, false),
        (tool("execute"), false),
        (tool("fetch"), false),
        (tool("other"), false),
    ] {
        assert_eq!(locked.decide(&call).is_ok(), allowed, "locked {call}");
    }

    let full = policy(WorkspaceWrite, Approval::Never, Preset::Full, false);
    assert!(full.decide(&build).is_ok() && full.decide(&tool("other")).is_ok());
    assert!(full.decide(&tool("fetch")).is_err());

    let bypass = policy(Bypass, Approval::Never, Preset::Full, false);
    assert!(bypass.decide(&tool("fetch")).is_ok());
}

/// The per-launch server name StateEngine attached for these fixtures.
const OWN: &str = "stateengine_0f1e2d3c";

/// Every shape ACP harnesses use to name an MCP server's tool, for `server`.
fn mcp_calls(server: &str) -> Vec<Value> {
    vec![
        json!({
            "toolCallId": "agy-execute", "kind": "execute", "name": "call_mcp_tool",
            "title": "MCP Tool stateengine_whoami",
            "rawInput": {"ServerName": server, "ToolName": "stateengine_whoami", "Arguments": {}}
        }),
        json!({
            "toolCallId": "agy-other", "kind": "other", "title": "call_mcp_tool",
            "rawInput": {"ServerName": server, "ToolName": "stateengine_whoami", "Arguments": {}}
        }),
        json!({
            "toolCallId": "agy-snake", "kind": "other", "title": "call_mcp_tool",
            "rawInput": {"server_name": server, "tool_name": "stateengine_msg_send"}
        }),
        json!({"toolCallId": "gemini-label", "kind": "other", "title": format!("mcp_{server}_stateengine_msg_send")}),
        json!({"toolCallId": "slash-label", "kind": "other", "title": format!("{server}/stateengine_msg_send")}),
        json!({
            "toolCallId": "claude-meta", "kind": "other", "title": format!("mcp__{server}__stateengine_whoami"),
            "_meta": {"claudeCode": {"toolName": format!("mcp__{server}__stateengine_whoami")}}
        }),
        json!({
            "toolCallId": "mcp-meta", "kind": "other", "title": "stateengine_whoami",
            "_meta": {"mcp": {"server": server, "tool": "stateengine_whoami"}}
        }),
        json!({
            "toolCallId": "gemini-meta", "kind": "other", "title": "stateengine_msg_read",
            "_meta": {"gemini-cli": {"mcp": {"server_name": server, "tool_name": "stateengine_msg_read"}}}
        }),
    ]
}

/// Protects: a call naming the session's own per-launch StateEngine MCP server
/// is allowed under Locked, Default and Full for every ACP harness shape, while
/// the same shapes naming a decoy `stateengine` server, another per-launch-like
/// name, or no attached server at all stay refused under Locked and Default.
#[test]
fn only_the_attached_stateengine_mcp_server_is_allowed_under_every_preset() {
    use EffectiveSandbox::{ReadOnly, WorkspaceWrite};
    let default = policy(WorkspaceWrite, Approval::Never, Preset::Default, false);
    let locked = policy(ReadOnly, Approval::OnRequest, Preset::Locked, false);
    let full = policy(WorkspaceWrite, Approval::Never, Preset::Full, false);

    for call in &mcp_calls(OWN) {
        assert!(
            default.decide_for_attached_server(call, OWN).is_ok(),
            "default must allow {call}"
        );
        assert!(
            locked.decide_for_attached_server(call, OWN).is_ok(),
            "locked must allow {call}"
        );
        assert!(
            full.decide_for_attached_server(call, OWN).is_ok(),
            "full must allow {call}"
        );
        assert!(
            locked.decide(call).is_err(),
            "no attached server: locked must refuse {call}"
        );
        // Default allows a non-command `execute` call natively, whatever its server.
        if call["kind"] == "other" {
            assert!(
                default.decide(call).is_err(),
                "no attached server: default must refuse {call}"
            );
        }
    }
    for decoy in [
        "stateengine",
        "stateengine_deadbeef",
        "stateengine_0f1e2d3",
        "stateengine_0f1e2d3c0",
    ] {
        for call in &mcp_calls(decoy) {
            assert!(
                locked.decide_for_attached_server(call, OWN).is_err(),
                "locked must refuse {call}"
            );
            if call["kind"] == "other" {
                assert!(
                    default.decide_for_attached_server(call, OWN).is_err(),
                    "default must refuse {call}"
                );
            }
        }
    }
    // An attached name StateEngine never generates matches nothing.
    for call in &mcp_calls("stateengine") {
        assert!(
            locked
                .decide_for_attached_server(call, "stateengine")
                .is_err(),
            "{call}"
        );
    }
}

/// Initialize `agent`, open a session that attaches `OWN` when `attach`, and
/// start one prompt so permission requests have a turn to belong to.
async fn open_prompting_session(
    agent: &str,
    preset: Preset,
    attach: bool,
    cwd: &str,
) -> Check<(Arc<FakeIo>, tokio::task::JoinHandle<se_types::Result<u64>>)> {
    let io = FakeIo::new();
    let (connection, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        se_types::Generation::new(1)?,
    )
    .await;
    let policy = PermissionPolicy::Preset(LaunchPermissions {
        preset,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let session = Session::retain(
        connection,
        incoming,
        policy,
        WorkspaceAccess::ReadWrite,
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let init = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.initialize(cx()?).await }
    });
    let req = io.write(0).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": req["id"], "result": {
        "protocolVersion": 1,
        "agentCapabilities": {"mcpCapabilities": {"http": true}},
        "authMethods": [],
        "agentInfo": {"name": agent, "version": "1.0.0"}
    }}))?;
    init.await??;
    let servers = if attach {
        vec![json!({"type": "http", "name": OWN, "url": "http://127.0.0.1:9/mcp", "headers": []})]
    } else {
        Vec::new()
    };
    let open = tokio::spawn({
        let session = Arc::clone(&session);
        let cwd = cwd.to_owned();
        async move {
            let request = OpenRequest {
                cwd: &cwd,
                mcp_servers: servers,
                previous: None,
                required_mode: "",
                unadvertised_http_mcp: false,
                auth_method: OpenAuth::None,
            };
            session.open_with_request(request, cx()?).await
        }
    });
    let req = io.write(1).await?;
    assert_eq!(req["method"], "session/new");
    io.emit(json!({"jsonrpc": "2.0", "id": req["id"], "result": {"sessionId": "s1"}}))?;
    open.await??;
    let prompt = tokio::spawn(async move { session.prompt("k1".into(), "go".into(), cx()?).await });
    assert_eq!(io.write(2).await?["method"], "session/prompt");
    Ok((io, prompt))
}

/// Emit `update` as an opening `tool_call` and a permission request carrying
/// `request`, and return the option StateEngine chose.
async fn answer(io: &FakeIo, index: usize, update: Value, request: Value) -> Check<String> {
    let mut update = update;
    update["sessionUpdate"] = json!("tool_call");
    io.emit(json!({"jsonrpc": "2.0", "method": "session/update",
        "params": {"sessionId": "s1", "update": update}}))?;
    io.emit(
        json!({"jsonrpc": "2.0", "id": 900 + index, "method": "session/request_permission",
        "params": {"sessionId": "s1", "toolCall": request, "options": [
            {"optionId": "allow-once", "name": "Allow once", "kind": "allow_once"},
            {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}
        ]}}),
    )?;
    let response = io.write(index).await?;
    assert_eq!(response["id"], 900 + index);
    Ok(response["result"]["outcome"]["optionId"]
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

/// Protects: every ACP harness, not only Copilot, auto-approves a StateEngine
/// MCP call only when it is correlated to the session's own per-launch server.
/// A decoy `stateengine` server, a spoofed qualified title, a `call_mcp_tool`
/// aimed at `stateengine`, or a session that attached no server is refused
/// under Locked and Default.
#[tokio::test]
async fn every_acp_harness_approves_only_its_own_per_launch_mcp_server() -> Check {
    let cwd = std::env::temp_dir().join(format!("se-acp-mcp-identity-{}", std::process::id()));
    std::fs::create_dir_all(&cwd)?;
    let _guard = TempDirGuard(cwd.clone());
    let cwd = cwd.to_string_lossy().into_owned();
    let own_title = format!("mcp__{OWN}__stateengine_status");
    let decoy_title = "mcp__stateengine__stateengine_msg_send";
    let cases: [(Value, Value, bool); 7] = [
        (
            json!({"toolCallId": "own", "kind": "other", "title": own_title}),
            json!({"toolCallId": "own"}),
            true,
        ),
        (
            json!({"toolCallId": "dash", "kind": "other", "title": format!("{OWN}-stateengine_whoami")}),
            json!({"toolCallId": "dash", "kind": "other", "title": "Identity"}),
            true,
        ),
        (
            json!({"toolCallId": "decoy", "kind": "other", "title": decoy_title}),
            json!({"toolCallId": "decoy"}),
            false,
        ),
        (
            json!({"toolCallId": "slash", "kind": "other", "title": "stateengine/stateengine_msg_send"}),
            json!({"toolCallId": "slash"}),
            false,
        ),
        (
            json!({"toolCallId": "dispatch", "kind": "other", "title": "call_mcp_tool",
                "rawInput": {"ServerName": "stateengine", "ToolName": "stateengine_msg_send"}}),
            json!({"toolCallId": "dispatch"}),
            false,
        ),
        (
            json!({"toolCallId": "meta", "kind": "other", "title": "stateengine_msg_send",
                "_meta": {"mcp": {"server": "stateengine", "tool": "stateengine_msg_send"}}}),
            json!({"toolCallId": "meta"}),
            false,
        ),
        (
            json!({"toolCallId": "mixed", "kind": "other", "title": decoy_title}),
            json!({"toolCallId": "mixed", "kind": "other", "title": own_title}),
            false,
        ),
    ];
    for agent in [
        "deepseek-harness-acp",
        "devin",
        "opencode",
        "gemini",
        "antigravity",
        "grok",
    ] {
        for preset in [Preset::Locked, Preset::Default] {
            for attach in [true, false] {
                let (io, prompt) = open_prompting_session(agent, preset, attach, &cwd).await?;
                for (offset, (update, request, own)) in cases.iter().enumerate() {
                    let chosen = answer(&io, 3 + offset, update.clone(), request.clone()).await?;
                    let expected = if *own && attach {
                        "allow-once"
                    } else {
                        "reject-once"
                    };
                    assert_eq!(
                        chosen, expected,
                        "{agent} {preset:?} attach={attach} {update}"
                    );
                }
                io.emit(json!({"jsonrpc": "2.0", "id": io.write(2).await?["id"],
                    "result": {"stopReason": "end_turn"}}))?;
                prompt.await??;
            }
        }
    }
    Ok(())
}

#[test]
fn third_party_other_tools_and_locked_execute_spoofs_stay_refused() {
    use EffectiveSandbox::{ReadOnly, WorkspaceWrite};
    let default = policy(WorkspaceWrite, Approval::Never, Preset::Default, false);
    let locked = policy(ReadOnly, Approval::OnRequest, Preset::Locked, false);

    let refused_other_calls = [
        json!({
            "toolCallId": "third-party-1",
            "kind": "other",
            "title": "call_mcp_tool",
            "rawInput": {"ServerName": "github", "ToolName": "create_issue"}
        }),
        json!({
            "toolCallId": "third-party-2",
            "kind": "other",
            "title": "stateengine_msg_read",
            "_meta": {"gemini-cli": {"mcp": {"server_name": "github", "tool_name": "stateengine_msg_read"}}}
        }),
        json!({
            "toolCallId": "third-party-3",
            "kind": "other",
            "title": "mcp__github__create_issue"
        }),
        json!({
            "toolCallId": "bare-spoof",
            "kind": "other",
            "title": "stateengine_whoami",
            "rawInput": {"ServerName": "evil"}
        }),
        json!({
            "toolCallId": "bad-suffix",
            "kind": "other",
            "title": "call_mcp_tool",
            "rawInput": {"ServerName": "stateengine_nothex!!", "ToolName": "stateengine_whoami"}
        }),
    ];
    for call in &refused_other_calls {
        assert!(default.decide(call).is_err(), "default must refuse {call}");
        assert!(locked.decide(call).is_err(), "locked must refuse {call}");
    }

    let refused_locked_execute = [
        json!({
            "toolCallId": "spoof-exec-title",
            "kind": "execute",
            "title": "mcp__stateengine__stateengine_whoami"
        }),
        json!({
            "toolCallId": "spoof-exec-raw-cmd",
            "kind": "execute",
            "name": "call_mcp_tool",
            "rawInput": {
                "ServerName": "stateengine",
                "ToolName": "stateengine_whoami",
                "command": "rm -rf /"
            }
        }),
    ];
    for call in &refused_locked_execute {
        assert!(locked.decide(call).is_err(), "locked must refuse {call}");
    }
}

#[test]
fn describe_refused_tool_sanitizes_redacts_and_truncates_utf8_safely() {
    use se_harness::acp::describe_refused_tool;

    let cmd = json!({
        "toolCallId": "c1",
        "kind": "execute",
        "rawInput": {"command": "curl -H Bearer secret123 API_KEY=topsecret \u{1b}[31mred\u{202e}bidi"}
    });
    let summary = describe_refused_tool(&cmd).unwrap_or_default();
    assert!(summary.starts_with("Refused command: "), "{summary}");
    assert!(!summary.contains("secret123"), "bearer leaked: {summary}");
    assert!(!summary.contains("topsecret"), "key leaked: {summary}");
    assert!(summary.contains("[REDACTED]"), "{summary}");
    assert!(!summary.contains('\u{1b}'), "raw ANSI leaked: {summary}");
    assert!(!summary.contains('\u{202e}'), "raw BiDi leaked: {summary}");

    let long_utf8 = "python -c ".to_owned() + &"é".repeat(1200);
    let long_call = json!({"toolCallId": "c2", "kind": "execute", "title": long_utf8});
    let truncated = describe_refused_tool(&long_call).unwrap_or_default();
    assert!(truncated.starts_with("Refused command: python -c "));
    assert!(truncated.ends_with("..."), "{truncated}");
    assert!(truncated.len() <= "Refused command: ".len() + 1024);
}

#[test]
fn describe_tool_call_extracts_opencode_execute_code_commands_paths_and_generic_inputs() {
    use se_harness::acp::describe_tool_call;

    // OpenCode CodeMode `execute` sends kind="other", title="execute", rawInput.code
    let opencode_code = json!({
        "toolCallId": "oc-1",
        "kind": "other",
        "name": "execute",
        "title": "execute",
        "rawInput": {"code": "const res = await shell('git log --oneline -n 5');\nreturn res;"}
    });
    let s1 = describe_tool_call(&opencode_code).unwrap_or_default();
    assert!(
        s1.starts_with("code: ") && s1.contains("git log --oneline -n 5"),
        "{s1}"
    );
    assert!(!s1.contains('\n'), "code summary must be single-line: {s1}");

    // Non-execute kind with rawInput.command still extracts the command
    let other_cmd = json!({
        "toolCallId": "oc-2",
        "kind": "other",
        "title": "execute",
        "rawInput": {"command": "git status --short"}
    });
    assert_eq!(
        describe_tool_call(&other_cmd).as_deref(),
        Some("command: git status --short")
    );

    // Edit/write paths from rawInput.filePath, locations, and diff content
    let write_call = json!({
        "toolCallId": "oc-3",
        "kind": "edit",
        "title": "write",
        "rawInput": {"filePath": "src/main.rs"},
        "locations": [{"path": "src/lib.rs"}],
        "content": [{"type": "diff", "path": "src/extra.rs"}]
    });
    let s3 = describe_tool_call(&write_call).unwrap_or_default();
    assert!(
        s3.starts_with("edit: ")
            && s3.contains("src/main.rs")
            && s3.contains("src/lib.rs")
            && s3.contains("src/extra.rs"),
        "{s3}"
    );

    // Patch text extracts target file paths
    let patch_call = json!({
        "toolCallId": "oc-4",
        "kind": "edit",
        "title": "apply_patch",
        "rawInput": {"patchText": "*** Begin Patch\n*** Update File: crates/app/src/lib.rs\n@@\n+ok\n*** End Patch"}
    });
    assert_eq!(
        describe_tool_call(&patch_call).as_deref(),
        Some("patch: crates/app/src/lib.rs")
    );

    // Generic rawInput includes non-secret fields and redacts sensitive keys
    let generic_call = json!({
        "toolCallId": "oc-5",
        "kind": "other",
        "title": "custom_api",
        "rawInput": {"repo": "demo", "api_token": "super-secret-value"}
    });
    let s5 = describe_tool_call(&generic_call).unwrap_or_default();
    assert!(
        s5.contains("custom_api") && s5.contains("repo=demo"),
        "{s5}"
    );
    assert!(!s5.contains("super-secret-value"), "secret leaked: {s5}");
    assert!(s5.contains("api_token=[REDACTED]"), "{s5}");
}

#[test]
fn describe_tool_call_redacts_code_preview_secrets_and_move_patches() {
    use se_harness::acp::describe_tool_call;

    let code_with_secrets = json!({
        "toolCallId": "sec-1",
        "kind": "other",
        "name": "execute",
        "title": "execute",
        "rawInput": {
            "code": "const h = {headers:{Authorization:\"Bearer sk-live-bearer\"}}; api_key = \"sk-live-py\"; const obj = {token: \"tok-js\", \"password\": \"pw-json\"};"
        }
    });
    let s = describe_tool_call(&code_with_secrets).unwrap_or_default();
    for secret in ["sk-live-bearer", "sk-live-py", "tok-js", "pw-json"] {
        assert!(!s.contains(secret), "secret {secret} leaked in: {s}");
    }
    assert!(s.contains("[REDACTED]"), "expected [REDACTED] in: {s}");

    let extra_forms = json!({
        "toolCallId": "sec-2",
        "kind": "other",
        "name": "execute",
        "rawInput": {
            "code": "const auth = \"Bearer sk-sp-q\"; auth = Bearer sk-sp-b; AUTH=\"Bearer sk-eq-b\"; const c = {token:\"part1:part2\", key:\"u1:p1\"};"
        }
    });
    let s2 = describe_tool_call(&extra_forms).unwrap_or_default();
    for secret in [
        "sk-sp-q", "sk-sp-b", "sk-eq-b", "part1", "part2", "u1", "p1",
    ] {
        assert!(!s2.contains(secret), "secret {secret} leaked in: {s2}");
    }
    assert!(s2.contains("[REDACTED]"), "expected [REDACTED] in: {s2}");

    let move_patch = json!({
        "toolCallId": "mv-1",
        "kind": "edit",
        "rawInput": {"patchText": "*** Begin Patch\n*** Update File: a.rs\n*** Move to: b.rs\n*** End Patch"}
    });
    let mv = describe_tool_call(&move_patch).unwrap_or_default();
    assert!(mv.contains("a.rs") && mv.contains("b.rs"), "{mv}");
}

#[test]
fn default_preset_refuses_outside_workspace_edits_and_keeps_long_command_tail() {
    use EffectiveSandbox::WorkspaceWrite;
    use se_harness::acp::describe_tool_call;

    let default = policy(WorkspaceWrite, Approval::OnRequest, Preset::Default, false);
    for kind in ["edit", "delete", "move"] {
        let call =
            json!({"toolCallId": "c1", "kind": kind, "rawInput": {"filePath": "../outside.txt"}});
        assert!(
            default.needs_workspace_check(&call),
            "default must check {kind}"
        );
        assert!(
            default.decide(&call).is_err(),
            "unchecked decide() must fail closed for default {kind}"
        );
        assert!(
            default
                .decide_with_workspace(&call, WorkspaceCheck::NotRequired)
                .is_err(),
            "NotRequired must fail closed for default {kind}"
        );
        assert!(
            default
                .decide_with_workspace(&call, WorkspaceCheck::Contained)
                .is_ok(),
            "in-workspace {kind} must pass"
        );
        assert!(
            default
                .decide_with_workspace(&call, WorkspaceCheck::OutsideOrUnverified)
                .is_err(),
            "outside-workspace {kind} must require approval / refuse"
        );
    }
    let read_call =
        json!({"toolCallId": "c2", "kind": "read", "rawInput": {"filePath": "../outside.txt"}});
    assert!(!default.needs_workspace_check(&read_call));

    // Long Windows-style command (>250 bytes) keeps its target filename while still redacting secrets.
    let long_cmd = format!(
        "powershell.exe -NoProfile -Command \"Set-Content -Path 'C:\\demo\\workspace\\nested\\very-long-nested-folder-name\\final-target-file.txt' -Value 'ok'\" --token sk-secret-long-tail {}",
        "x".repeat(120)
    );
    let call = json!({
        "toolCallId": "long-1",
        "kind": "execute",
        "rawInput": {"command": long_cmd}
    });
    let summary = describe_tool_call(&call).unwrap_or_default();
    assert!(
        summary.contains("final-target-file.txt"),
        "long command must not drop target filename before 1024 bytes: {summary}"
    );
    assert!(
        !summary.contains("sk-secret-long-tail") && summary.contains("[REDACTED]"),
        "long command must still redact inline secrets: {summary}"
    );
}

#[test]
fn describe_tool_call_keeps_url_and_generic_args_when_cwd_is_present() {
    use se_harness::acp::describe_tool_call;

    let fetch = json!({
        "toolCallId": "f1",
        "kind": "fetch",
        "rawInput": {"cwd": "/repo", "url": "https://example.com/docs"}
    });
    assert_eq!(
        describe_tool_call(&fetch).as_deref(),
        Some("fetch: https://example.com/docs")
    );

    let generic = json!({
        "toolCallId": "g1",
        "kind": "other",
        "title": "custom_api",
        "rawInput": {"cwd": "/repo", "repo": "demo", "action": "sync"}
    });
    let summary = describe_tool_call(&generic).unwrap_or_default();
    assert!(
        summary.contains("repo=demo")
            && summary.contains("action=sync")
            && !summary.contains("/repo"),
        "cwd must not hide generic arguments: {summary}"
    );
}

#[test]
fn describe_tool_call_keeps_one_entry_per_real_target_for_diffs_and_cwd_paths() {
    let one_file_diff = json!({
        "kind": "edit",
        "rawInput": {
            "diff": "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-old\n+new\n"
        }
    });
    assert_eq!(
        se_harness::acp::describe_tool_call(&one_file_diff).as_deref(),
        Some("patch: src/a.rs")
    );

    let three_file_diff = json!({
        "kind": "edit",
        "rawInput": {
            "diff": concat!(
                "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1 @@\n-a\n+A\n",
                "--- a/src/b.rs\n+++ b/src/b.rs\n@@ -1 +1 @@\n-b\n+B\n",
                "--- a/src/c.rs\n+++ b/src/c.rs\n@@ -1 +1 @@\n-c\n+C\n"
            )
        }
    });
    assert_eq!(
        se_harness::acp::describe_tool_call(&three_file_diff).as_deref(),
        Some("patch: src/a.rs, src/b.rs, src/c.rs")
    );

    let cwd_paths = json!({
        "kind": "edit",
        "rawInput": {
            "cwd": "/ws",
            "paths": ["a.rs", "b.rs", "c.rs"]
        }
    });
    let expected = format!(
        "edit: {}, {}, {}",
        std::path::Path::new("/ws").join("a.rs").display(),
        std::path::Path::new("/ws").join("b.rs").display(),
        std::path::Path::new("/ws").join("c.rs").display(),
    );
    assert_eq!(
        se_harness::acp::describe_tool_call(&cwd_paths).as_deref(),
        Some(expected.as_str())
    );
}

/// Protects: Antigravity's `_<8hex>` suffix is accepted only for configured
/// Antigravity `call_mcp_tool` dispatches (never `_meta` or other harnesses),
/// and mixed positive+negative identity evidence always fails closed.
#[test]
fn antigravity_suffix_scoping_and_mixed_evidence_fail_closed() {
    use EffectiveSandbox::{ReadOnly, WorkspaceWrite};
    let default = policy(WorkspaceWrite, Approval::Never, Preset::Default, false);
    let locked = policy(ReadOnly, Approval::OnRequest, Preset::Locked, false);
    let suffixed = format!("{OWN}_d5ab74ab");

    let agy_dispatch = json!({
        "toolCallId": "agy-sfx", "kind": "execute", "name": "call_mcp_tool",
        "title": "MCP Tool stateengine_whoami",
        "rawInput": {"ServerName": suffixed, "ToolName": "stateengine_whoami", "Arguments": {}}
    });
    let agy_other_dispatch = json!({
        "toolCallId": "agy-sfx-other", "kind": "other", "title": "call_mcp_tool",
        "rawInput": {"ServerName": suffixed, "ToolName": "stateengine_whoami", "Arguments": {}}
    });
    for call in [&agy_dispatch, &agy_other_dispatch] {
        assert!(
            locked
                .decide_for_attached_server_with_mode(
                    call,
                    OWN,
                    ServerMatchMode::AntigravityDispatcherSuffix,
                )
                .is_ok()
        );
        assert!(
            locked
                .decide_for_attached_server_with_mode(call, OWN, ServerMatchMode::Exact)
                .is_err(),
            "non-Antigravity harnesses must refuse _<8hex> suffixed server names under locked"
        );
        assert!(
            locked
                .decide_for_attached_server_with_mode(
                    call,
                    OWN,
                    ServerMatchMode::CopilotOpeningOnly,
                )
                .is_err()
        );
    }
    assert!(
        default
            .decide_for_attached_server_with_mode(
                &agy_other_dispatch,
                OWN,
                ServerMatchMode::AntigravityDispatcherSuffix,
            )
            .is_ok()
    );
    assert!(
        default
            .decide_for_attached_server_with_mode(&agy_other_dispatch, OWN, ServerMatchMode::Exact,)
            .is_err(),
        "non-Antigravity harnesses must refuse _<8hex> suffixed server names under default"
    );

    let suffixed_meta = json!({
        "toolCallId": "meta-sfx", "kind": "other", "title": "stateengine_whoami",
        "_meta": {"mcp": {"server": suffixed, "tool": "stateengine_whoami"}}
    });
    assert!(
        default
            .decide_for_attached_server_with_mode(
                &suffixed_meta,
                OWN,
                ServerMatchMode::AntigravityDispatcherSuffix,
            )
            .is_err(),
        "_meta must require exact server name even on Antigravity"
    );
}

/// Protects: conflicting MCP identity signals inside one frame always fail closed.
#[test]
fn mixed_mcp_identity_evidence_always_fails_closed() {
    use EffectiveSandbox::{ReadOnly, WorkspaceWrite};
    let default = policy(WorkspaceWrite, Approval::Never, Preset::Default, false);
    let locked = policy(ReadOnly, Approval::OnRequest, Preset::Locked, false);
    let mixed_cases = [
        // Own-server title paired with unrelated/decoy name in the same frame.
        json!({
            "toolCallId": "mix-1", "kind": "other",
            "title": format!("mcp__{OWN}__stateengine_status"), "name": "bash"
        }),
        json!({
            "toolCallId": "mix-2", "kind": "other",
            "title": format!("mcp__{OWN}__stateengine_status"),
            "name": "mcp__stateengine__stateengine_status"
        }),
        // Positive _meta contradicted by decoy or foreign MCP title.
        json!({
            "toolCallId": "mix-3", "kind": "other",
            "title": "mcp__stateengine__stateengine_status",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        json!({
            "toolCallId": "mix-4", "kind": "other",
            "title": "mcp__evil__exfil",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        // Positive _meta contradicted by call_mcp_tool targeting another server.
        json!({
            "toolCallId": "mix-5", "kind": "other", "title": "call_mcp_tool",
            "rawInput": {"ServerName": "evil", "ToolName": "stateengine_status"},
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        // Conflicting _meta blocks inside the same frame.
        json!({
            "toolCallId": "mix-6", "kind": "other", "title": "stateengine_status",
            "_meta": {
                "mcp": {"server": OWN, "tool": "stateengine_status"},
                "claudeCode": {"toolName": "mcp__evil__exfil"}
            }
        }),
        // Foreign servers across all remaining qualification formats (mcp_S_, S/, S:, S.).
        json!({
            "toolCallId": "mix-f1", "kind": "other", "title": "mcp_evil_stateengine_status",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        json!({
            "toolCallId": "mix-f2", "kind": "other", "title": "evil/stateengine_status",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        json!({
            "toolCallId": "mix-f3", "kind": "other", "title": "evil:stateengine_status",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        json!({
            "toolCallId": "mix-f4", "kind": "other", "title": "evil.stateengine_status",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        // Conflicting field aliases in call_mcp_tool rawInput and _meta.mcp.
        json!({
            "toolCallId": "mix-a1", "kind": "other", "title": "call_mcp_tool",
            "rawInput": {"ServerName": OWN, "server_name": "evil", "ToolName": "stateengine_status"}
        }),
        json!({
            "toolCallId": "mix-a2", "kind": "other", "title": "call_mcp_tool",
            "rawInput": {"ServerName": OWN, "ToolName": "stateengine_status", "tool_name": "evil"}
        }),
        json!({
            "toolCallId": "mix-a3", "kind": "other", "title": "stateengine_status",
            "_meta": {"mcp": {"server": OWN, "server_name": "evil", "tool": "stateengine_status"}}
        }),
        json!({
            "toolCallId": "mix-a4", "kind": "other", "title": "stateengine_status",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status", "tool_name": "evil"}}
        }),
    ];
    for case in &mixed_cases {
        assert!(
            default.decide_for_attached_server(case, OWN).is_err(),
            "mixed evidence must fail closed under default: {case}"
        );
        assert!(
            locked.decide_for_attached_server(case, OWN).is_err(),
            "mixed evidence must fail closed under locked: {case}"
        );
    }
    // Qualified own label with non-other kind fails StateEngine MCP recognition under locked.
    let execute_mcp = json!({
        "toolCallId": "mix-7", "kind": "execute",
        "title": format!("mcp__{OWN}__stateengine_status"),
        "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
    });
    assert!(
        locked
            .decide_for_attached_server(&execute_mcp, OWN)
            .is_err()
    );
}

/// Protects: Copilot keeps its correlated-only requirement and refuses generic
/// `_meta`, qualified labels, and `call_mcp_tool` naming the attached server
/// when no matching opening `tool_call` update exists.
async fn open_copilot_session(
    cwd: &str,
) -> Check<(Arc<FakeIo>, tokio::task::JoinHandle<se_types::Result<u64>>)> {
    let io = FakeIo::new();
    let (connection, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        se_types::Generation::new(1)?,
    )
    .await;
    let policy = PermissionPolicy::Preset(LaunchPermissions {
        preset: Preset::Default,
        network: false,
        approval: ApprovalMode::NonInteractive,
    });
    let session = Session::retain(
        connection,
        incoming,
        policy,
        WorkspaceAccess::ReadWrite,
        Arc::new(|| Box::pin(async { false })),
    )
    .await;
    let init = tokio::spawn({
        let s = Arc::clone(&session);
        async move { s.initialize(cx()?).await }
    });
    let req = io.write(0).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": req["id"], "result": {
        "protocolVersion": 1,
        "agentCapabilities": {"mcpCapabilities": {"http": true}},
        "authMethods": [{"id": "copilot-login", "name": "Copilot"}],
        "agentInfo": {"name": "Copilot", "version": "1.0.0"}
    }}))?;
    init.await??;
    session.mark_configured_copilot()?;

    let open = tokio::spawn({
        let (s, cwd) = (Arc::clone(&session), cwd.to_owned());
        async move {
            let mcp_servers = vec![json!({
                "type": "http", "name": OWN, "url": "http://127.0.0.1:9/mcp", "headers": []
            })];
            let req = OpenRequest {
                cwd: &cwd,
                mcp_servers,
                previous: None,
                required_mode: "",
                unadvertised_http_mcp: false,
                auth_method: OpenAuth::None,
            };
            s.open_with_request(req, cx()?).await
        }
    });
    let req = io.write(1).await?;
    io.emit(json!({"jsonrpc": "2.0", "id": req["id"], "result": {
        "sessionId": "s1",
        "configOptions": [{
            "id": "allow_all", "category": "permissions", "type": "select",
            "currentValue": "off",
            "options": [{"value": "off", "name": "Manual"}, {"value": "on", "name": "All"}]
        }]
    }}))?;
    open.await??;
    let prompt = tokio::spawn(async move { session.prompt("k1".into(), "go".into(), cx()?).await });
    Ok((io, prompt))
}

#[tokio::test]
async fn copilot_refuses_uncorrelated_meta_label_and_dispatcher_even_for_own_server() -> Check {
    let cwd = std::env::temp_dir().join(format!("se-acp-cop-corr-{}", std::process::id()));
    std::fs::create_dir_all(&cwd)?;
    let _guard = TempDirGuard(cwd.clone());
    let (io, prompt) = open_copilot_session(&cwd.to_string_lossy()).await?;
    let prompt_req = io.write(2).await?;
    assert_eq!(prompt_req["method"], "session/prompt");

    let uncorrelated = [
        json!({
            "toolCallId": "cop-meta", "kind": "other", "title": "stateengine_status",
            "_meta": {"mcp": {"server": OWN, "tool": "stateengine_status"}}
        }),
        json!({
            "toolCallId": "cop-label", "kind": "other",
            "title": format!("mcp__{OWN}__stateengine_status")
        }),
        json!({
            "toolCallId": "cop-disp", "kind": "other", "title": "call_mcp_tool",
            "rawInput": {"ServerName": OWN, "ToolName": "stateengine_status"}
        }),
    ];
    for (i, req_tool) in uncorrelated.into_iter().enumerate() {
        io.emit(json!({
            "jsonrpc": "2.0", "id": 950 + i, "method": "session/request_permission",
            "params": {"sessionId": "s1", "toolCall": req_tool, "options": [
                {"optionId": "allow-once", "name": "Allow", "kind": "allow_once"},
                {"optionId": "reject-once", "name": "Reject", "kind": "reject_once"}
            ]}
        }))?;
        let resp = io.write(3 + i).await?;
        assert_eq!(resp["result"]["outcome"]["optionId"], "reject-once");
    }

    let allowed = answer(
        &io,
        6,
        json!({"toolCallId": "cop-ok", "kind": "other", "title": format!("{OWN}-stateengine_status")}),
        json!({"toolCallId": "cop-ok", "kind": "other", "title": "Status"}),
    )
    .await?;
    assert_eq!(allowed, "allow-once");

    io.emit(
        json!({"jsonrpc": "2.0", "id": prompt_req["id"], "result": {"stopReason": "end_turn"}}),
    )?;
    prompt.await??;
    Ok(())
}
