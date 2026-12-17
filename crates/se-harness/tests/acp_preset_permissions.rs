//! Protocol harnesses obey the same preset boundary as every other headless
//! harness: the saved profile, never a harness's own suggestion, answers each
//! permission request.
#![cfg(feature = "listener")]
use se_config::config_policy::{
    Approval, EffectiveSandbox, LaunchPermissions, Preset, ResolvedProfile,
};
use se_harness::acp::{PermissionPolicy, WorkspaceCheck};
use serde_json::{Value, json};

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

/// Protects: StateEngine's own MCP tools are allowed under Locked, Default,
/// and Full presets across ACP harnesses (Antigravity `call_mcp_tool`,
/// `mcp__stateengine__*`, `mcp_stateengine_*`, `stateengine_*`), while
/// third-party MCP servers, unrelated `"other"` tools, and spoofed execute
/// titles remain refused under Locked (and non-StateEngine `"other"` stays
/// refused under Default).
#[test]
fn stateengine_mcp_tools_allowed_while_other_tools_stay_refused() {
    use EffectiveSandbox::{ReadOnly, WorkspaceWrite};
    let default = policy(WorkspaceWrite, Approval::Never, Preset::Default, false);
    let locked = policy(ReadOnly, Approval::OnRequest, Preset::Locked, false);
    let full = policy(WorkspaceWrite, Approval::Never, Preset::Full, false);

    let allowed_calls = [
        json!({
            "toolCallId": "agy-real-execute-suffixed",
            "kind": "execute",
            "name": "call_mcp_tool",
            "title": "MCP Tool stateengine_whoami",
            "rawInput": {
                "ServerName": "stateengine_d5ab74ab",
                "ToolName": "stateengine_whoami",
                "Arguments": {}
            }
        }),
        json!({
            "toolCallId": "agy-1",
            "kind": "other",
            "title": "call_mcp_tool",
            "rawInput": {
                "ServerName": "stateengine",
                "ToolName": "stateengine_whoami",
                "Arguments": {}
            }
        }),
        json!({
            "toolCallId": "agy-2",
            "kind": "other",
            "title": "call_mcp_tool",
            "rawInput": {
                "server_name": "stateengine",
                "tool_name": "stateengine_msg_send"
            }
        }),
        json!({
            "toolCallId": "agy-3",
            "kind": "other",
            "title": "mcp_stateengine_stateengine_msg_send",
            "rawInput": {}
        }),
        json!({
            "toolCallId": "claude-1",
            "kind": "other",
            "title": "mcp__stateengine__stateengine_whoami",
            "_meta": {"claudeCode": {"toolName": "mcp__stateengine__stateengine_whoami"}}
        }),
        json!({
            "toolCallId": "mcp-meta-1",
            "kind": "other",
            "title": "stateengine_whoami",
            "_meta": {"mcp": {"server": "stateengine", "tool": "stateengine_whoami"}}
        }),
        json!({
            "toolCallId": "gemini-mcp-se",
            "kind": "other",
            "title": "stateengine_msg_read",
            "_meta": {"gemini-cli": {"mcp": {"server_name": "stateengine", "tool_name": "stateengine_msg_read"}}}
        }),
    ];
    for call in &allowed_calls {
        assert!(default.decide(call).is_ok(), "default must allow {call}");
        assert!(locked.decide(call).is_ok(), "locked must allow {call}");
        assert!(full.decide(call).is_ok(), "full must allow {call}");
    }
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
