//! What an Owner is told about a paused tool call, read through real ACP and
//! Pi sessions: the summary admits what it leaves out, and the full request
//! arrives whole, without credentials and within its bound.
#![cfg(feature = "listener")]

#[expect(dead_code, reason = "shared fixture; this suite uses part of it")]
#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;
#[expect(dead_code, reason = "shared fixture; this suite uses part of it")]
#[path = "support/pi_rpc_fake_io.rs"]
mod pi_rpc_fake_io;

use pi_rpc_fake_io::{
    Check, cmds_resp, cx, emit_confirm, retain_pi_policy, start_prompt, state_resp, temp_workspace,
    wait_until_cond,
};
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_core::ops::ApprovalGrant;
use se_harness::{
    ProviderTransport, acp, acp::PermissionPolicy, harness::binding::*, pi_rpc, pi_rpc::OpenRequest,
};
use se_types::Generation;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};

const TAG: &str = "se-pi-guard:req";
const COMMAND: &str = "se-guard-req";

/// Locked asks the Owner about everything but reading and searching.
fn ask_about_everything() -> PermissionPolicy {
    PermissionPolicy::PresetWithApproval(LaunchPermissions {
        preset: Preset::Locked,
        network: false,
        approval: ApprovalMode::OwnerQueue,
    })
}

struct Acp {
    io: Arc<acp_fake_io::FakeIo>,
    session: Arc<acp::Session>,
}

impl Acp {
    async fn open() -> Check<Self> {
        let io = acp_fake_io::FakeIo::new();
        let (conn, incoming) = acp::Connection::open(
            io.clone(),
            ProviderTransport::console(),
            Generation::new(1)?,
        )
        .await;
        let session = acp::Session::retain(
            conn,
            incoming,
            ask_about_everything(),
            acp::WorkspaceAccess::ReadWrite,
            Arc::new(|| Box::pin(async { false })),
        )
        .await;
        let s = session.clone();
        let (init, reply) = tokio::join!(s.initialize(cx()?), async {
            let request = io.write(0).await?;
            io.emit(json!({"jsonrpc": "2.0", "id": request["id"],
                "result": {"protocolVersion": 1, "agentCapabilities": {}}}))
        });
        init?;
        reply?;
        let (opened, reply) =
            tokio::join!(s.open("/work", vec![], None, "", false, cx()?), async {
                let request = io.write(1).await?;
                io.emit(json!({"jsonrpc": "2.0", "id": request["id"],
                    "result": {"sessionId": "conv-1"}}))
            });
        opened?;
        reply?;
        session.prompt("k1".into(), "work".into(), cx()?).await?;
        Ok(Self { io, session })
    }

    fn update(&self, update: Value) -> Check {
        self.io
            .emit(json!({"jsonrpc": "2.0", "method": "session/update",
                "params": {"sessionId": "conv-1", "update": update}}))
    }

    async fn ask(&self, id: usize, tool: Value) -> Check<PendingApproval> {
        self.io.emit(json!({"jsonrpc": "2.0", "id": 100 + id,
            "method": "session/request_permission",
            "params": {"sessionId": "conv-1", "toolCall": tool, "options": [
                {"optionId": "yes", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "no", "name": "Reject", "kind": "reject_once"}]}}))?;
        wait_until_cond(|| Ok(self.session.pending_approvals()?.len() > id)).await?;
        Ok(self
            .session
            .pending_approvals()?
            .pop()
            .ok_or("no approval")?)
    }
}

struct Pi {
    io: Arc<pi_rpc_fake_io::FakeIo>,
    session: Arc<pi_rpc::Session>,
    _root: Box<dyn std::any::Any>,
}

impl Pi {
    async fn open(tag: &str) -> Check<Self> {
        let (root, cwd, sessions): (_, String, PathBuf) = temp_workspace(tag)?;
        let (io, session) =
            retain_pi_policy(ask_about_everything(), TAG, COMMAND, sessions).await?;
        let request = OpenRequest {
            cwd: &cwd,
            previous: None,
            thinking_level: None,
        };
        let (opened, reply) = tokio::join!(session.open(request, cx()?), async {
            let state = io.write(0).await?;
            io.emit(state_resp(&state["id"], "pi-req", None, "p", "m", "medium"))?;
            let commands = io.write(1).await?;
            io.emit(cmds_resp(&commands["id"], COMMAND))
        });
        opened?;
        reply?;
        start_prompt(&io, &session, 2, "k1", "work").await?;
        Ok(Self {
            io,
            session,
            _root: Box::new(root),
        })
    }

    async fn ask(&self, id: usize, tool: &str, input: Value) -> Check<PendingApproval> {
        emit_confirm(&self.io, TAG, &format!("ui-{id}"), tool, "call", input)?;
        self.newest(id).await
    }

    async fn newest(&self, id: usize) -> Check<PendingApproval> {
        wait_until_cond(|| Ok(self.session.pending_approvals()?.len() > id)).await?;
        Ok(self
            .session
            .pending_approvals()?
            .pop()
            .ok_or("no approval")?)
    }
}

fn input(pending: &PendingApproval) -> &Value {
    pending
        .summary
        .request
        .raw_input
        .as_ref()
        .unwrap_or(&Value::Null)
}

/// Protects: both harness paths report the same completeness and the same
/// request for the same input, and only a summary that shows all of it is complete.
#[tokio::test]
async fn acp_and_pi_agree_on_what_the_summary_leaves_out() -> Check {
    let patch = "*** Begin Patch\n*** Update File: a.rs\n-old\n+new\n*** End Patch";
    let five = json!(["/o/1", "/o/2", "/o/3", "/o/4", "/o/5"]);
    let cases: Vec<(&str, &str, Value, bool)> = vec![
        ("bash", "execute", json!({"command": "git status"}), true),
        (
            "bash",
            "execute",
            json!({"command": "ls\nrm -rf /o"}),
            false,
        ),
        ("bash", "execute", json!({"command": "ls   -a"}), false),
        ("bash", "execute", json!({"command": ["rm", "a b"]}), false),
        (
            "bash",
            "execute",
            json!({"command": "ls", "cwd": "/o"}),
            false,
        ),
        (
            "bash",
            "execute",
            json!({"command": "ls", "timeout": 5}),
            false,
        ),
        (
            "bash",
            "execute",
            json!({"command": "ls", "cwd": "", "env": {}}),
            true,
        ),
        (
            "bash",
            "execute",
            json!({"command": "x".repeat(1500)}),
            false,
        ),
        ("edit", "edit", json!({"path": "/o/a"}), true),
        (
            "edit",
            "edit",
            json!({"path": "/o/a", "content": "b"}),
            false,
        ),
        (
            "edit",
            "edit",
            json!({"paths": ["/o/1", "/o/2", "/o/3", "/o/4"]}),
            true,
        ),
        ("edit", "edit", json!({"paths": five}), false),
        (
            "edit",
            "edit",
            json!({"oldPath": "/o/src.txt", "newPath": "/o/dst.txt"}),
            false,
        ),
        // Commands that disagree are both named in the summary.
        (
            "bash",
            "execute",
            json!({"command": "echo safe", "cmd": "rm -rf /"}),
            true,
        ),
        ("edit", "edit", json!({"patchText": patch}), false),
        (
            "custom",
            "other",
            json!({"a": 1, "b": "two", "c": true}),
            true,
        ),
        (
            "custom",
            "other",
            json!({"a": 1, "b": 2, "c": 3, "d": 4}),
            false,
        ),
        ("custom", "other", json!({"a": 1, "b": {"c": 2}}), false),
        ("custom", "other", json!({"a": 1, "cwd": "/o"}), false),
    ];
    let (acp, pi) = (Acp::open().await?, Pi::open("agree").await?);
    for (id, (name, kind, sent, complete)) in cases.into_iter().enumerate() {
        let tool = json!({"toolCallId": "call", "title": name, "kind": kind, "rawInput": sent});
        let from_acp = acp.ask(id, tool).await?;
        let from_pi = pi.ask(id, name, sent.clone()).await?;
        for pending in [&from_acp, &from_pi] {
            let summary = &pending.summary;
            assert_eq!(summary.complete, complete, "{sent}: {}", summary.text);
            assert!(summary.request_complete(), "{sent}");
            assert_eq!(input(pending), &sent);
            assert!(!summary.request.redacted, "{sent}");
            assert!(summary.request.policy_reason.is_some());
        }
        assert_eq!(from_acp.summary, from_pi.summary, "{sent}");
    }
    Ok(())
}

/// Protects: fields outside the input, and those only earlier updates carried,
/// reach the Owner and keep the summary from claiming to be complete.
#[tokio::test]
async fn acp_keeps_titles_locations_folders_and_long_edit_text() -> Check {
    let acp = Acp::open().await?;
    let long = "line\n".repeat(4000);
    acp.update(
        json!({"sessionUpdate": "tool_call", "toolCallId": "e", "kind": "edit",
        "title": "Edit", "locations": [{"path": "/o/earlier", "line": 7}]}),
    )?;
    let edit = acp
        .ask(
            0,
            json!({"toolCallId": "e", "kind": "edit", "title": "Edit",
            "rawInput": {"path": "/o/a", "newText": long},
            "content": [{"type": "diff", "path": "/o/a", "oldText": "", "newText": long}]}),
        )
        .await?;
    assert!(!edit.summary.complete && edit.summary.request_complete());
    assert_eq!(input(&edit)["newText"], long);
    let request = &edit.summary.request;
    assert_eq!(
        request.locations,
        Some(json!([{"path": "/o/earlier", "line": 7}]))
    );
    let content = request.content.as_ref().ok_or("content dropped")?;
    assert_eq!(content[0]["newText"], long);

    let shell = acp
        .ask(
            1,
            json!({"toolCallId": "s", "kind": "execute", "title": "Tidy the build folder",
            "rawInput": {"command": "rm -rf build", "workdir": "/o/project"},
            "_meta": {"note": "extra"}}),
        )
        .await?;
    assert!(!shell.summary.complete);
    let request = &shell.summary.request;
    assert_eq!(request.title.as_deref(), Some("Tidy the build folder"));
    assert_eq!(request.cwd.as_deref(), Some("/o/project"));
    assert_eq!(request.metadata["_meta"], json!({"note": "extra"}));

    let titled = acp
        .ask(
            2,
            json!({"toolCallId": "t", "kind": "execute", "title": "Tidy up",
            "rawInput": {"command": "rm -rf build"}}),
        )
        .await?;
    assert!(!titled.summary.complete, "the title is not in the summary");
    Ok(())
}

/// Protects: a guard message without an input object or a tool name never looks
/// complete, while an explicit empty input is one.
#[tokio::test]
async fn pi_input_the_guard_could_not_send_is_reported_missing() -> Check {
    let pi = Pi::open("unsent").await?;
    let (input, name) = (Some("/raw_input"), Some("/name"));
    let named = |input: Value| json!({"toolName": "bash", "input": input}).to_string();
    for (id, (message, missing)) in [
        (
            json!({"toolName": "bash", "input": null, "oversized": true}).to_string(),
            input,
        ),
        (
            json!({"toolName": "bash", "input": null, "unserializable": true}).to_string(),
            input,
        ),
        ("not json".to_owned(), input),
        (json!({"toolName": "bash"}).to_string(), input),
        (named(json!(null)), input),
        (named(json!("")), input),
        (named(json!("ls")), input),
        (named(json!([])), input),
        (
            json!({"toolName": "   ", "input": {"command": "ls"}}).to_string(),
            name,
        ),
        (json!({"input": {"command": "ls"}}).to_string(), name),
        (named(json!({})), None),
    ]
    .into_iter()
    .enumerate()
    {
        pi.io.emit(
            json!({"type": "extension_ui_request", "id": format!("ui-{id}"),
            "method": "confirm", "title": TAG, "message": &message}),
        )?;
        let pending = pi.newest(id).await?;
        let summary = &pending.summary;
        assert_eq!(summary.request_complete(), missing.is_none(), "{message}");
        assert!(missing.is_none() || !summary.complete, "{message}");
        let gap = summary.request.omitted.first();
        let gap = gap.map(|gap| (gap.field.as_str(), gap.bytes));
        assert_eq!(gap, missing.map(|field| (field, None)), "{message}");
    }
    Ok(())
}

/// Protects: no credential reaches the summary or the request, wherever the
/// harness put it, while the text around it stays readable.
#[tokio::test]
async fn credentials_never_leave_with_a_request() -> Check {
    let key = "-----BEGIN RSA PRIVATE KEY-----\nFAKELEAK\nFAKELEAK\n-----END RSA PRIVATE KEY-----";
    let cases = [
        json!({"command": "curl -H 'Authorization: Bearer FAKELEAK' keep"}),
        json!({"command": "curl -H \"Cookie: a=FAKELEAK; b=FAKELEAK\" keep"}),
        json!({"command": "curl 'https://h/?q=1&access_token=FAKELEAK&r=2' keep"}),
        json!({"command": "curl https://me:FAKELEAK@h/?api_key=FAKELEAK keep"}),
        json!({"command": "deploy --password \"FAKELEAK FAKELEAK\" keep"}),
        json!({"command": "DB_PASSWORD='FAKELEAK FAKELEAK' run keep"}),
        json!({"command": "echo sk-FAKELEAK ghp_FAKELEAK xoxb-FAKELEAK keep"}),
        json!({"command": format!("cat <<E\n{key}\nE\nkeep")}),
        json!({"command": ["deploy", "--client-secret", "FAKELEAK", "keep"]}),
        json!({"args": ["--token", "FAKELEAK", "keep"]}),
        json!({"keep": 1, "env": {"GitHub_Token": "FAKELEAK", "privateKey": "FAKELEAK"}}),
        json!({"keep": 1, "env": [{"name": "API_TOKEN", "value": "FAKELEAK"}]}),
        json!({"keep": 1, "deep": [[{"x": {"Client-Secret": {"v": "FAKELEAK"}}}]]}),
        json!({"keep": 1, "arguments": "{\"password\": \"FAKELEAK FAKELEAK\"}"}),
        json!({"keep": 1, "pin": {"passphrase": 73313371}}),
        json!({"keep": 1, "token=FAKELEAK": "x"}),
    ];
    let (acp, pi) = (Acp::open().await?, Pi::open("secrets").await?);
    for (id, sent) in cases.into_iter().enumerate() {
        let tool = json!({"toolCallId": "c", "title": "bash", "kind": "execute", "rawInput": sent});
        let from_acp = acp.ask(id, tool).await?;
        let from_pi = pi.ask(id, "bash", sent.clone()).await?;
        for pending in [from_acp, from_pi] {
            let request = serde_json::to_string(&*pending.summary.request)?;
            for shown in [&pending.summary.text, &request] {
                assert!(!shown.contains("FAKELEAK"), "{sent} leaked: {shown}");
                assert!(!shown.contains("73313371"), "{sent} leaked: {shown}");
            }
            assert!(request.contains("keep"), "{sent} lost its text: {request}");
            assert!(pending.summary.request.redacted, "{sent}");
            assert!(pending.summary.request_complete(), "{sent}");
        }
    }
    let titled = json!({"toolCallId": "t", "kind": "other", "title": "call sk-FAKELEAK",
        "locations": [{"path": "/o?token=FAKELEAK"}], "_meta": {"apiKey": "FAKELEAK"}});
    let pending = acp.ask(16, titled).await?;
    assert!(!format!("{pending:?}").contains("FAKELEAK"), "{pending:?}");
    Ok(())
}

/// Protects: a credential goes whichever scheme, flag or list it sits in, and
/// the words around it stay for the Owner to judge.
#[tokio::test]
async fn schemes_flags_and_lists_lose_only_their_credentials() -> Check {
    let commands = [
        "curl -H 'Authorization: Token FAKELEAK' keep",
        "curl -H 'Authorization: ApiKey FAKELEAK' keep",
        "curl -H \"Authorization: SSWS FAKELEAK\" keep",
        "curl -H 'Authorization:Bot FAKELEAK' keep",
        "curl -H 'Proxy-Authorization: Any-Scheme FAKELEAK' keep",
        "curl -H 'Authorization: Custom FAKELEAK FAKELEAK' keep",
        "curl -H 'Authorization: Digest username=\"a FAKELEAK\", response=\"FAKELEAK\"' keep",
        "curl -H 'Authorization: SharedKey account:FAKELEAK==' keep",
        "curl -H Authorization:\\ Token\\ FAKELEAK keep",
        "sh -c \"curl -H \\\"Authorization: OAuth FAKELEAK\\\" keep\"",
        "\\\"Authorization: OAuth FAKELEAK\\\" keep",
        "curl -H \"Authorization: Digest username=\\\"a\\\", response=\\\"FAKELEAK\\\"\" keep",
        "curl -H \"Authorization: Hawk id=\\\"123\\\", mac=\\\"FAKELEAK\\\"\" keep",
        "curl -H \"Authorization: Bearer \\\"my FAKELEAK\\\"\" keep",
        "Authorization = Token FAKELEAK keep",
        "Authorization=Token FAKELEAK keep",
        "Authorization: Token \"FAKELEAK\" keep",
        "Authorization: Api-Key id=1,key=FAKELEAK keep",
        "h[\"Authorization\"] = \"Token FAKELEAK\" keep",
        "h.set(\"Authorization\", \"Token FAKELEAK\") keep",
        "AUTHORIZATION=FAKELEAK keep",
        "curl -H Authorization:FAKELEAK keep",
        "mycli --authorization FAKELEAK keep",
        "mycli --auth FAKELEAK keep",
        "mycli --proxy-auth FAKELEAK keep",
        "mycli --auth 'Token FAKELEAK' keep",
        "mycli --auth=\"Token FAKELEAK\" keep",
        "deploy --env FOO=1,API_KEY=FAKELEAK keep",
        "deploy --env=API_KEY=FAKELEAK,BAR=2 keep",
        "deploy {password:FAKELEAK,b=1} keep",
        "-u \"user:my FAKELEAK\" keep",
        "echo '-----begin rsa private key-----\nFAKELEAK\n-----end rsa private key-----' keep",
    ];
    let acp = Acp::open().await?;
    for (id, command) in commands.into_iter().enumerate() {
        let tool = json!({"toolCallId": "c", "title": "bash", "kind": "execute",
            "rawInput": {"command": command}});
        let pending = acp.ask(id, tool).await?;
        let request = input(&pending)["command"].as_str().ok_or("no command")?;
        for shown in [&*pending.summary.text, request] {
            assert!(!shown.contains("FAKELEAK"), "{command} leaked: {shown}");
            assert!(shown.contains("keep"), "{command} lost its text: {shown}");
        }
    }

    let pi = Pi::open("lists").await?;
    for (id, (sent, shown)) in [
        (
            json!({"args": ["--authorization", "FAKELEAK", "keep"]}),
            json!({"args": ["--authorization", "[REDACTED]", "keep"]}),
        ),
        (
            json!({"args": ["--auth", "FAKELEAK", "--author", "Ada"]}),
            json!({"args": ["--auth", "[REDACTED]", "--author", "Ada"]}),
        ),
        (
            json!({"command": "deploy --env FOO=1,API_KEY=FAKELEAK,BAR=2 --author Ada"}),
            json!({"command": "deploy --env FOO=1,API_KEY=[REDACTED],BAR=2 --author Ada"}),
        ),
        (
            json!({"command": "PASSWORD=a,b=FAKELEAK run https://h/?next=/oauth/x&b=c"}),
            json!({"command": "PASSWORD=[REDACTED] run https://h/?next=/oauth/x&b=c"}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(input(&pi.ask(id, "bash", sent).await?), &shown);
    }
    Ok(())
}

/// Protects: terminal controls arrive escaped in values and names alike.
#[tokio::test]
async fn terminal_controls_are_escaped_and_line_breaks_kept() -> Check {
    let pi = Pi::open("controls").await?;
    let pending = pi
        .ask(
            0,
            "bash",
            json!({"command": "a\u{1b}[2J\n\u{202e}b\u{9b}", "k\u{1b}": "v"}),
        )
        .await?;
    let request = input(&pending);
    assert_eq!(request["command"], "a\\u{1b}[2J\n\\u{202e}b\\u{9b}");
    assert_eq!(request["k\\u{1b}"], "v");
    Ok(())
}

/// Protects: escaped controls and the same characters typed out read alike, so
/// the request says which it was, and that alone never makes it incomplete.
#[tokio::test]
async fn a_request_says_when_its_text_was_escaped() -> Check {
    let pi = Pi::open("escaped").await?;
    for (id, (sent, escaped)) in [
        (json!({"command": "ls -a"}), false),
        (json!({"command": "a\n\tb \u{e9}"}), false),
        (json!({"command": "a\\u{1b}[2J"}), false),
        (json!({"command": "a\u{1b}[2J"}), true),
        (json!({"command": "a\u{7}"}), true),
        (json!({"command": "a\u{9b}2J"}), true),
        (json!({"command": "a\u{202e}b"}), true),
        (json!({"list": [{"deep": "a\u{2066}b"}]}), true),
        (json!({"k\u{1b}": "v"}), true),
        (json!({"k\nx": "v"}), true),
        (json!({"k\\u{1b}": "v"}), false),
    ]
    .into_iter()
    .enumerate()
    {
        let pending = pi.ask(id, "bash", sent.clone()).await?;
        let request = &pending.summary.request;
        assert_eq!(request.terminal_escaped, escaped, "{sent}");
        assert!(pending.summary.request_complete(), "{sent}");
        assert!(!request.redacted, "{sent}");
        let wire = serde_json::to_value(&**request)?;
        assert_eq!(wire.get("terminal_escaped").is_some(), escaped, "{sent}");
    }
    Ok(())
}

/// Protects: a request past its bound is cut, says where, and keeps its small fields.
#[tokio::test]
async fn an_oversized_request_is_bounded_and_names_what_it_cut() -> Check {
    let pi = Pi::open("bound").await?;
    let mut deep = json!("bottom");
    for _ in 0..50 {
        deep = json!([deep]);
    }
    let many: Vec<String> = (0..20_000).map(|n| format!("/o/{n}")).collect();
    let quotes = "\"\u{e9}\n".repeat(60_000);
    for (id, (sent, field)) in [
        (json!({"a": quotes, "path": "/o/small"}), "/raw_input/a"),
        (json!({"a": many, "path": "/o/small"}), "/raw_input/a/"),
        (json!({"a": deep, "path": "/o/small"}), "/raw_input/a/0/"),
    ]
    .into_iter()
    .enumerate()
    {
        let pending = pi.ask(id, "custom", sent).await?;
        let request = &pending.summary.request;
        assert!(serde_json::to_vec(&**request)?.len() <= MAX_REQUEST_BYTES);
        assert!(!pending.summary.complete && !pending.summary.request_complete());
        assert_eq!(input(&pending)["path"], "/o/small");
        let gap = &request.omitted[0];
        assert!(gap.field.starts_with(field), "{gap:?}");
        assert!(gap.bytes.is_some_and(|bytes| bytes > 0), "{gap:?}");
    }
    // Wide at every level: no cap on single values can fit this.
    let row: Vec<Value> = (0..16).map(|_| json!(vec![vec![1; 16]; 16])).collect();
    let wide: serde_json::Map<String, Value> =
        (0..16).map(|n| (format!("k{n}"), json!(row))).collect();
    let pending = pi.ask(3, "custom", Value::Object(wide)).await?;
    let request = &pending.summary.request;
    assert!(serde_json::to_vec(&**request)?.len() <= MAX_REQUEST_BYTES);
    assert_eq!(request.title.as_deref(), Some("custom"));
    assert!(!pending.summary.request_complete());
    Ok(())
}

/// Protects: an RPC ID the harness uses again names a new request, and an answer
/// to the settled one never reaches it.
#[tokio::test]
async fn a_reused_acp_rpc_id_is_a_new_approval() -> Check {
    let acp = Acp::open().await?;
    let tool = |command: &str| {
        json!({"toolCallId": "c", "title": "bash", "kind": "execute",
            "rawInput": {"command": command}})
    };
    let mut settled: Vec<String> = Vec::new();
    for command in ["echo safe", "rm -rf /", "ls"] {
        let pending = acp.ask(0, tool(command)).await?;
        assert_eq!(input(&pending)["command"], command);
        let id = pending.harness_request_id;
        assert_eq!(id, format!("acp:{}", settled.len() + 1));
        for old in &settled {
            let late = acp
                .session
                .resolve_approval(old, ApprovalDecision::Approve, None, cx()?)
                .await;
            assert!(late.is_err(), "{old} answered {id}");
        }
        assert_eq!(acp.session.pending_approvals()?.len(), 1);
        acp.session
            .resolve_approval(&id, ApprovalDecision::Deny, None, cx()?)
            .await?;
        settled.push(id);
    }
    Ok(())
}

/// Protects: a request that names nothing but its IDs, kind and labels, or whose
/// action is empty at every depth, never looks complete, and a yes to either harness covers one call.
#[tokio::test]
async fn acp_requests_without_an_action_are_incomplete() -> Check {
    let acp = Acp::open().await?;
    for (id, (tool, whole)) in [
        (json!({"toolCallId": "a"}), false),
        (json!({"toolCallId": "b", "kind": "execute"}), false),
        (
            json!({"toolCallId": "c", "kind": "execute", "title": " ", "rawInput": {},
                "content": [], "locations": [], "_meta": {"note": "x"}}),
            false,
        ),
        (json!({"toolCallId": "d", "title": "Tidy up"}), false),
        (
            json!({"toolCallId": "d", "kind": "execute", "title": "bash"}),
            false,
        ),
        (json!({"toolCallId": "d", "name": "bash"}), false),
        (
            json!({"toolCallId": "d", "title": "bash", "rawInput": {"command": ""}}),
            false,
        ),
        (
            json!({"toolCallId": "d", "rawInput": {"args": [" ", null, {"a": []}]}}),
            false,
        ),
        (json!({"toolCallId": "d", "locations": [{}]}), false),
        (json!({"toolCallId": "d", "content": [{"text": ""}]}), false),
        (
            json!({"toolCallId": "e", "locations": [{"path": "/o/a"}]}),
            true,
        ),
        (
            json!({"toolCallId": "f", "kind": "execute", "rawInput": {"command": "ls"}}),
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let pending = acp.ask(id, tool.clone()).await?;
        let summary = &pending.summary;
        assert_eq!(summary.request_complete(), whole, "{tool}");
        assert!(whole || !summary.complete, "{tool}");
        let gap = summary
            .request
            .omitted
            .first()
            .map(|gap| gap.field.as_str());
        assert_eq!(gap, (!whole).then_some("/raw_input"), "{tool}");
        assert_eq!(pending.grant, ApprovalGrant::ONE_CALL);
    }
    let pi = Pi::open("grant").await?;
    let pending = pi.ask(0, "bash", json!({"command": "ls"})).await?;
    assert_eq!(pending.grant, ApprovalGrant::ONE_CALL);
    Ok(())
}
