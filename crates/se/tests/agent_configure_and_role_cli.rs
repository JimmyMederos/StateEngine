//! Real compiled-binary end-to-end tests for `se agent configure`, `se agent add --role`,
//! `se config get/set agent.<AGENT>.role`, `se agent rename` role preservation, and managed
//! launch start-instruction delivery without any `[projects.*]` instructions file.
#![cfg(target_os = "linux")]

#[allow(dead_code)]
#[path = "support/owner_ipc.rs"]
mod owner_ipc;

use owner_ipc::*;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn std::error::Error>>;

/// Minimal ACP stdio harness stub that records every `session/prompt` body it receives
/// and runs `se` probe commands inside the managed agent tree to verify `owner-required`.
fn write_role_capture_acp_stub(
    bin: &Path,
    name: &str,
    prompt_log: &Path,
    probes: &Value,
    probe_results: &Path,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let script = bin.join(name);
    let probes_json = serde_json::to_string(probes)?;
    let body = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys

PROMPT_LOG = {prompt_log:?}
PROBES = json.loads({probes_json:?})
PROBE_RESULTS = {probe_results:?}
SE_BIN = {se_bin:?}

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {{}}
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": mid, "result": {{"protocolVersion": 1, "agentCapabilities": {{}}}}}})
    elif method == "session/new":
        send({{"jsonrpc": "2.0", "id": mid, "result": {{"sessionId": "role-acp-session-1"}}}})
    elif method == "session/prompt":
        texts = []
        for item in params.get("prompt") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(item.get("text", ""))
        with open(PROMPT_LOG, "w", encoding="utf-8") as fh:
            fh.write("\n".join(texts))
        rows = []
        for p in PROBES:
            proc = subprocess.run([SE_BIN, "--json"] + p["args"], capture_output=True, text=True)
            rows.append({{"args": p["args"], "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}})
        with open(PROBE_RESULTS, "w", encoding="utf-8") as fh:
            json.dump(rows, fh)
        send({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "role-acp-session-1", "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "captured"}}}}}}}})
        send({{"jsonrpc": "2.0", "id": mid, "result": {{"stopReason": "end_turn"}}}})
    elif mid is not None:
        send({{"jsonrpc": "2.0", "id": mid, "result": {{}}}})
"#,
        prompt_log = prompt_log.display().to_string(),
        probes_json = probes_json,
        probe_results = probe_results.display().to_string(),
        se_bin = env!("CARGO_BIN_EXE_se"),
    );
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

#[test]
fn cli_agent_configure_role_and_managed_launch_delivery_without_project_instructions() -> Check {
    let root = TempRoot::new("cli-cfg-role")?;
    let (home, bin, repo) = (
        root.path().join("home"),
        root.path().join("bin"),
        root.path().join("repo"),
    );
    for dir in [&bin, &repo] {
        fs::create_dir_all(dir)?;
    }

    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &["init", "--provider", "claude", "--no-provider-mcp"],
    )?;

    let prompt_log = root.path().join("received-prompt.txt");
    let probe_results = root.path().join("probe-results.json");
    let probes = json!([
        { "args": ["config", "set", "agent.reviewer.role", "Escalated"] },
        { "args": ["agent", "configure", "reviewer", "--role", "Escalated"] }
    ]);
    let stub = write_role_capture_acp_stub(&bin, "role-acp", &prompt_log, &probes, &probe_results)?;
    let _ = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "harness",
            "add",
            "role-acp",
            "--command",
            &stub.display().to_string(),
        ],
    )?;

    // 1. Create an agent with `--role` and verify receipt + human `agent show`/`agent list` output.
    let created = run_se_json(
        root.path(),
        &home,
        &repo,
        None,
        &[
            "agent",
            "add",
            "auditor",
            "--provider",
            "codex",
            "--model",
            "codex-initial",
            "--role",
            "Security auditor",
        ],
    )?;
    assert_eq!(created["agent"]["role"], "Security auditor");

    let (show_ok, show_stdout, show_stderr) = run_se_with_path(
        root.path(),
        &home,
        &repo,
        None,
        &["agent", "show", "auditor"],
    )?;
    assert!(show_ok, "{show_stderr}");
    assert!(
        show_stdout.contains("Role: Security auditor"),
        "{show_stdout}"
    );

    let (list_ok, list_stdout, list_stderr) =
        run_se_with_path(root.path(), &home, &repo, None, &["agent", "list"])?;
    assert!(list_ok, "{list_stderr}");
    assert!(
        list_stdout.contains("Role: Security auditor"),
        "{list_stdout}"
    );

    verify_role_config_rename_and_configure(root.path(), &home, &repo)?;
    verify_live_launch_role_delivery_and_seat_refusal(
        root.path(),
        &home,
        &repo,
        &prompt_log,
        &probe_results,
    )?;
    let _ = run_se_json(root.path(), &home, &repo, None, &["down"])?;
    Ok(())
}

fn verify_role_config_rename_and_configure(
    root: &Path,
    home: &Path,
    repo: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    // 2. `config get` / `config set` for `agent.<AGENT>.role`, including clearing with `null`.
    assert_eq!(
        run_se_json(
            root,
            home,
            repo,
            None,
            &["config", "get", "agent.auditor.role"]
        )?["value"]["value"],
        "Security auditor"
    );
    let set_role = run_se_json(
        root,
        home,
        repo,
        None,
        &["config", "set", "agent.auditor.role", "Release reviewer"],
    )?;
    assert_eq!(set_role["previous"]["value"], "Security auditor");
    assert_eq!(set_role["value"], "Release reviewer");

    // 3. Rename preserves the updated role.
    let renamed = run_se_json(
        root,
        home,
        repo,
        None,
        &["agent", "rename", "auditor", "reviewer"],
    )?;
    assert_eq!(renamed["agent"]["name"], "reviewer");
    assert_eq!(renamed["agent"]["role"], "Release reviewer");

    // 4. `se agent configure` switches harness codex -> role-acp + updates role atomically, with precondition.
    let configured = run_se_json(
        root,
        home,
        repo,
        None,
        &[
            "agent",
            "configure",
            "reviewer",
            "--harness",
            "role-acp",
            "--role",
            "ACP security reviewer",
            "--expected-harness",
            "codex",
            "--expected-model",
            "codex-initial",
        ],
    )?;
    assert_eq!(configured["action"], "configure");
    assert_eq!(configured["outcome"], "configured");
    assert_eq!(configured["agent"]["provider"], "acp");
    assert_eq!(configured["agent"]["harness"], "role-acp");
    assert_eq!(configured["agent"]["role"], "ACP security reviewer");
    assert!(configured["agent"]["model"].is_null());

    Ok(())
}

fn verify_live_launch_role_delivery_and_seat_refusal(
    root: &Path,
    home: &Path,
    repo: &Path,
    prompt_log: &Path,
    probe_results: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    // 5. Start live host and launch `reviewer` with NO `[projects.*]` instructions configured:
    //    verify the launched harness receives the saved role AND managed agent calls refuse with `owner-required`!
    let _ = run_se_json(root, home, repo, None, &["up"])?;
    let _ = run_se_json(
        root,
        home,
        repo,
        None,
        &["launch", "reviewer", "--detach", "--task", "check role"],
    )?;

    let deadline = Instant::now() + Duration::from_secs(20);
    let captured_prompt = loop {
        if let Ok(text) = fs::read_to_string(prompt_log)
            && !text.is_empty()
            && probe_results.exists()
        {
            break text;
        }
        if Instant::now() >= deadline {
            return Err(
                "timed out waiting for ACP stub to capture prompt and probe results".into(),
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        captured_prompt.contains("## Agent role\n\nACP security reviewer"),
        "missing Agent role section in start instructions: {captured_prompt}"
    );
    assert!(
        !captured_prompt.contains("Role: ACP security reviewer"),
        "duplicate Role header line in ACP first message: {captured_prompt}"
    );
    assert_eq!(
        captured_prompt.matches("ACP security reviewer").count(),
        1,
        "role should appear once in ACP first message: {captured_prompt}"
    );
    assert!(
        !captured_prompt.contains("## Project operator instructions"),
        "unexpected project instructions section when none configured: {captured_prompt}"
    );

    let rows: Vec<Value> = serde_json::from_str(&fs::read_to_string(probe_results)?)?;
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_ne!(
            row["returncode"].as_i64(),
            Some(0),
            "probe unexpectedly succeeded: {row}"
        );
        let err: Value = serde_json::from_str(row["stdout"].as_str().unwrap_or(""))
            .or_else(|_| serde_json::from_str(row["stderr"].as_str().unwrap_or("")))?;
        assert_eq!(
            err["code"], "owner-required",
            "unexpected probe error: {err}"
        );
    }

    let _ = run_se_json(root, home, repo, None, &["stop", "reviewer"])?;
    // Clear role with `null` and verify `config get` returns null.
    let cleared = run_se_json(
        root,
        home,
        repo,
        None,
        &["config", "set", "agent.reviewer.role", "null"],
    )?;
    assert_eq!(cleared["value"], Value::Null);
    assert_eq!(
        run_se_json(
            root,
            home,
            repo,
            None,
            &["config", "get", "agent.reviewer.role"]
        )?["value"]["value"],
        Value::Null
    );
    Ok(())
}
