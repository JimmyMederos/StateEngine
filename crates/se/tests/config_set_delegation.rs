//! Real-binary checks for `se config set delegation.allow|remote_allow|max_preset`:
//! - the owner sets, reads back (`config get`, `config list`) and clears each
//!   setting; config.toml stays valid and keeps the owner's comments;
//! - malformed, unknown, over-ceiling and misdirected values refuse and leave
//!   config.toml byte-for-byte untouched;
//! - with a live host, the owner's change goes through the host and takes
//!   effect, while a managed agent (with or without `SE_SESSION`) is refused;
//! - no MCP tool changes configuration.
//!
//! Delegation settings change only at the owner's own terminal, so the
//! owner's `config set delegation.*` calls here run on a pseudo-terminal.
#![cfg(target_os = "linux")]
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use se_config::config_policy::{ConfigFile, Preset, Profile};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Check = Result<(), Box<dyn std::error::Error>>;
type Outcome = Result<(bool, String, String), Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    repo: PathBuf,
    bin: PathBuf,
}
impl Fixture {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("se-{label}-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let fixture = Self {
            home: root.join("home"),
            repo: root.join("repo"),
            bin: root.join("bin"),
            root,
        };
        fs::create_dir_all(&fixture.repo)?;
        fs::create_dir_all(&fixture.bin)?;
        Ok(fixture)
    }
    fn config(&self) -> PathBuf {
        self.home.join("config.toml")
    }
    fn run(&self, args: &[&str], session: Option<&str>) -> Outcome {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
        cmd.current_dir(&self.repo)
            .env_remove("SE_SESSION")
            .env_remove("SE_HOME")
            .env_remove("SE_CONFIG")
            .env_remove("SE_PROJECT")
            .arg("--home")
            .arg(&self.home)
            .args(args);
        if let Some(session) = session {
            cmd.env("SE_SESSION", session);
        }
        provider_home::isolate(&mut cmd, &self.root);
        let current = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![self.bin.clone()];
        paths.extend(std::env::split_paths(&current));
        cmd.env("PATH", std::env::join_paths(paths)?);
        let delegation_set = args
            .windows(2)
            .any(|pair| pair[0] == "set" && pair[1].starts_with("delegation."));
        let out = if session.is_none() && delegation_set {
            on_terminal(&cmd)?
        } else {
            cmd.output()?
        };
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
    fn json(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let mut full = args.to_vec();
        full.push("--json");
        let (ok, stdout, stderr) = self.run(&full, None)?;
        if !ok {
            return Err(format!("se {args:?} failed:\nstdout={stdout}\nstderr={stderr}").into());
        }
        Ok(serde_json::from_str(&stdout)?)
    }
    /// `se init`, then a hand-edited config.toml with an owner comment, a
    /// `worker` profile (default preset) and a `wide` profile (full preset).
    fn init(&self, extra: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.json(&["init", "--name", "demo", "--preset", "default"])?;
        let mut parsed: ConfigFile = toml::from_str(&fs::read_to_string(self.config())?)?;
        parsed
            .profiles
            .insert("worker".into(), Profile::for_preset(Preset::Default));
        parsed
            .profiles
            .insert("wide".into(), Profile::for_preset(Preset::Full));
        let text = format!(
            "# Owner note: keep this comment.\n{}{extra}",
            toml::to_string_pretty(&parsed)?
        );
        fs::write(self.config(), text)?;
        fs::set_permissions(self.config(), fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.run(&["down"], None);
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Run `command` with stdin and stdout on a fresh pseudo-terminal and stderr
/// on a pipe, as an owner typing it at their own terminal would.
fn on_terminal(command: &Command) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let argv = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|value| value.to_str().ok_or("UTF-8 fixture argv"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut driver = Command::new("python3");
    // A human terminal carries no inherited coding-agent marker, even when
    // this test itself runs inside an agent session.
    for marker in ["CLAUDECODE", "CODEX_THREAD_ID", "CODEX_CI"] {
        driver.env_remove(marker);
    }
    for (key, value) in command.get_envs() {
        match value {
            Some(value) => driver.env(key, value),
            None => driver.env_remove(key),
        };
    }
    if let Some(directory) = command.get_current_dir() {
        driver.current_dir(directory);
    }
    Ok(driver
        .arg("-c")
        .arg(
            r#"
import errno,json,os,pty,select,subprocess,sys,time
args=json.loads(sys.argv[1]);master,slave=pty.openpty()
child=subprocess.Popen(args,stdin=slave,stdout=slave,stderr=subprocess.PIPE)
os.close(slave);out,err=bytearray(),bytearray()
streams={master:out,child.stderr.fileno():err};deadline=time.monotonic()+60
while streams and time.monotonic()<deadline:
    for fd in select.select(list(streams),[],[],1)[0]:
        try:part=os.read(fd,65536)
        except OSError as error:
            # Only the master's EIO is EOF: the child closed the terminal.
            if fd!=master or error.errno!=errno.EIO:raise
            part=b''
        if part:streams[fd].extend(part)
        else:del streams[fd]
if streams:child.kill();raise RuntimeError('terminal fixture exceeded its deadline')
sys.stdout.buffer.write(bytes(out).replace(b'\r\n',b'\n'));sys.stderr.buffer.write(err)
sys.exit(child.wait(timeout=10))
"#,
        )
        .arg(serde_json::to_string(&argv)?)
        .output()?)
}

fn on_disk(fixture: &Fixture) -> Result<ConfigFile, Box<dyn std::error::Error>> {
    let parsed: ConfigFile = toml::from_str(&fs::read_to_string(fixture.config())?)?;
    parsed.validate()?;
    Ok(parsed)
}

fn row(page: &Value, key: &str) -> Result<Value, Box<dyn std::error::Error>> {
    page["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["key"] == key))
        .map(|row| row["value"].clone())
        .ok_or_else(|| format!("config list lacks {key}: {page}").into())
}

/// Allowlist pairs in a stable order: resolution lists explicit pairs first.
fn pairs_of(value: &Value) -> Vec<String> {
    let mut pairs: Vec<String> = value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    pairs.sort();
    pairs
}

/// Every refusal must leave config.toml exactly as it was.
fn assert_refused_untouched(fixture: &Fixture, args: &[&str], session: Option<&str>) -> Check {
    let before = fs::read(fixture.config())?;
    let (ok, stdout, stderr) = fixture.run(args, session)?;
    assert!(
        !ok,
        "se {args:?} must refuse:\nstdout={stdout}\nstderr={stderr}"
    );
    assert_eq!(
        fs::read(fixture.config())?,
        before,
        "se {args:?} changed config.toml"
    );
    Ok(())
}

#[test]
fn owner_sets_reads_back_and_clears_delegation_policy() -> Check {
    let fixture = Fixture::new("config-set-delegation")?;
    fixture.init("")?;
    let claude_profile = on_disk(&fixture)?.providers.claude.profile;

    let set = fixture.json(&[
        "config",
        "set",
        "delegation.allow",
        " claude , codex:worker",
    ])?;
    let pairs = vec![
        format!("claude:{claude_profile}"),
        "codex:worker".to_owned(),
    ];
    assert_eq!(set["key"], "delegation.allow");
    assert_eq!(pairs_of(&set["value"]), pairs);
    assert_eq!(set["changed"], true);
    let text = fs::read_to_string(fixture.config())?;
    assert!(
        text.starts_with("# Owner note: keep this comment.\n"),
        "{text}"
    );
    assert_eq!(on_disk(&fixture)?.delegation.allow.len(), 2);

    let got = fixture.json(&["config", "get", "delegation.allow"])?;
    assert_eq!(pairs_of(&got["value"]["value"]), pairs, "{got}");
    let listed = fixture.json(&["config", "list"])?;
    assert_eq!(pairs_of(&row(&listed, "delegation.allow")?["value"]), pairs);

    let before = fs::read(fixture.config())?;
    let again = fixture.json(&["config", "set", "delegation.allow", "claude,codex:worker"])?;
    assert_eq!(again["changed"], false);
    assert_eq!(
        fs::read(fixture.config())?,
        before,
        "an unchanged set rewrote the file"
    );

    fixture.json(&["config", "set", "delegation.remote_allow", "codex:worker"])?;
    let ceiling = fixture.json(&["config", "set", "delegation.max_preset", "default"])?;
    assert_eq!(ceiling["value"], "default");
    let reread = on_disk(&fixture)?;
    assert_eq!(reread.delegation.remote_allow.len(), 1);
    assert_eq!(reread.delegation.max_preset, Some(Preset::Default));
    let listed = fixture.json(&["config", "list"])?;
    assert_eq!(row(&listed, "delegation.max_preset")?["value"], "default");
    assert_eq!(
        row(&listed, "delegation.remote_allow")?["value"],
        json!(["codex:worker"])
    );

    for clear in ["none", ""] {
        let cleared = fixture.json(&["config", "set", "delegation.allow", clear])?;
        assert_eq!(cleared["value"], json!([]), "{clear:?}");
    }
    fixture.json(&["config", "set", "delegation.max_preset", "none"])?;
    let cleared = on_disk(&fixture)?;
    assert!(cleared.delegation.allow.is_empty());
    assert_eq!(cleared.delegation.max_preset, None);
    assert_eq!(
        cleared.delegation.remote_allow.len(),
        1,
        "other settings kept"
    );
    let text = fs::read_to_string(fixture.config())?;
    assert!(
        text.starts_with("# Owner note: keep this comment.\n"),
        "{text}"
    );
    let listed = fixture.json(&["config", "list"])?;
    assert_eq!(row(&listed, "delegation.allow")?["value"], json!([]));
    Ok(())
}

#[test]
fn invalid_or_misdirected_delegation_values_refuse_without_writing() -> Check {
    let fixture = Fixture::new("config-set-delegation-refusals")?;
    fixture.init("")?;
    fixture.json(&["config", "set", "delegation.max_preset", "default"])?;
    for args in [
        &["config", "set", "delegation.allow", "no-such-agent"][..],
        &["config", "set", "delegation.allow", "nope:worker"],
        &["config", "set", "delegation.allow", "claude:ghost"],
        &["config", "set", "delegation.allow", "claude,,codex"],
        &["config", "set", "delegation.allow", "claude:"],
        &[
            "config",
            "set",
            "delegation.allow",
            "codex:worker,codex:worker",
        ],
        &["config", "set", "delegation.allow", "codex:wide"],
        &["config", "set", "delegation.remote_allow", "claude:wide"],
        &["config", "set", "delegation.max_preset", "everything"],
        &["config", "set", "delegation.max_depth", "3"],
        &[
            "config",
            "set",
            "--agent",
            "main",
            "delegation.allow",
            "claude",
        ],
        &["config", "set", "-p", "demo", "delegation.allow", "claude"],
    ] {
        assert_refused_untouched(&fixture, args, None)?;
    }
    let (_, stdout, stderr) = fixture.run(
        &["config", "set", "delegation.allow", "codex:wide", "--json"],
        None,
    )?;
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("max_preset") && combined.contains("wide"),
        "over-ceiling refusal must name the ceiling and entry: {combined}"
    );
    let (_, stdout, stderr) = fixture.run(
        &[
            "config",
            "set",
            "delegation.allow",
            "claude:ghost",
            "--json",
        ],
        None,
    )?;
    assert!(
        format!("{stdout}{stderr}").contains("ghost"),
        "unknown profile refusal must name it: {stdout}{stderr}"
    );
    // Saved agent settings keep their existing route.
    let model = fixture.json(&["config", "set", "agent.main.model", "some-model"])?;
    assert_eq!(model["value"], "some-model", "{model}");
    // A process claiming a session is never the owner.
    assert_refused_untouched(
        &fixture,
        &["config", "set", "delegation.allow", "claude"],
        Some("not-a-real-session"),
    )
}

#[test]
fn no_mcp_tool_changes_configuration() -> Check {
    let tools = se_core::ops::mcp_tools()?;
    for tool in &tools {
        assert!(
            !tool.name.contains("config") && !tool.name.contains("delegation_set"),
            "MCP exposes {}",
            tool.name
        );
    }
    for meta in se_core::ops::CATALOGUE {
        if meta.name.starts_with("config.") {
            assert!(
                matches!(meta.mcp, se_core::registry::McpExposure::None { .. }),
                "{} is an MCP tool",
                meta.name
            );
        }
    }
    assert_eq!(
        se_core::ops::DelegationSet::META.auth,
        se_core::registry::Auth::Owner
    );
    Ok(())
}

fn write_acp_stub(
    dir: &Path,
    name: &str,
    commands: &Value,
    results: &Path,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let script = dir.join(name);
    let body = format!(
        r#"#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

SE_BIN = {se_bin:?}
RESULTS = Path({results:?})
COMMANDS = json.loads({commands:?})

def reply(mid, result):
    print(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": result}}), flush=True)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        reply(mid, {{"protocolVersion": 1, "agentCapabilities": {{"loadSession": False}},
                     "agentInfo": {{"name": "probe", "version": "0.1.0"}}}})
    elif method == "session/new":
        reply(mid, {{"sessionId": "probe-1"}})
    elif method == "session/prompt":
        out = []
        for probe in COMMANDS:
            env = dict(os.environ)
            if probe["drop_session"]:
                env.pop("SE_SESSION", None)
            proc = subprocess.run([SE_BIN, "--home", os.environ["SE_HOME"], *probe["args"], "--json"],
                                  capture_output=True, text=True, timeout=30, env=env)
            out.append({{"args": probe["args"], "session": "SE_SESSION" in env,
                         "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}})
        if COMMANDS:
            RESULTS.write_text(json.dumps(out))
        print(json.dumps({{"jsonrpc": "2.0", "method": "session/update", "params": {{"sessionId": "probe-1",
            "update": {{"sessionUpdate": "agent_message_chunk", "content": {{"type": "text", "text": "done"}}}}}}}}), flush=True)
        reply(mid, {{"stopReason": "end_turn"}})
    elif mid is not None:
        reply(mid, {{}})
"#,
        se_bin = env!("CARGO_BIN_EXE_se"),
        results = results.display().to_string(),
        commands = commands.to_string(),
    );
    fs::write(&script, body)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    Ok(script)
}

fn wait_for(path: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(text) = fs::read_to_string(path)
            && let Ok(value) = serde_json::from_str::<Vec<Value>>(&text)
        {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()).into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn live_host_applies_owner_changes_and_refuses_managed_agents() -> Check {
    let fixture = Fixture::new("config-set-delegation-live")?;
    let results = fixture.root.join("probe-results.json");
    let mut probes = Vec::new();
    for drop_session in [false, true] {
        probes.push(json!({"args": ["config", "set", "delegation.allow", "acp:wide"], "drop_session": drop_session}));
        probes.push(json!({"args": ["config", "set", "delegation.max_preset", "full"], "drop_session": drop_session}));
    }
    probes.push(json!({"args": ["delegate", "--harness", "worker", "--profile", "worker", "--task", "allowed by the owner"], "drop_session": false}));
    let parent = write_acp_stub(
        &fixture.bin,
        "probe-parent",
        &Value::Array(probes),
        &results,
    )?;
    let worker = write_acp_stub(
        &fixture.bin,
        "probe-worker",
        &json!([]),
        &fixture.root.join("unused.json"),
    )?;
    let descriptor = |command: &Path| {
        format!(
            "command = {:?}\ndriver = \"acp-stdio\"\npermissions = {{ locked = {{}}, default = {{}}, full = {{}} }}\n",
            command.display().to_string()
        )
    };
    fixture.init(&format!(
        "\n[harnesses.parent]\n{}\n[harnesses.worker]\n{}",
        descriptor(&parent),
        descriptor(&worker)
    ))?;
    fixture.json(&["up"])?;

    // The host holds the home lease, so the owner's change goes through it.
    let set = fixture.json(&["config", "set", "delegation.allow", "acp:worker"])?;
    assert_eq!(set["value"], json!(["acp:worker"]), "{set}");
    assert_eq!(on_disk(&fixture)?.delegation.allow.len(), 1);
    let got = fixture.json(&["config", "get", "delegation.allow"])?;
    assert_eq!(got["value"]["value"], json!(["acp:worker"]), "{got}");
    let owner_written = fs::read(fixture.config())?;

    fixture.json(&[
        "agent",
        "add",
        "lead",
        "--harness",
        "parent",
        "--profile",
        "worker",
    ])?;
    fixture.json(&["config", "set", "agent.lead.can-create", "true"])?;
    fixture.json(&[
        "launch",
        "lead",
        "--detach",
        "--task",
        "probe delegation policy",
    ])?;
    let outcomes = wait_for(&results)?;
    assert_eq!(outcomes.len(), 5, "{outcomes:?}");
    for probe in &outcomes[..4] {
        assert_ne!(
            probe["returncode"], 0,
            "a managed agent changed delegation policy: {probe}"
        );
        let combined = format!(
            "{}{}",
            probe["stdout"].as_str().unwrap_or_default(),
            probe["stderr"].as_str().unwrap_or_default()
        );
        assert!(
            combined.contains("owner"),
            "refusal must name the owner: {probe}"
        );
    }
    assert_eq!(
        outcomes[4]["returncode"], 0,
        "the owner's live allowlist change must admit the pair: {}",
        outcomes[4]
    );
    assert_eq!(
        fs::read(fixture.config())?,
        owner_written,
        "a managed agent changed config.toml"
    );
    fixture.json(&["down"])?;
    Ok(())
}

#[test]
fn uninitialized_home_and_outside_project_delegation_reads() -> Check {
    let fresh = Fixture::new("delegation-r2-fresh")?;
    let created = fresh.json(&["config", "set", "delegation.allow", "claude"])?;
    assert_eq!(created["changed"], true);
    let got = fresh.json(&["config", "get", "delegation.allow"])?;
    assert_eq!(got["value"]["state"], "present");
    assert_eq!(pairs_of(&got["value"]["value"]), vec!["claude:default"]);
    let listed = fresh.json(&["config", "list"])?;
    assert!(
        listed["items"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );

    let fixture = Fixture::new("delegation-r2-read")?;
    fixture.init("[delegation]\nallow = [\"claude\", \"codex\"]\n")?;
    assert_refused_untouched(
        &fixture,
        &["-p", "demo", "config", "get", "delegation.allow"],
        None,
    )?;

    let outside = fixture.root.join("outside");
    fs::create_dir_all(&outside)?;
    let mut get_cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    get_cmd
        .current_dir(&outside)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env_remove("SE_CONFIG")
        .env_remove("SE_PROJECT")
        .args([
            "--home",
            &fixture.home.to_string_lossy(),
            "config",
            "get",
            "delegation.allow",
            "--json",
        ]);
    provider_home::isolate(&mut get_cmd, &fixture.root);
    let get_out = get_cmd.output()?;
    assert!(
        get_out.status.success(),
        "config get outside project failed: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    let got: Value = serde_json::from_slice(&get_out.stdout)?;
    assert_eq!(got["value"]["state"], "present");
    assert_eq!(
        pairs_of(&got["value"]["value"]),
        vec!["claude:default", "codex:default"]
    );
    Ok(())
}

#[test]
fn cross_home_se_config_authority_remote_bypass_and_formatting_guards() -> Check {
    let fixture = Fixture::new("delegation-r2")?;
    fixture.init(
        "[profiles.bypass_full]\npreset = \"full\"\nbypass = true\n\n[delegation]\nallow = [\"claude\"] # keep trailing comment\nmax_preset = \"full\" # keep ceiling note\n",
    )?;
    let raw = fs::read_to_string(fixture.config())?
        .replace("\r\n", "\n")
        .replace('\n', "\r\n");
    fs::write(fixture.config(), &raw)?;

    let other_cfg = fixture.root.join("other.toml");
    fs::write(&other_cfg, &raw)?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
    cmd.current_dir(&fixture.repo)
        .env_remove("SE_SESSION")
        .env_remove("SE_HOME")
        .env_remove("SE_PROJECT")
        .env("SE_CONFIG", &other_cfg)
        .args([
            "--home",
            &fixture.home.to_string_lossy(),
            "config",
            "set",
            "delegation.allow",
            "codex",
        ]);
    provider_home::isolate(&mut cmd, &fixture.root);
    let out = cmd.output()?;
    assert!(!out.status.success(), "cross-home SE_CONFIG must refuse");
    assert_eq!(fs::read_to_string(&other_cfg)?, raw);
    assert_eq!(fs::read_to_string(fixture.config())?, raw);

    assert_refused_untouched(
        &fixture,
        &["--as", "demo", "config", "set", "delegation.allow", "codex"],
        None,
    )?;
    assert_refused_untouched(
        &fixture,
        &[
            "--key",
            "retry-1",
            "config",
            "set",
            "delegation.allow",
            "codex",
        ],
        None,
    )?;
    assert_refused_untouched(
        &fixture,
        &[
            "config",
            "set",
            "delegation.remote_allow",
            "claude:bypass_full",
        ],
        None,
    )?;

    let updated = fixture.json(&["config", "set", "delegation.allow", "claude,codex"])?;
    assert_eq!(updated["changed"], true);
    let after = fs::read_to_string(fixture.config())?;
    assert!(
        after.contains("# keep trailing comment"),
        "trailing comment lost:\n{after}"
    );
    assert!(
        after.contains("# keep ceiling note"),
        "ceiling comment lost:\n{after}"
    );
    assert!(
        after.contains("\r\n") && !after.replace("\r\n", "").contains('\n'),
        "CRLF not preserved"
    );
    Ok(())
}

#[test]
fn live_host_binds_created_config_for_disk_revocation_and_reads_refuse_cross_home() -> Check {
    let fixture = Fixture::new("delegation-r3")?;
    fixture.init("")?;
    let other_cfg = fixture.root.join("other.toml");
    fs::copy(fixture.config(), &other_cfg)?;

    // Cross-home SE_CONFIG must refuse on config get delegation.* and config list.
    for args in [
        &["config", "get", "delegation.allow"][..],
        &["config", "list"][..],
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_se"));
        cmd.current_dir(&fixture.repo)
            .env_remove("SE_SESSION")
            .env_remove("SE_HOME")
            .env_remove("SE_PROJECT")
            .env("SE_CONFIG", &other_cfg)
            .args(["--home", &fixture.home.to_string_lossy()])
            .args(args);
        provider_home::isolate(&mut cmd, &fixture.root);
        let out = cmd.output()?;
        assert!(
            !out.status.success(),
            "cross-home SE_CONFIG must refuse {args:?}"
        );
    }

    // Start the host WITHOUT config.toml, then create it via se config set.
    fs::remove_file(fixture.config())?;
    fixture.json(&["up"])?;
    let set = fixture.json(&["config", "set", "delegation.allow", "claude"])?;
    assert_eq!(set["changed"], true);
    let live_after_set = fixture.json(&["config", "get", "delegation.allow"])?;
    assert_eq!(live_after_set["value"]["state"], "present");
    assert_eq!(
        pairs_of(&live_after_set["value"]["value"]),
        vec!["claude:default"]
    );

    // Revoke delegation.allow directly on disk while the host is still running.
    let revoked = fs::read_to_string(fixture.config())?.replace("[\"claude\"]", "[]");
    fs::write(fixture.config(), &revoked)?;
    let live_after_revoke = fixture.json(&["config", "get", "delegation.allow"])?;
    assert_eq!(live_after_revoke["value"]["state"], "present");
    assert!(
        pairs_of(&live_after_revoke["value"]["value"]).is_empty(),
        "live host must observe on-disk revocation after publishing a new config.toml: {live_after_revoke}"
    );
    fixture.json(&["down"])?;
    Ok(())
}

#[test]
fn unchanged_set_binds_manually_created_config_without_rewriting_it() -> Check {
    let fixture = Fixture::new("delegation-r4-unchanged")?;
    fixture.init("")?;
    let template = fs::read_to_string(fixture.config())?;
    fs::remove_file(fixture.config())?;

    // Start the host with no config.toml so live.file() begins as None.
    fixture.json(&["up"])?;
    let manual = format!("{template}\n[delegation]\nallow = [\"claude\"] # manual note\n");
    fs::write(fixture.config(), &manual)?;

    // Unchanged set must not rewrite config.toml, yet must bind & reload it into the live host.
    let set = fixture.json(&["config", "set", "delegation.allow", "claude"])?;
    assert_eq!(set["changed"], false);
    assert_eq!(fs::read_to_string(fixture.config())?, manual);

    let got = fixture.json(&["config", "get", "delegation.allow", "--origin"])?;
    assert_eq!(got["value"]["state"], "present");
    assert_eq!(pairs_of(&got["value"]["value"]), vec!["claude:default"]);
    assert!(
        got["origin"]
            .as_str()
            .is_some_and(|origin| origin.starts_with("config.toml ")),
        "expected bound file origin: {got}"
    );

    // Subsequent on-disk revocation must take effect immediately.
    let revoked = manual.replace("[\"claude\"]", "[]");
    fs::write(fixture.config(), &revoked)?;
    let after = fixture.json(&["config", "get", "delegation.allow"])?;
    assert!(
        pairs_of(&after["value"]["value"]).is_empty(),
        "live host must observe revocation after binding unchanged file: {after}"
    );
    fixture.json(&["down"])?;
    Ok(())
}
