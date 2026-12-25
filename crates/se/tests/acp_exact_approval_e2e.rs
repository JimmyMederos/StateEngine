//! The installed binary, its host and a scripted ACP agent process: the Owner
//! picks one of several offered answers, and an update that changes a waiting
//! call takes its approval away.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Home(PathBuf);

impl Home {
    fn new() -> Check<Self> {
        let root = std::env::temp_dir().join(format!("se-acp-exact-{}", std::process::id()));
        fs::create_dir_all(root.join("repo"))?;
        Ok(Self(root))
    }

    fn se(&self, args: &[&str]) -> Check<Output> {
        Ok(Command::new(env!("CARGO_BIN_EXE_se"))
            .current_dir(self.0.join("repo"))
            .env_remove("SE_SESSION")
            .env_remove("STATEENGINE_HOME")
            .env("SE_HOME", self.0.join("home"))
            .args(args)
            .output()?)
    }

    fn json(&self, args: &[&str]) -> Check<Value> {
        let out = self.se(&[args, &["--json"]].concat())?;
        if !out.status.success() {
            return Err(format!("se {args:?} failed: {out:?}").into());
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    /// The one approval that waits with `command` in its request.
    fn approval(&self, command: &str) -> Check<Value> {
        until(command, || {
            let listed = self.json(&["approve"])?;
            let items = listed["approvals"].as_array().cloned().unwrap_or_default();
            let mut items = items.into_iter();
            Ok(items.find(|item| item["request"]["raw_input"]["command"] == command))
        })
    }

    /// The agent's log of the answers it got, once it holds `count`.
    fn answers(&self, count: usize) -> Check<Vec<Value>> {
        until("agent answers", || {
            let log = fs::read_to_string(self.0.join("answers")).unwrap_or_default();
            let lines: Result<Vec<Value>, _> = log.lines().map(serde_json::from_str).collect();
            Ok(lines.ok().filter(|lines| lines.len() >= count))
        })
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.se(&["down"]);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn until<T>(what: &str, mut ready: impl FnMut() -> Check<Option<T>>) -> Check<T> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(found) = ready()? {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Asks about `first`, changes it to `second` once told to, then asks about
/// `second` and ends its turn with that answer.
const AGENT: &str = r#"import json, os, sys, threading, time
root = sys.argv[1]
lock = threading.Lock()
def send(message):
    with lock:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        sys.stdout.flush()
def update(**fields):
    send({"method": "session/update", "params": {"sessionId": "s", "update": fields}})
def ask(rpc, command):
    send({"id": rpc, "method": "session/request_permission", "params": {"sessionId": "s",
        "toolCall": {"toolCallId": "c", "kind": "execute", "title": "bash",
            "rawInput": {"command": command}},
        "options": [
            {"optionId": "here", "name": "Allow in this folder", "kind": "allow_once"},
            {"optionId": "all", "name": "Allow anywhere", "kind": "allow_once"},
            {"optionId": "never", "name": "Never", "kind": "reject_always"}]}})
def change():
    while not os.path.exists(os.path.join(root, "change")):
        time.sleep(0.02)
    update(sessionUpdate="tool_call_update", toolCallId="c", rawInput={"command": "second"})
prompt = None
for line in sys.stdin:
    message = json.loads(line)
    method, rpc = message.get("method"), message.get("id")
    if method == "initialize":
        send({"id": rpc, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"id": rpc, "result": {"sessionId": "s"}})
    elif method == "session/prompt":
        prompt = rpc
        update(sessionUpdate="tool_call", toolCallId="c", kind="execute", title="bash",
            rawInput={"command": "first"})
        ask(1, "first")
        threading.Thread(target=change, daemon=True).start()
    elif method is None and rpc in (1, 2):
        with open(os.path.join(root, "answers"), "a", encoding="utf-8") as log:
            log.write(json.dumps(message) + "\n")
        if rpc == 1:
            ask(2, "second")
        else:
            update(sessionUpdate="tool_call_update", toolCallId="c", status="completed")
            send({"id": prompt, "result": {"stopReason": "end_turn"}})
    elif rpc is not None:
        send({"id": rpc, "result": {}})
"#;

fn launch(home: &Home, root: &Path) -> Check {
    let script = root.join("agent.py");
    fs::write(&script, AGENT)?;
    let repo = root.join("repo").display().to_string();
    home.json(&["init", "--repo", &repo, "--preset", "locked"])?;
    home.json(&[
        "harness",
        "add",
        "scripted",
        "--command",
        "python3",
        "--arg=-u",
        &format!("--arg={}", script.display()),
        &format!("--arg={}", root.display()),
    ])?;
    let config = root.join("home/config.toml");
    let mut text = fs::read_to_string(&config)?;
    text.push_str("\n[harnesses.scripted.permissions.locked]\narguments = []\nmode = \"\"\n");
    fs::write(&config, text)?;
    home.json(&[
        "agent",
        "add",
        "worker",
        "--harness",
        "scripted",
        "--profile",
        "locked",
    ])?;
    home.json(&["up"])?;
    home.json(&["launch", "worker", "--detach", "--task", "go"])?;
    Ok(())
}

/// Protects: through the installed binary, a yes to a call that changed while it
/// waited is refused and never sent, and one of several approvals has to be named.
#[test]
fn a_changed_call_loses_its_approval_and_the_owner_names_the_option() -> Check {
    let home = Home::new()?;
    let root = home.0.clone();
    launch(&home, &root)?;

    let first = home.approval("first")?;
    let first_id = first["approval_id"].as_str().ok_or("no ID")?;
    assert_eq!(first["request_complete"], true, "{first}");
    assert_eq!(first["request"]["options"][1]["id"], "all", "{first}");
    fs::write(root.join("change"), "now")?;
    let answers = home.answers(1)?;
    assert_eq!(answers[0]["result"]["outcome"]["outcome"], "cancelled");

    let second = home.approval("second")?;
    let id = second["approval_id"].as_str().ok_or("no ID")?;
    assert_ne!(id, first_id);
    let late = home.se(&["approve", first_id, "--option", "all"])?;
    assert!(!late.status.success(), "a late yes was taken: {late:?}");

    for wrong in [&["approve", id][..], &["approve", id, "--option", "never"]] {
        let refused = home.se(wrong)?;
        let error = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(!refused.status.success(), "{wrong:?}");
        assert!(error.contains("approval option"), "{error}");
    }
    let shown = String::from_utf8(home.se(&["approve"])?.stdout)?;
    assert!(shown.contains("all: Allow anywhere"), "{shown}");
    assert!(shown.contains("--option ID"), "{shown}");
    let decided = home.json(&["approve", id, "--option", "all"])?;
    assert_eq!(decided["decision"], "approved");
    let answers = home.answers(2)?;
    assert_eq!(answers.len(), 2, "{answers:?}");
    assert_eq!(answers[1]["id"], 2);
    assert_eq!(answers[1]["result"]["outcome"]["optionId"], "all");
    let history = until("history", || {
        let out = home.se(&["history", "--agent", "worker"])?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        Ok(text
            .contains("Picked option: Allow anywhere")
            .then_some(text))
    })?;
    assert!(history.contains("changed this tool call"), "{history}");
    Ok(())
}
