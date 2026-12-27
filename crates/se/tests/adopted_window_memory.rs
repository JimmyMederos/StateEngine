//! A Claude window the owner opened, killed without its end hook and opened
//! again: the real program must go on recording it, and tell it what its
//! shortened conversation cannot hold. A stand-in process owns the session.
#![cfg(target_os = "linux")]

#[path = "support/installation_claim_guard.rs"]
mod installation_claim_guard;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
type Check<T = ()> = Result<T, Box<dyn Error>>;
const CONVERSATION: &str = "11111111-2222-4333-8444-555555555555";

/// Answers what setup asks of Claude Code; `play` publishes the session file
/// the real program writes and runs a script beneath it, then just ends.
const PROVIDER: &str = r#"use std::process::{Command, exit};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = std::path::PathBuf::from(std::env::var_os("CLAUDE_CONFIG_DIR").unwrap_or_default());
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--version"] => println!("2.1.318 (Claude Code)"),
        ["mcp", "get", _] => match std::fs::read_to_string(config.join("mcp")) {
            Ok(entry) => print!("{entry}"),
            Err(_) => {
                eprintln!("No MCP server named \"stateengine\".");
                exit(1)
            }
        },
        ["mcp", "add", "--scope", "local", "stateengine", "--", command, entry @ ..] => {
            let entry = format!(
                "Scope: Local config\nType: stdio\nCommand: {command}\nArgs: {}\n",
                entry.join(" ")
            );
            std::fs::write(config.join("mcp"), entry).unwrap();
        }
        ["play", conversation, script] => {
            let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
            let start = stat.rsplit_once(')').unwrap().1.split_whitespace().nth(19).unwrap();
            let (pid, cwd) = (std::process::id(), std::env::current_dir().unwrap());
            std::fs::create_dir_all(config.join("sessions")).unwrap();
            let row = format!("{{\"pid\":{pid},\"sessionId\":\"{conversation}\",\"cwd\":{cwd:?},\"procStart\":\"{start}\"}}");
            std::fs::write(config.join("sessions").join(format!("{pid}.json")), row).unwrap();
            exit(Command::new("/bin/sh").args(["-c", script]).status().unwrap().code().unwrap_or(1))
        }
        _ => exit(91),
    }
}"#;

struct World {
    root: PathBuf,
    repo: PathBuf,
    transcript: PathBuf,
}
impl Drop for World {
    fn drop(&mut self) {
        // The hooks started a background host; it must not outlive the test.
        if let Err(error) = self.se(&["down"]) {
            eprintln!("cannot stop the test's own host: {error}");
        }
        if let Err(error) = fs::remove_dir_all(&self.root) {
            eprintln!("cannot remove the test's own folder: {error}");
        }
    }
}
impl World {
    fn new() -> Check<Self> {
        let name = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("se-window-{}-{name}", std::process::id()));
        let repo = root.join("repo");
        fs::create_dir_all(&repo)?;
        let folder = repo.display().to_string().replace(['/', '.'], "-");
        let transcripts = root.join("owner/claude/projects").join(folder);
        fs::create_dir_all(&transcripts)?;
        fs::write(root.join("claude.rs"), PROVIDER)?;
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let built = Command::new(rustc)
            .args(["--edition=2024", "-C", "debuginfo=0"])
            .arg(root.join("claude.rs"))
            .arg("-o")
            .arg(root.join("claude"))
            .output()?;
        assert!(built.status.success(), "the stand-in provider: {built:?}");
        let config = format!(
            "version = 1\n[providers.claude]\ncommand = {:?}\n",
            root.join("claude")
        );
        fs::write(root.join("config.toml"), config)?;
        Ok(Self {
            transcript: transcripts.join(format!("{CONVERSATION}.jsonl")),
            root,
            repo,
        })
    }
    fn command(&self, program: &Path) -> Command {
        let owner = self.root.join("owner");
        let mut command = Command::new(program);
        command.env_clear();
        let (codex, claude) = (owner.join(".codex"), owner.join("claude"));
        provider_home::isolate_at(&mut command, &self.root, &owner, &codex, &claude);
        command
            .env("XDG_CONFIG_HOME", owner.join("config"))
            .env("SE_CONFIG", self.root.join("config.toml"))
            .current_dir(&self.repo);
        command
    }
    fn se(&self, args: &[&str]) -> Check<Value> {
        let output = self
            .command(Path::new(env!("CARGO_BIN_EXE_se")))
            .args(["--json", "--home"])
            .arg(self.root.join("state"))
            .args(args)
            .output()?;
        if !output.status.success() {
            return Err(format!("{args:?}: {output:?}").into());
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    }
    fn write(&self, records: &[Value]) -> Check {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.transcript)?;
        for record in records {
            writeln!(file, "{record}")?;
        }
        Ok(())
    }
    /// One new window that runs hooks, then the shell lines `after` them, and
    /// dies without its end hook.
    fn open(&self, actions: &[&str], after: &str) -> Command {
        let payload = json!({"session_id":CONVERSATION, "transcript_path":self.transcript,
            "cwd":self.repo, "source":"resume"});
        let hooks = actions.iter().map(|action| {
            let (se, home) = (env!("CARGO_BIN_EXE_se"), self.root.join("state"));
            format!(
                "echo '{payload}' | '{se}' __se-claude-adopt '{}' {action}\n",
                home.display()
            )
        });
        let script = hooks.collect::<String>() + after;
        let mut window = self.command(&self.root.join("claude"));
        window
            .args(["play", CONVERSATION, &script])
            .stdin(Stdio::null());
        window
    }
    /// Run hooks in one new window until it dies. Returns what they printed and
    /// what they complained about.
    fn window(&self, actions: &[&str]) -> Check<(String, String)> {
        let output = self.open(actions, "").output()?;
        Ok((
            String::from_utf8(output.stdout)?,
            String::from_utf8(output.stderr)?,
        ))
    }
    fn adopt(&self) -> Check {
        self.se(&["init", "--adopt", "--provider", "claude", "--key", "adopt"])?;
        Ok(())
    }
}

fn said(kind: &str, id: &str, text: &str) -> Value {
    json!({"type":kind, "sessionId":CONVERSATION, "uuid":id, "message":{"role":kind, "content":text}})
}

#[test]
fn a_killed_window_reopens_and_hears_what_its_conversation_lost() -> Check {
    let _account = installation_claim_guard::acquire()?;
    let world = World::new()?;
    world.adopt()?;
    let settings: Value =
        serde_json::from_slice(&fs::read(world.root.join("owner/claude/settings.json"))?)?;
    let starts = settings["hooks"]["SessionStart"]
        .as_array()
        .ok_or("hooks")?;
    let recall = starts
        .iter()
        .find(|hook| hook["matcher"] == "compact|resume");
    let recall = &recall.ok_or("no recall hook")?["hooks"][0];
    assert_eq!(recall["args"][2], "recall");
    assert!(
        recall.get("async").is_none(),
        "Claude would ignore its text"
    );

    world.write(&[said("user", "u-1", "Fix the parser")])?;
    let (_, complaints) = world.window(&["start", "stop"])?;
    assert_eq!(complaints, "", "the first window");

    // The first window is gone and never said so.
    world.write(&[
        said("assistant", "a-1", "The parser is fixed"),
        json!({"type":"attachment", "uuid":"u-2", "sessionId":CONVERSATION, "attachment":{
            "type":"queued_command", "commandMode":"prompt", "origin":{"kind":"human"},
            "prompt":"Also cover empty input"}}),
        json!({"type":"system", "subtype":"compact_boundary", "sessionId":CONVERSATION,
            "uuid":"c-1", "content":"Conversation compacted"}),
        said("user", "s-1", &format!(
            "This session is being continued from a previous conversation that ran out of context.\n\n1. Primary Request and Intent:\n{}\n7. Pending Tasks:\n   - Cover empty input\n\nIf you need specific details from before compaction, read the transcript.",
            "   Long history.\n".repeat(400)
        )),
        said("assistant", "a-2", "Covering empty input now"),
    ])?;
    let (told, complaints) = world.window(&["start", "stop", "recall"])?;
    assert_eq!(complaints, "", "the second window was refused");
    assert_eq!(told, "", "nothing waits, so nothing is said");

    let agents = world.se(&["agent", "list"])?;
    let agents = agents.to_string();
    let at = agents.find("claude-").ok_or("the observed agent")?;
    let agent: String = agents[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    world.se(&["msg", "send", "--no-wake", &agent, "Release at noon"])?;
    let until = Instant::now() + Duration::from_secs(20);
    let (told, complaints) = world.window(&["recall"])?;
    assert_eq!(complaints, "", "the third window was refused");
    assert!(Instant::now() < until, "the agent was kept waiting");
    assert!(told.contains("Unread mail: 1."), "{told}");
    assert!(told.contains("Release at noon"), "{told}");

    // A new file with the same text, as a copy or a sync leaves it: the dead
    // window's own can no longer be read to its end.
    let copy = world.transcript.with_extension("copy");
    fs::copy(&world.transcript, &copy)?;
    fs::rename(&copy, &world.transcript)?;
    world.write(&[said("assistant", "a-3", "Empty input is covered")])?;
    let (_, complaints) = world.window(&["start", "stop"])?;
    assert_eq!(complaints, "", "the window after the copy was refused");

    // Each window read the transcript again, and nothing is told twice.
    let resumed = world.se(&["resume", "--preview", &agent])?;
    let turns = resumed["recent_turns"].as_array().ok_or("turns")?;
    let turns: Vec<_> = turns
        .iter()
        .filter_map(|turn| turn["preview"].as_str())
        .collect();
    assert_eq!(
        turns,
        [
            "Also cover empty input",
            "Covering empty input now",
            "Empty input is covered"
        ]
    );
    let summary = &resumed["provider_summary"];
    assert_eq!(
        summary["preview"],
        "7. Pending Tasks:\n   - Cover empty input"
    );
    assert_eq!(summary["complete"], false);
    Ok(())
}

/// Bug: a window whose transcript did not exist yet counted as observed. Its
/// recall then told the agent that its session could not be read, and the
/// window that did hold the conversation was forgotten and never ended.
#[test]
fn a_window_without_a_transcript_neither_recalls_nor_displaces_a_live_one() -> Check {
    let _account = installation_claim_guard::acquire()?;
    let world = World::new()?;
    world.adopt()?;
    let (told, complaints) = world.window(&["recall"])?;
    assert_eq!((&*told, &*complaints), ("", ""), "nothing is saved yet");

    world.write(&[said("user", "u-1", "Fix the parser")])?;
    let (ready, done) = (world.root.join("ready"), world.root.join("done"));
    // It gives up by itself, so a failed test leaves no window behind.
    let wait = format!(
        "touch '{}'\nn=0; while [ ! -e '{}' ] && [ $n -lt 600 ]; do sleep 0.05; n=$((n+1)); done\n",
        ready.display(),
        done.display()
    );
    let mut live = world.open(&["start", "stop"], &wait);
    let live = live.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let until = Instant::now() + Duration::from_secs(25);
    while !ready.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready.exists(), "the live window never got to work");
    let away = world.transcript.with_extension("away");
    fs::rename(&world.transcript, &away)?;
    let other = world.window(&["start", "recall"]);
    fs::rename(&away, &world.transcript)?;
    fs::write(&done, "")?;
    let live = live.wait_with_output()?;
    assert!(live.status.success() && live.stderr.is_empty(), "{live:?}");
    let (told, complaints) = other?;
    assert_eq!((&*told, &*complaints), ("", ""), "the window without one");

    // Only the live window held the conversation, and it is gone now.
    let (_, complaints) = world.window(&["start", "stop"])?;
    assert_eq!(complaints, "", "the window after both was refused");
    Ok(())
}

/// Bug: a window was remembered only once its first capture had succeeded. One
/// that died before that kept the conversation for good.
#[test]
fn a_window_that_died_in_its_first_capture_gives_the_conversation_back() -> Check {
    let _account = installation_claim_guard::acquire()?;
    let world = World::new()?;
    world.adopt()?;
    world.write(&[json!({"type":"user", "sessionId":CONVERSATION, "uuid":"u-0"})])?;
    let (_, complaints) = world.window(&["stop"])?;
    assert!(!complaints.is_empty(), "a broken record was accepted");

    fs::remove_file(&world.transcript)?;
    world.write(&[said("user", "u-1", "Fix the parser")])?;
    let (_, complaints) = world.window(&["start", "stop"])?;
    assert_eq!(complaints, "", "the next window was refused");
    Ok(())
}
