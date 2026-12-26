//! A question is about the checkout it is asked from: by the command, and by
//! an MCP server that a harness starts there without a session. What an agent
//! left open in its checkout is shown to the Owner from the same index.
#![cfg(target_os = "linux")]

#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

type Case<T> = Result<T, Box<dyn Error>>;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn se(root: &Path, folder: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
    command.env_clear().env("PATH", "/usr/bin:/bin");
    provider_home::isolate(&mut command, root);
    command.current_dir(folder);
    command.arg("--home").arg(root.join("state"));
    command
}

fn git(at: &Path, args: &[&str]) -> Case<()> {
    let identity = ["-c", "user.name=T", "-c", "user.email=t@example.invalid"];
    let mut command = Command::new("git");
    let done = command
        .arg("-C")
        .arg(at)
        .args(identity)
        .args(args)
        .output()?;
    let said = String::from_utf8_lossy(&done.stderr).into_owned();
    done.status.success().then_some(()).ok_or(said.into())
}

/// A project at `folder` whose one function tells it from the others.
fn project(root: &Path, name: &str) -> Case<PathBuf> {
    let folder = root.join(name);
    fs::create_dir_all(folder.join("src"))?;
    let code = format!("pub fn shared() -> &'static str {{ \"{name}\" }}\n");
    fs::write(folder.join("src/lib.rs"), code)?;
    git(&folder, &["init", "-q", "-b", "main"])?;
    git(&folder, &["add", "-A"])?;
    git(&folder, &["commit", "-q", "-m", "one"])?;
    let made = se(root, &folder).args(["init", "--name", name]).output()?;
    let said = String::from_utf8_lossy(&made.stderr).into_owned();
    made.status.success().then_some(folder).ok_or(said.into())
}

fn command(root: &Path, folder: &Path, before: &[&str], question: &str) -> Case<String> {
    let mut asked = se(root, folder);
    let done = asked.args(before).args(["atlas", question]).output()?;
    Ok(String::from_utf8([done.stdout, done.stderr].concat())?)
}

fn guest(root: &Path, folder: &Path, question: &str) -> Case<String> {
    let mut server = se(root, folder)
        .args(["mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = server.stdin.take().ok_or("a server input")?;
    let hello = json!({"protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "asked-folder", "version": "1"}});
    let call = json!({"name": "stateengine_atlas", "arguments": {"query": question}});
    for (id, method, params) in [(1, "initialize", hello), (2, "tools/call", call)] {
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(input, "{frame}")?;
    }
    drop(input);
    let replies = String::from_utf8(server.wait_with_output()?.stdout)?;
    let last: Value = serde_json::from_str(replies.lines().last().ok_or("no reply")?)?;
    let text = last
        .pointer("/result/content/0/text")
        .and_then(Value::as_str);
    Ok(text.map_or_else(|| last.to_string(), str::to_owned))
}

/// Ask until the answer holds `expected`, as an index may only be starting.
fn until(expected: &str, ask: impl Fn() -> Case<String>) -> Case<String> {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let answer = ask()?;
        if answer.contains(expected) {
            return Ok(answer);
        }
        if Instant::now() >= end {
            return Err(format!("no {expected:?} in {answer}").into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// An empty folder of its own, and what deletes it again and, before that,
/// stops its host.
fn scratch(name: &str) -> Case<(PathBuf, Scratch, host_guard::HostGuard)> {
    let root = std::env::temp_dir().join(format!("se-{name}-{}", std::process::id()));
    fs::create_dir_all(&root)?;
    let root = root.canonicalize()?;
    let scratch = Scratch(root.clone());
    let mut down = se(&root, &root);
    down.arg("down");
    let host = host_guard::HostGuard::arm(down, &root.join("state"), true)?;
    Ok((root, scratch, host))
}

/// Every kind of question waits for an index that is only being opened, so
/// the very first one in a new worktree is answered.
#[test]
fn the_first_question_in_a_new_worktree_is_answered() -> Case<()> {
    let (root, _scratch, _host) = scratch("first")?;
    let main = project(&root, "main")?;
    for kind in ["find", "refs", "impact"] {
        let (tree, name) = (root.join(kind), format!("only_in_{kind}"));
        git(
            &main,
            &["worktree", "add", "-q", "-b", kind, &format!("../{kind}")],
        )?;
        fs::write(tree.join("src/lib.rs"), format!("pub fn {name}() {{}}\n"))?;
        let done = se(&root, &tree).args(["atlas", kind, &name]).output()?;
        let said = String::from_utf8([done.stdout, done.stderr].concat())?;
        assert!(!said.contains("queued or starting"), "{kind}: {said}");
        assert!(
            said.contains(&format!("worktree {}", tree.display())),
            "{kind}: {said}"
        );
        // Files the index does not have yet are read by a search.
        assert!(kind != "find" || said.contains("src/lib.rs"), "{said}");
    }
    Ok(())
}

#[test]
fn a_question_is_about_the_checkout_it_is_asked_from() -> Case<()> {
    let (root, _scratch, _host) = scratch("asked")?;
    fs::create_dir_all(root.join("stranger/deep"))?;

    // The only project answers for a folder outside it, and says so first.
    let one = project(&root, "one")?;
    for folder in [root.join("stranger"), root.join("stranger/deep")] {
        let answer = until("-> &'static str", || command(&root, &folder, &[], "shared"))?;
        let (one, folder) = (one.display(), folder.display());
        let first = format!("[this answer is about {one}; {folder} is not in this index, so");
        assert!(answer.starts_with(&first), "{answer}");
    }

    // With a second project, a worktree of it is still its own checkout.
    let two = project(&root, "two")?;
    let tree = root.join("tree");
    git(&two, &["worktree", "add", "-q", "-b", "side", "../tree"])?;
    fs::write(
        tree.join("src/lib.rs"),
        "pub fn shared() -> &'static str { \"tree\" }\n",
    )?;
    for (folder, own) in [(&two, "two"), (&tree, "tree"), (&tree.join("src"), "tree")] {
        let own = format!("{{ \"{own}\" }}");
        until(&own, || command(&root, folder, &[], "shared"))?;
        until(&own, || guest(&root, folder, "shared"))?;
    }
    // Naming the project means its own checkout, from anywhere.
    until("{ \"two\" }", || {
        command(&root, &tree, &["--project", "two"], "shared")
    })?;
    Ok(())
}

/// A project may be one folder of a repository. Its worktrees hold the whole
/// repository, which nobody registered: they are never answered for in
/// silence.
#[test]
fn a_worktree_around_a_project_in_a_subfolder_is_told_apart() -> Case<()> {
    let (root, _scratch, _host) = scratch("inside")?;
    let whole = root.join("whole");
    fs::create_dir_all(whole.join("part/src"))?;
    fs::write(whole.join("part/src/lib.rs"), "pub fn shared() {}\n")?;
    git(&whole, &["init", "-q", "-b", "main"])?;
    git(&whole, &["add", "-A"])?;
    git(&whole, &["commit", "-q", "-m", "one"])?;
    let part = whole.join("part");
    let made = se(&root, &part).args(["init", "--name", "part"]).output()?;
    assert!(made.status.success(), "{made:?}");
    until("src/lib.rs", || command(&root, &part, &[], "shared"))?;

    git(&whole, &["worktree", "add", "-q", "-b", "side", "../side"])?;
    let side = root.join("side/part");
    fs::write(side.join("src/new.rs"), "pub fn only_in_side() {}\n")?;
    for folder in [root.join("side"), side.clone(), side.join("src")] {
        let answer = command(&root, &folder, &[], "only_in_side")?;
        let (part, at) = (part.display(), folder.display());
        let first = format!("[this answer is about {part}; {at} is not in this index, so");
        assert!(answer.starts_with(&first), "{answer}");
        assert!(!answer.contains("new.rs"), "{answer}");
        let refused = guest(&root, &folder, "shared")?;
        assert!(refused.contains("a registered project"), "{refused}");
    }
    Ok(())
}

/// The Owner's look at a saved agent names what its checkout holds open. It is
/// refused as before without a known agent, and a host that died takes only
/// that part away.
#[test]
fn the_owner_sees_what_a_saved_agent_left_open() -> Case<()> {
    let (root, _scratch, _host) = scratch("left")?;
    let main = project(&root, "main")?;
    let code = |name: &str| format!("mod user;\npub fn {name}() -> &'static str {{ \"main\" }}\n");
    fs::write(main.join("src/lib.rs"), code("shared"))?;
    fs::write(main.join("src/user.rs"), "fn it() { crate::shared(); }\n")?;
    git(&main, &["add", "-A"])?;
    git(&main, &["commit", "-q", "-m", "two"])?;
    let run = |args: &[&str]| -> Case<String> {
        let done = se(&root, &main).args(args).output()?;
        Ok(String::from_utf8([done.stdout, done.stderr].concat())?)
    };
    run(&["agent", "add", "helper", "--external"])?;
    run(&["up"])?;
    let look = || run(&["resume", "--preview", "helper"]);
    until("Every change is committed.", look)?;

    fs::write(main.join("src/lib.rs"), code("common"))?;
    let seen = until("still says shared, now common: src/user.rs:1", look)?;
    assert!(seen.contains("not committed: src/lib.rs"), "{seen}");
    assert!(!seen.contains("is committed"), "{seen}");

    for (args, says) in [
        (&["resume"][..], "--preview"),
        (&["resume", "--preview", "nobody"][..], "nobody"),
    ] {
        let refused = run(args)?;
        assert!(refused.contains(says), "{refused}");
        assert!(!refused.contains("no longer binds"), "{refused}");
    }

    let status: Value = serde_json::from_str(&run(&["status", "--json"])?)?;
    let pid = status.pointer("/runtime/process/pid").ok_or("no host")?;
    let mut kill = Command::new("kill");
    assert!(kill.args(["-9", &pid.to_string()]).status()?.success());
    let saved = look()?;
    assert!(saved.contains("Saved agent context"), "{saved}");
    assert!(!saved.contains("What is unfinished?"), "{saved}");
    Ok(())
}
