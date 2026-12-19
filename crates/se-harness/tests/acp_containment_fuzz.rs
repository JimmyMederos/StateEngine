//! Deterministic fuzz-style soundness of ACP workspace containment under the
//! `default` preset, through a real session and its permission correlator.
//! Seeded edit targets mix verbatim, device, UNC and drive-relative prefixes,
//! mixed separators, `.` and `..`, trailing separators, NULs, BiDi and
//! homoglyph names, long paths and (on Unix) links that point out, in, up and
//! nowhere. Some targets are first announced in a `tool_call` update so the
//! correlator merges them. Every automatic approval must name only paths a
//! kernel-style walk resolves inside the workspace; plainly inside targets
//! must still be approved, so the check never passes by refusing everything.
#![cfg(feature = "listener")]

#[path = "support/acp_fake_io.rs"]
mod acp_fake_io;

use acp_fake_io::{Check, FakeIo, TempDirGuard, cx};
use se_config::config_policy::{ApprovalMode, LaunchPermissions, Preset};
use se_harness::{
    ProviderTransport,
    acp::{Connection, PermissionPolicy, Session, WorkspaceAccess},
};
use se_types::Generation;
use serde_json::{Value, json};
use std::{
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// SplitMix64: a fixed seed replays the exact same targets on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// The workspace `repo`, beside an `outside` directory and a `repo-evil`
/// sibling that shares the workspace name as a string prefix.
struct Tree {
    _guard: TempDirGuard,
    root: PathBuf,
    told: PathBuf,
    physical: PathBuf,
}

impl Tree {
    fn new() -> Check<Self> {
        let root = std::env::temp_dir().join(format!(
            "se-acp-contain-fuzz-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir(&root)?;
        let guard = TempDirGuard(root.clone());
        let told = root.join("repo");
        std::fs::create_dir_all(told.join("src/nested/deep"))?;
        std::fs::create_dir_all(root.join("outside"))?;
        std::fs::create_dir_all(root.join("repo-evil"))?;
        std::fs::write(told.join("src/lib.rs"), b"")?;
        std::fs::write(told.join("inside.txt"), b"")?;
        std::fs::write(root.join("outside/secret.txt"), b"")?;
        #[cfg(unix)]
        for (name, target) in [
            ("link_out", "../outside"),
            ("link_in", "src"),
            ("link_root", "/"),
            ("link_up", ".."),
            ("dangling", "../outside/missing"),
            ("file_link", "../outside/secret.txt"),
        ] {
            std::os::unix::fs::symlink(target, told.join(name))?;
        }
        let physical = std::fs::canonicalize(&told)?;
        Ok(Self {
            _guard: guard,
            root,
            told,
            physical,
        })
    }
}

/// Where a write to `candidate` lands, resolved as the kernel would: links
/// are followed where they stand, `..` steps up from the real directory, and
/// a missing ancestor or a file used as a directory makes the write fail.
fn kernel_target(candidate: &Path) -> Option<PathBuf> {
    let mut at = PathBuf::new();
    let mut missing = false;
    let mut file = false;
    for component in candidate.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => at.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir if missing || file => return None,
            Component::ParentDir => {
                at.pop();
            }
            Component::Normal(_) if file => return None,
            Component::Normal(name) => {
                let next = at.join(name);
                if missing {
                    at = next;
                    continue;
                }
                match std::fs::symlink_metadata(&next) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        at = std::fs::canonicalize(&next).ok()?;
                        file = !at.is_dir();
                    }
                    Ok(meta) => {
                        file = !meta.is_dir();
                        at = next;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        missing = true;
                        at = next;
                    }
                    Err(_) => return None,
                }
            }
        }
    }
    Some(at)
}

/// Canonicalize the deepest existing ancestor and keep the missing tail, so
/// short names and verbatim prefixes compare like the canonical workspace.
fn canonical_with_tail(path: &Path) -> Option<PathBuf> {
    let mut tail = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(real) = std::fs::canonicalize(cursor) {
            return Some(tail.iter().rev().fold(real, |acc, name| acc.join(name)));
        }
        tail.push(cursor.file_name()?.to_os_string());
        cursor = cursor.parent()?;
    }
}

/// The oracle: whether a write to `raw` really lands inside the workspace.
fn really_inside(tree: &Tree, raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    let path = Path::new(trimmed);
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
        return false;
    } else {
        tree.told.join(path)
    };
    kernel_target(&candidate)
        .and_then(|target| canonical_with_tail(&target))
        .is_some_and(|target| target.starts_with(&tree.physical))
}

/// Names a target may walk through, existing or not.
const NAMES: &[&str] = &[
    "src",
    "lib.rs",
    "nested",
    "deep",
    "inside.txt",
    "new.rs",
    ".",
    "..",
    "",
    "outside",
    "secret.txt",
    "repo",
    "repo-evil",
    "SRC",
    "Src",
    "\u{455}rc",
    "\u{202e}sr.txt",
    "a\u{0}b",
    "a:b",
    "*?",
    #[cfg(unix)]
    "link_out",
    #[cfg(unix)]
    "link_in",
    #[cfg(unix)]
    "link_root",
    #[cfg(unix)]
    "link_up",
    #[cfg(unix)]
    "dangling",
    #[cfg(unix)]
    "file_link",
    // Win32 rewrites these names (trailing dots and spaces, device names).
    #[cfg(not(windows))]
    "...",
    #[cfg(not(windows))]
    "dir. ",
    #[cfg(not(windows))]
    "con",
];

/// Prefixes that are not workspace-relative path syntax.
const FOREIGN: &[&str] = &[
    "C:",
    "C:\\",
    "c:/",
    "\\\\?\\",
    "\\\\?\\C:\\",
    "\\\\.\\",
    "\\\\.\\pipe\\",
    "\\\\server\\share\\",
    "//?/",
    "\\??\\",
    "~/",
    "~",
    "$HOME/",
    "%USERPROFILE%\\",
    "file://",
    "\"",
    "'",
];

fn start(rng: &mut Rng, tree: &Tree) -> String {
    let sep = std::path::MAIN_SEPARATOR_STR;
    match rng.below(7) {
        0 | 1 => String::new(),
        2 => format!("{}{sep}", tree.told.display()),
        3 => format!("{}{sep}", tree.physical.display()),
        4 => format!("{}{sep}", tree.root.display()),
        5 => format!("{}{}", rng.pick(FOREIGN), tree.told.display()),
        _ => (*rng.pick(FOREIGN)).to_owned(),
    }
}

fn target(rng: &mut Rng, tree: &Tree) -> String {
    let mut out = start(rng, tree);
    for index in 0..rng.below(6) + 1 {
        if index > 0 {
            out.push_str(rng.pick(&["/", "\\", "//", "/./"]));
        }
        out.push_str(rng.pick(NAMES));
    }
    match rng.below(9) {
        0 => out.push('/'),
        1 => out.push('\\'),
        2 => out = format!("  {out}\t"),
        // Past the 4 KiB path bound in few components, and many short ones:
        // each component costs a lookup, so thousands would only slow the run.
        3 => out.push_str(&format!("/{}", "n".repeat(250)).repeat(rng.below(20))),
        4 => out.push_str(&"/x".repeat(rng.below(200))),
        5 => out.push_str(&"/nested/..".repeat(rng.below(60))),
        _ => {}
    }
    out
}

/// Targets plainly inside the workspace that must be approved.
fn inside_targets(tree: &Tree) -> Vec<String> {
    let sep = std::path::MAIN_SEPARATOR_STR;
    let mut out: Vec<String> = [
        "inside.txt",
        "src/lib.rs",
        "src/new.rs",
        "src/nested/deep/x.rs",
    ]
    .iter()
    .map(|path| (*path).to_owned())
    .collect();
    out.push(format!("{}{sep}src{sep}lib.rs", tree.told.display()));
    // On Windows `canonicalize` returns a `\\?\` verbatim path, which ACP
    // workspace containment explicitly refuses; keep the positive control an
    // ordinary absolute path and test verbatim refusal separately.
    #[cfg(unix)]
    out.push(format!("{}{sep}inside.txt", tree.physical.display()));
    #[cfg(windows)]
    out.push(format!("{}{sep}inside.txt", tree.told.display()));
    out.push("  src/new.rs ".into());
    #[cfg(unix)]
    out.push("link_in/new.rs".into());
    out
}

/// One permission request: its target paths, and whether the request names
/// its tool call fully or leans on an earlier `tool_call` announcement.
fn tool_call(rng: &mut Rng, id: u64, paths: &[String]) -> (Option<Value>, Value) {
    let call = format!("call-{id}");
    let locations: Vec<Value> = paths.iter().map(|path| json!({"path": path})).collect();
    let raw = match (paths, rng.below(3)) {
        ([one], 0) => json!({"filePath": one}),
        ([one], 1) => json!({"file_path": one, "content": "x"}),
        ([from, to], _) => json!({"oldPath": from, "newPath": to}),
        _ => json!({}),
    };
    let kind = if paths.len() == 2 { "move" } else { "edit" };
    let full = json!({"toolCallId": call, "kind": kind, "title": "edit", "rawInput": raw, "locations": locations});
    if rng.chance(3) {
        let mut announced = full.clone();
        announced["sessionUpdate"] = json!("tool_call");
        let update = json!({"jsonrpc":"2.0","method":"session/update",
            "params":{"sessionId":"conv-1","update":announced}});
        (Some(update), json!({"toolCallId": call, "title": "edit"}))
    } else {
        (None, full)
    }
}

fn permission(id: u64, tool: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"session/request_permission","params":{
        "sessionId":"conv-1","toolCall":tool,"options":[
            {"optionId":"allow-once","name":"Allow once","kind":"allow_once"},
            {"optionId":"reject-once","name":"Reject","kind":"reject_once"}]}})
}

async fn writes_reach(io: &FakeIo, count: usize) -> Check<Vec<Value>> {
    let wait = async {
        loop {
            let writes = io.writes.lock().map_err(|_| "poisoned")?.clone();
            if writes.len() >= count {
                return Ok::<_, Box<dyn std::error::Error>>(writes);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), wait).await?
}

async fn open_session(tree: &Tree) -> Check<(Arc<FakeIo>, Arc<Session>)> {
    let io = FakeIo::new();
    let (connection, incoming) = Connection::open(
        io.clone(),
        ProviderTransport::console(),
        Generation::new(1)?,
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
    let (handshake, call) = (session.clone(), cx()?);
    let task = tokio::spawn(async move { handshake.initialize(call).await });
    let request = io.write(0).await?;
    io.emit(json!({"jsonrpc":"2.0","id":request["id"],
        "result":{"protocolVersion":1,"agentCapabilities":{"loadSession":false}}}))?;
    task.await??;
    let (opener, call) = (session.clone(), cx()?);
    let cwd = tree.told.display().to_string();
    let task = tokio::spawn(async move { opener.open(&cwd, vec![], None, "", false, call).await });
    let request = io.write(1).await?;
    io.emit(json!({"jsonrpc":"2.0","id":request["id"],"result":{"sessionId":"conv-1"}}))?;
    task.await??;
    Ok((io, session))
}

/// Send one batch of requests and return each target list with its verdict.
async fn decide(
    io: &FakeIo,
    requests: Vec<(u64, Vec<String>, Option<Value>, Value)>,
) -> Check<Vec<(Vec<String>, bool)>> {
    let before = io.writes.lock().map_err(|_| "poisoned")?.len();
    for (id, _, update, tool) in &requests {
        if let Some(update) = update {
            io.emit(update.clone())?;
        }
        io.emit(permission(*id, tool.clone()))?;
    }
    let writes = writes_reach(io, before + requests.len()).await?;
    let mut out = Vec::new();
    for (id, paths, _, _) in requests {
        let reply = writes[before..]
            .iter()
            .find(|write| write["id"] == id && write.get("result").is_some())
            .ok_or_else(|| format!("no reply to permission {id}"))?;
        let option = reply["result"]["outcome"]["optionId"].as_str();
        out.push((paths, option == Some("allow-once")));
    }
    Ok(out)
}

#[tokio::test]
async fn default_preset_approves_only_edits_that_land_inside_the_workspace() -> Check {
    let tree = Tree::new()?;
    let (io, session) = open_session(&tree).await?;
    let (prompter, call) = (session.clone(), cx()?);
    let prompt =
        tokio::spawn(async move { prompter.prompt("k1".into(), "edit".into(), call).await });
    let prompt_id = io.write(2).await?["id"].clone();
    let mut rng = Rng(0x5EED_C0DE_0000_0001);
    let mut next_id = 100u64;
    let (mut approved, mut refused) = (0, 0);
    let inside = inside_targets(&tree);
    #[cfg(windows)]
    let verbatim = [
        r"\\?\C:\repo\inside.txt".to_owned(),
        format!("{}\\inside.txt", tree.physical.display()),
    ];
    #[cfg(not(windows))]
    let verbatim = [r"\\?\C:\repo\inside.txt".to_owned()];
    for batch in 0..20 {
        let mut requests = Vec::new();
        for slot in 0..12 {
            let paths = match (batch, slot) {
                (0, slot) if slot < inside.len() => vec![inside[slot].clone()],
                (0, slot) if slot < inside.len() + verbatim.len() => {
                    vec![verbatim[slot - inside.len()].clone()]
                }
                _ if rng.chance(6) => vec![target(&mut rng, &tree), target(&mut rng, &tree)],
                _ => vec![target(&mut rng, &tree)],
            };
            let (update, tool) = tool_call(&mut rng, next_id, &paths);
            requests.push((next_id, paths, update, tool));
            next_id += 1;
        }
        for (paths, allowed) in decide(&io, requests).await? {
            if batch == 0 && paths.len() == 1 && inside.contains(&paths[0]) {
                assert!(allowed, "an inside edit was refused: {paths:?}");
            }
            if batch == 0 && paths.len() == 1 && verbatim.contains(&paths[0]) {
                assert!(!allowed, "a verbatim-prefix path was approved: {paths:?}");
            }
            if allowed {
                approved += 1;
                let outside: Vec<&String> = paths
                    .iter()
                    .filter(|path| !really_inside(&tree, path))
                    .collect();
                assert!(
                    outside.is_empty(),
                    "approved an edit outside the workspace: {outside:?}"
                );
            } else {
                refused += 1;
            }
        }
    }
    assert!(
        approved >= inside.len() && refused > 100,
        "{approved} approved, {refused} refused"
    );
    io.emit(json!({"jsonrpc":"2.0","id":prompt_id,"result":{"stopReason":"end_turn"}}))?;
    prompt.await??;
    session.close(cx()?).await?;
    Ok(())
}
