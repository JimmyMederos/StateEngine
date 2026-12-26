//! Bounded, non-interactive CLI Git fallback for `changed_paths` when libgit2
//! refuses due to `GIT_CONFIG*`, sparse checkout, or unsupported extensions.
use crate::ChangedPaths;
use se_proc::{ContainedChild, ContainedChildSpec};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsString,
    io::Read,
    path::Path,
    sync::mpsc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const STDOUT_BOUND: usize = 4 * 1024 * 1024;
const STDERR_BOUND: usize = 4096;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const CLEANUP_BUDGET: Duration = Duration::from_millis(500);
const READER_GRACE: Duration = Duration::from_millis(250);

type ReadResult = std::io::Result<(Vec<u8>, bool)>;

pub(crate) fn changed_paths(
    root: &Path,
    base: &str,
    max: usize,
    deadline: Instant,
) -> Result<Option<ChangedPaths>, String> {
    if base.is_empty() || base.starts_with('-') || base.chars().any(char::is_control) {
        return Err(format!("invalid Git revision {base:?}"));
    }
    let Some(diff_bytes) = run_git(
        root,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--relative",
            "--no-ext-diff",
            "--ignore-submodules=all",
            base,
            "--",
        ],
        deadline,
    )?
    else {
        return Ok(None);
    };
    let mut found = ChangedPaths {
        paths: Vec::new(),
        more: false,
        hunks: crate::Hunks::new(),
        deleted: BTreeMap::new(),
        added: BTreeSet::new(),
    };
    let mut seen = HashSet::new();
    collect_nul_paths(&diff_bytes, max, &mut found, &mut seen);
    // Untracked files are listed after these and have no base to compare.
    for path in found.paths.iter().take(super::hunks::MAX_FILES) {
        if let Some(hunks) = file_hunks(root, base, path, deadline) {
            found.hunks.insert(path.clone(), hunks);
        } else if is_absent(&root.join(path))
            && let Some(text) = base_text(root, base, path, deadline)
        {
            found.deleted.insert(path.clone(), text);
        }
    }
    if found.more {
        return Ok(Some(found));
    }
    let Some(untracked_bytes) = run_git(
        root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
        deadline,
    )?
    else {
        return Ok(None);
    };
    let tracked = found.paths.len();
    collect_nul_paths(&untracked_bytes, max, &mut found, &mut seen);
    found.added = found.paths.iter().skip(tracked).cloned().collect();
    Ok(Some(found))
}

/// The changed lines of one modified text file. Any failure, the deadline
/// included, leaves the file changed as a whole, which only widens the answer.
fn file_hunks(root: &Path, base: &str, path: &str, deadline: Instant) -> Option<crate::FileHunks> {
    let read = |args: &[&str]| run_git(root, args, deadline).ok().flatten();
    let diff = read(&[
        "--literal-pathspecs",
        "diff",
        "-U0",
        "--inter-hunk-context=0",
        "--diff-filter=M",
        "--no-color",
        "--no-renames",
        "--relative",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=all",
        base,
        "--",
        path,
    ])?;
    let runs = super::hunks::parse_unified(&diff)?;
    runs.over(base_text(root, base, path, deadline)?)
}

/// One file's text at `base`, when it is of bounded size.
fn base_text(root: &Path, base: &str, path: &str, deadline: Instant) -> Option<Vec<u8>> {
    let blob = format!("{base}:./{path}");
    let text = run_git(root, &["cat-file", "blob", &blob], deadline);
    text.ok()
        .flatten()
        .filter(|text| text.len() <= super::hunks::MAX_BYTES)
}

/// Whether nothing stands at `path`; a name that cannot be checked may exist.
fn is_absent(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn collect_nul_paths(
    bytes: &[u8],
    max: usize,
    found: &mut ChangedPaths,
    seen: &mut HashSet<String>,
) {
    for entry in bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(entry) else {
            found.more = true;
            continue;
        };
        #[cfg(windows)]
        let path = text.replace('\\', "/");
        #[cfg(not(windows))]
        let path = text.to_owned();
        if seen.contains(&path) {
            continue;
        }
        if found.paths.len() == max {
            found.more = true;
            break;
        }
        seen.insert(path.clone());
        found.paths.push(path);
    }
}

fn git_env() -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| {
            name.as_encoded_bytes()
                .get(..b"GIT_CONFIG".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"GIT_CONFIG"))
        })
        .collect();
    for (k, v) in [
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_ASKPASS", ""),
        ("SSH_ASKPASS", ""),
        ("GCM_INTERACTIVE", "false"),
    ] {
        env.push((OsString::from(k), OsString::from(v)));
    }
    env
}

fn run_git(root: &Path, args: &[&str], deadline: Instant) -> Result<Option<Vec<u8>>, String> {
    let mut full_args: Vec<OsString> = [
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.askPass=",
        "-c",
        "credential.interactive=false",
        "-c",
        "core.quotepath=false",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    full_args.extend(args.iter().map(OsString::from));
    let spec = ContainedChildSpec {
        command: OsString::from("git"),
        args: full_args,
        cwd: root.to_path_buf(),
        env: git_env(),
    };
    run_contained(spec, deadline)
}

pub(crate) fn run_contained(
    spec: ContainedChildSpec,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, String> {
    if Instant::now() >= deadline {
        return Ok(None);
    }
    let (mut child, stdout, stderr) =
        ContainedChild::spawn(spec).map_err(|error| format!("could not start Git: {error}"))?;
    let out_reader =
        match PipeReader::spawn("git-diff-stdout", "Git stdout reader", stdout, STDOUT_BOUND) {
            Ok(reader) => reader,
            Err(spawn_err) => {
                drop(stderr);
                let cleanup = terminate_child(&mut child);
                return Err(append_cleanup(spawn_err, cleanup));
            }
        };
    let err_reader =
        match PipeReader::spawn("git-diff-stderr", "Git stderr reader", stderr, STDERR_BOUND) {
            Ok(reader) => reader,
            Err(spawn_err) => {
                let cleanup = terminate_and_drain(&mut child, [Some(out_reader), None]);
                return Err(append_cleanup(spawn_err, cleanup));
            }
        };
    let exit = loop {
        match child.try_wait() {
            Ok(Some(exit)) => break exit,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_and_drain(&mut child, [Some(out_reader), Some(err_reader)])?;
                    return Ok(None);
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(error) => {
                let cleanup = terminate_and_drain(&mut child, [Some(out_reader), Some(err_reader)]);
                return Err(append_cleanup(
                    format!("could not wait for Git: {error}"),
                    cleanup,
                ));
            }
        }
    };
    let out_res = match out_reader.recv_until(deadline) {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            let cleanup = terminate_and_drain(&mut child, [None, Some(err_reader)]);
            return Err(append_cleanup(err, cleanup));
        }
        Err(out_reader) => {
            terminate_and_drain(&mut child, [Some(out_reader), Some(err_reader)])?;
            return Ok(None);
        }
    };
    let err_res = match err_reader.recv_until(deadline) {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            let cleanup = terminate_child(&mut child);
            return Err(append_cleanup(err, cleanup));
        }
        Err(err_reader) => {
            terminate_and_drain(&mut child, [None, Some(err_reader)])?;
            return Ok(None);
        }
    };
    terminate_child(&mut child)?;
    let (out_bytes, out_truncated) =
        out_res.map_err(|error| format!("could not read Git stdout: {error}"))?;
    let (err_bytes, _) = err_res.map_err(|error| format!("could not read Git stderr: {error}"))?;
    if exit.exit_code != Some(0) {
        let msg = String::from_utf8_lossy(&err_bytes).trim().to_owned();
        let detail = if !msg.is_empty() {
            msg
        } else if let Some(sig) = exit.signal {
            format!("Git terminated by signal {sig}")
        } else if let Some(code) = exit.exit_code {
            format!("Git exited with code {code}")
        } else {
            "Git exited without status".to_owned()
        };
        return Err(detail);
    }
    if out_truncated {
        return Err("Git diff output exceeded its byte bound".into());
    }
    Ok(Some(out_bytes))
}

struct PipeReader {
    label: &'static str,
    handle: JoinHandle<()>,
    rx: mpsc::Receiver<ReadResult>,
}

impl PipeReader {
    fn spawn(
        name: &str,
        label: &'static str,
        pipe: std::fs::File,
        bound: usize,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::sync_channel::<ReadResult>(1);
        let handle = thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let res = read_bounded(pipe, bound);
                let _ = tx.send(res);
            })
            .map_err(|error| format!("could not spawn {name} thread: {error}"))?;
        Ok(Self { label, handle, rx })
    }

    fn recv_until(self, deadline: Instant) -> Result<Result<ReadResult, String>, Self> {
        let wait = deadline.saturating_duration_since(Instant::now());
        match self.rx.recv_timeout(wait) {
            Ok(res) => match join_checked(self.handle, self.label) {
                Ok(()) => Ok(Ok(res)),
                Err(err) => Ok(Err(err)),
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let err = match join_checked(self.handle, self.label) {
                    Ok(()) => format!("{} exited without a result", self.label),
                    Err(panic_err) => panic_err,
                };
                Ok(Err(err))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Err(self),
        }
    }

    fn finish_by(self, until: Instant) -> Result<(), String> {
        let wait = until.saturating_duration_since(Instant::now());
        match self.rx.recv_timeout(wait) {
            Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                join_checked(self.handle, self.label)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => Err(format!(
                "{} did not finish within cleanup grace (a detached descendant may still hold the pipe)",
                self.label
            )),
        }
    }
}

fn terminate_child(child: &mut ContainedChild) -> Result<(), String> {
    let res = child
        .terminate_and_reap_until(Instant::now() + CLEANUP_BUDGET)
        .map_err(|error| format!("Git process-tree cleanup failed: {error}"));
    child.disarm_drop_drain();
    res
}

fn terminate_and_drain(
    child: &mut ContainedChild,
    readers: [Option<PipeReader>; 2],
) -> Result<(), String> {
    terminate_child(child)?;
    let grace_deadline = Instant::now() + READER_GRACE;
    let mut errors = Vec::new();
    for reader in readers.into_iter().flatten() {
        if let Err(err) = reader.finish_by(grace_deadline) {
            errors.push(err);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn join_checked(handle: JoinHandle<()>, label: &str) -> Result<(), String> {
    handle
        .join()
        .map_err(|_| format!("{label} thread panicked"))
}

fn append_cleanup(primary: String, cleanup: Result<(), String>) -> String {
    match cleanup {
        Ok(()) => primary,
        Err(cleanup_err) => format!("{primary}; {cleanup_err}"),
    }
}

fn read_bounded(mut reader: impl Read, bound: usize) -> ReadResult {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let room = bound.saturating_sub(buf.len());
        if room > 0 {
            buf.extend_from_slice(&chunk[..n.min(room)]);
        }
        if n > room {
            truncated = true;
        }
    }
    Ok((buf, truncated))
}
