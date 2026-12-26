//! Recent history and changed lines, read from real Git repositories.
use se_repository::{
    ChangedPaths, FileHunks, History, HistoryLimits, changed_paths, recent_history,
};
use std::{
    collections::HashSet,
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn Error>>;

const LIMITS: HistoryLimits = HistoryLimits {
    commits: 50,
    files_per_commit: 40,
};

struct Repo(PathBuf);

impl Repo {
    fn empty(label: &str) -> Result<Self, Box<dyn Error>> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "se-repository-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn new(label: &str) -> Result<Self, Box<dyn Error>> {
        let repo = Self::empty(label)?;
        repo.git(&["init", "-q", "-b", "main"])?;
        Ok(repo)
    }

    fn git(&self, args: &[&str]) -> Check {
        let done = Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
            .args(args)
            .current_dir(&self.0)
            .output()?;
        if done.status.success() {
            return Ok(());
        }
        Err(format!("git {args:?}: {}", String::from_utf8_lossy(&done.stderr)).into())
    }

    fn write(&self, path: &str, text: &str) -> Check {
        let path = self.0.join(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(fs::write(path, text)?)
    }

    fn commit(&self, files: &[&str], text: &str) -> Check {
        for file in files {
            self.write(file, text)?;
        }
        self.git(&["add", "-A"])?;
        self.git(&["commit", "-q", "-m", "change"])
    }

    fn history(&self, known: &HashSet<Vec<u8>>) -> Result<Option<History>, String> {
        recent_history(&self.0, LIMITS, known, soon())
    }

    fn changed(&self) -> Result<ChangedPaths, Box<dyn Error>> {
        Ok(changed_paths(&self.0, "HEAD", 64, soon())?.ok_or("the diff read timed out")?)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn files(history: &History) -> Vec<Vec<&str>> {
    let commits = history.read.iter();
    commits
        .map(|commit| {
            let mut files: Vec<&str> = commit.files.iter().map(String::as_str).collect();
            files.sort_unstable();
            files
        })
        .collect()
}

#[test]
fn history_lists_first_parent_commits_newest_first_without_merges_or_bulk_changes() -> Check {
    let repo = Repo::new("history")?;
    repo.commit(&["a.rs", "dir/b.rs"], "1")?;
    repo.commit(&["a.rs"], "2")?;
    repo.git(&["checkout", "-q", "-b", "side"])?;
    repo.commit(&["side.rs"], "1")?;
    repo.git(&["checkout", "-q", "main"])?;
    repo.git(&["merge", "-q", "--no-ff", "-m", "merge", "side"])?;
    let bulk: Vec<String> = (0..=LIMITS.files_per_commit)
        .map(|n| format!("bulk/{n}.rs"))
        .collect();
    repo.commit(&bulk.iter().map(String::as_str).collect::<Vec<_>>(), "1")?;
    repo.git(&["rm", "-q", "dir/b.rs"])?;
    repo.commit(&["a.rs"], "3")?;

    let found = repo.history(&HashSet::new())?.ok_or("no history")?;
    assert_eq!(
        found.window.len(),
        5,
        "the side branch's commit is not a first parent"
    );
    let none: Vec<&str> = Vec::new();
    assert_eq!(
        files(&found),
        [
            vec!["a.rs", "dir/b.rs"],
            none.clone(),
            none,
            vec!["a.rs"],
            vec!["a.rs", "dir/b.rs"]
        ]
    );
    assert!(!found.window_cut && !found.unread && found.unreadable == 0);

    // Only what the caller lacks is read again, and a project below the top
    // of its repository sees its own paths alone.
    let known: HashSet<Vec<u8>> = found.window.iter().skip(1).cloned().collect();
    let again = repo.history(&known)?.ok_or("no history")?;
    assert_eq!((again.window.len(), again.read.len()), (5, 1));
    let below = recent_history(&repo.0.join("bulk"), LIMITS, &HashSet::new(), soon())?;
    assert!(files(&below.ok_or("no history")?).iter().all(Vec::is_empty));
    Ok(())
}

#[test]
fn a_folder_without_commits_has_no_history_and_a_shallow_end_is_no_change() -> Check {
    let plain = Repo::empty("plain")?;
    assert_eq!(plain.history(&HashSet::new())?, None);
    let unborn = Repo::new("unborn")?;
    assert_eq!(unborn.history(&HashSet::new())?, None);

    let full = Repo::new("full")?;
    for text in ["1", "2", "3"] {
        full.commit(&["a.rs", "b.rs"], text)?;
    }
    let shallow = Repo::empty("shallow")?;
    let url = format!("file://{}", full.0.display().to_string().replace('\\', "/"));
    shallow.git(&["clone", "-q", "--depth", "2", &url, "."])?;
    let found = shallow.history(&HashSet::new())?.ok_or("no history")?;
    assert_eq!(files(&found), [vec!["a.rs", "b.rs"], Vec::new()]);
    Ok(())
}

#[test]
fn a_deadline_already_past_still_makes_progress_and_says_it_stopped() -> Check {
    let repo = Repo::new("deadline")?;
    for text in ["1", "2", "3"] {
        repo.commit(&["a.rs"], text)?;
    }
    let past = Instant::now();
    let found = recent_history(&repo.0, LIMITS, &HashSet::new(), past)?.ok_or("no history")?;
    assert!(found.window_cut, "{found:?}");
    assert_eq!((found.window.len(), found.read.len()), (1, 1));
    Ok(())
}

fn hunks<'a>(found: &'a ChangedPaths, path: &str) -> Result<&'a FileHunks, String> {
    let missing = || format!("no lines for {path}: {found:?}");
    found.hunks.get(path).ok_or_else(missing)
}

/// The library reader and its command-line fallback agree on every line.
#[test]
fn both_readers_report_the_same_changed_lines() -> Check {
    let repo = Repo::new("hunks")?;
    let base = "one\ntwo\nthree\nfour\nfive\nsix\n";
    for path in ["edited.rs", "dir/ [odd] name.rs", "gone.rs"] {
        repo.write(path, base)?;
    }
    repo.write("blob.bin", "\0binary")?;
    repo.git(&["add", "-A"])?;
    repo.git(&["commit", "-q", "-m", "base"])?;
    repo.write("edited.rs", "one\nTWO\nthree\nfour\nadded\nfive\n")?;
    repo.write("dir/ [odd] name.rs", "two\nthree\nfour\nfive\nsix\n")?;
    repo.write("blob.bin", "\0changed")?;
    repo.write("new.rs", "new\n")?;
    fs::remove_file(repo.0.join("gone.rs"))?;

    let library = repo.changed()?;
    // The library declines a sparse checkout, so this takes the other reader.
    repo.git(&["config", "core.sparseCheckout", "true"])?;
    let command_line = repo.changed()?;
    for found in [&library, &command_line] {
        let edited = hunks(found, "edited.rs")?;
        assert_eq!(edited.added, [(2, 2), (5, 5)]);
        assert_eq!(edited.removed, [(2, 2), (6, 6)]);
        assert_eq!(edited.base, base.as_bytes());
        let odd = hunks(found, "dir/ [odd] name.rs")?;
        assert_eq!(
            (odd.added.len(), odd.removed.as_slice()),
            (0, [(1, 1)].as_slice())
        );
        for whole in ["new.rs", "gone.rs", "blob.bin"] {
            assert!(found.paths.iter().any(|path| path == whole), "{found:?}");
            assert!(!found.hunks.contains_key(whole), "{whole} has no lines");
        }
        // What a deleted file held is still known, and what is new is named.
        let deleted: Vec<_> = found.deleted.iter().collect();
        assert_eq!(
            deleted,
            [(&"gone.rs".to_owned(), &base.as_bytes().to_vec())]
        );
        assert!(found.added.iter().eq(["new.rs"]), "{found:?}");
    }
    assert_eq!(library.hunks, command_line.hunks);
    Ok(())
}

#[test]
fn changed_lines_are_relative_to_a_root_below_the_top() -> Check {
    let repo = Repo::new("below")?;
    repo.commit(&["sub/a.rs", "other.rs"], "one\n")?;
    repo.write("sub/a.rs", "two\n")?;
    repo.write("other.rs", "two\n")?;
    let read = |root: &Path| changed_paths(root, "HEAD", 64, soon());
    let found = read(&repo.0.join("sub"))?.ok_or("the diff read timed out")?;
    assert_eq!(found.paths, ["a.rs"]);
    assert_eq!(hunks(&found, "a.rs")?.added, [(1, 1)]);
    repo.git(&["config", "core.sparseCheckout", "true"])?;
    let found = read(&repo.0.join("sub"))?.ok_or("the diff read timed out")?;
    assert_eq!(hunks(&found, "a.rs")?.base, b"one\n");
    Ok(())
}

#[test]
fn an_index_equal_to_the_base_is_not_mistaken_for_a_staged_one() -> Check {
    let repo = Repo::new("staged")?;
    repo.commit(
        &["kept.txt", "edited.txt", "gone.txt", "staged.txt"],
        "one\n",
    )?;
    repo.commit(&["edited.txt"], "one\ntwo\n")?;
    let changed = |base: &str| -> Result<ChangedPaths, Box<dyn Error>> {
        Ok(changed_paths(&repo.0, base, 64, soon())?.ok_or("the diff ran out of time")?)
    };
    assert_eq!(changed("HEAD")?.paths, Vec::<String>::new());
    // Against another revision the same index does differ.
    assert_eq!(changed("HEAD~1")?.paths, ["edited.txt"]);
    // The index is still the base's tree; only the working tree differs.
    repo.write("edited.txt", "one\n2\n")?;
    fs::remove_file(repo.0.join("gone.txt"))?;
    repo.write("new.txt", "new\n")?;
    let unstaged = changed("HEAD")?;
    assert_eq!(unstaged.paths, ["edited.txt", "gone.txt", "new.txt"]);
    assert_eq!(
        unstaged.deleted.get("gone.txt").map(Vec::as_slice),
        Some(&b"one\n"[..])
    );
    assert_eq!(unstaged.added.iter().collect::<Vec<_>>(), ["new.txt"]);
    assert_eq!(hunks(&unstaged, "edited.txt")?.base, b"one\ntwo\n");
    // Staging it all changes the index, and nothing in the answer.
    repo.git(&["add", "-A"])?;
    assert_eq!(changed("HEAD")?, unstaged);
    // One more staged change is seen as well.
    repo.write("staged.txt", "staged\n")?;
    repo.git(&["add", "staged.txt"])?;
    assert!(changed("HEAD")?.paths.contains(&"staged.txt".to_owned()));
    Ok(())
}
