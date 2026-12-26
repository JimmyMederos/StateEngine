//! Nothing Git lists is missing from the index. Each test builds a throwaway
//! repository with real Git and holds the index to `git ls-files`, so what is
//! compared never comes from Atlas itself.
mod support;

use se_atlas::index::{
    custody::{FULL_READ_LIMIT, IndexSourceRoot},
    extract::{Extracted, extract, flags},
    rules::{MAX_RULE_BYTES, Why},
    store::{BuildOptions, Reader, Store, StoreIdentity},
    walk::{self, WalkOptions},
};
use se_atlas::query::coverage::coverage;
use se_atlas::search::{SearchRequest, search};
use se_types::code::{CoverageGap, RepoCoverage};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    time::{Duration, Instant},
};
use support::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ROOMY: Duration = Duration::from_secs(60);

fn git(repo: &Path, args: &[&str]) -> TestResult<Vec<u8>> {
    let done = Command::new("git")
        .current_dir(repo)
        .args(["-c", "user.name=Example"])
        .args(["-c", "user.email=example@example.invalid"])
        .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()?;
    if done.status.success() {
        return Ok(done.stdout);
    }
    Err(format!("git {args:?}: {}", String::from_utf8_lossy(&done.stderr)).into())
}

/// Every name Git tracks or would add, that is in the folder now.
fn listed(repo: &Path) -> TestResult<BTreeSet<String>> {
    listed_with(repo, "")
}

/// The same for someone whose own ignore list is the file `list`.
fn listed_with(repo: &Path, list: &str) -> TestResult<BTreeSet<String>> {
    let setting = format!("core.excludesFile={list}");
    let out = git(
        repo,
        &[
            "-c",
            &setting,
            "ls-files",
            "-co",
            "--exclude-standard",
            "--deduplicate",
            "-z",
        ],
    )?;
    let names = String::from_utf8(out)?;
    let there = |name: &&str| repo.join(name).symlink_metadata().is_ok();
    Ok(names
        .split('\0')
        .filter(|name| !name.is_empty())
        .filter(there)
        .map(str::to_owned)
        .collect())
}

struct Built {
    root: IndexSourceRoot,
    reader: Reader,
    state: TempDir,
}

impl Built {
    fn new(repo: &TempDir) -> TestResult<Self> {
        Self::of(IndexSourceRoot::open(repo.path())?)
    }

    fn of(root: IndexSourceRoot) -> TestResult<Self> {
        let state = TempDir::new("whole-state")?;
        let db = state.join("atlas.db");
        let (mut store, _) = Store::open(&db, &StoreIdentity::default())?;
        store.cold_build(&root, &BuildOptions::default())?;
        let reader = Reader::open(&db)?;
        Ok(Self {
            root,
            reader,
            state,
        })
    }

    fn paths(&self) -> TestResult<BTreeSet<String>> {
        let mut select = self.reader.connection().prepare("SELECT path FROM files")?;
        let paths = select.query_map([], |row| row.get(0))?;
        Ok(paths.collect::<Result<_, _>>()?)
    }

    /// `path:line` of every hit.
    fn find(&self, query: &str) -> TestResult<Vec<String>> {
        let mut request = SearchRequest::new(query);
        request.deadline = ROOMY;
        let found = search(&self.reader, &self.root, &request)?;
        let places = found.hits.iter();
        Ok(places
            .map(|hit| format!("{}:{}", hit.path, hit.line))
            .collect())
    }

    fn coverage(&mut self) -> TestResult<RepoCoverage> {
        let deadline = Instant::now() + ROOMY;
        Ok(coverage(&mut self.reader, &self.root, true, deadline)?)
    }
}

fn names(found: &RepoCoverage, why: CoverageGap) -> Vec<&str> {
    let groups = found.groups.iter().filter(|group| group.why == why);
    groups
        .flat_map(|group| group.names.iter().map(|name| name.path.as_str()))
        .collect()
}

fn utf16(text: &str, big: bool) -> Vec<u8> {
    let bytes = |unit: u16| {
        if big {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        }
    };
    text.encode_utf16().flat_map(bytes).collect()
}

/// Every awkward file a real repository holds, all of which belong.
fn nasty(repo: &TempDir) -> TestResult {
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write("src/lib.rs", "pub fn plain_word() {}\n")?;
    repo.write(
        ".gitignore",
        "target/\nnode_modules/\n*.log\n/out/*\n!/out/keep.txt\n",
    )?;
    // Tracked although a rule or a folder name says otherwise.
    for (path, word) in [
        ("target/gen/table.rs", "tracked_in_target"),
        ("node_modules/patched/index.js", "tracked_in_node_modules"),
        ("vendor/dep/dep.go", "tracked_in_vendor"),
        ("build/make.py", "tracked_in_build"),
        ("dist/app.js", "tracked_in_dist"),
        ("logs/kept.log", "tracked_log"),
        ("out/keep.txt", "kept_by_a_rule"),
        (".hidden/notes", "in_a_hidden_folder"),
        ("Makefile", "no_extension_at_all"),
        ("odd.zzz", "unknown_language"),
        ("a folder/é ü.md", "awkward_name"),
        ("empty.txt", ""),
    ] {
        repo.write(path, &format!("{word}\n"))?;
    }
    let filler = "some words on a line of a long file\n".repeat(70_000);
    repo.write("long.txt", &format!("{filler}past_the_first_megabyte\n"))?;
    let minified = "var a=1;".repeat(40_000);
    repo.write("bundle.min.js", &format!("{minified}end_of_the_bundle()"))?;
    let mut with_mark = vec![0xff, 0xfe];
    with_mark.extend(utf16("first\r\nlittle_endian_word\r\n", false));
    repo.write_bytes("wide-le.txt", &with_mark)?;
    repo.write_bytes("wide-be.txt", &utf16("one\ntwo\nbig_endian_word\n", true))?;
    repo.write_bytes("latin.txt", b"plain\ncaf\xe9_latin_word\n")?;
    repo.write_bytes("logo.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x01\0")?;
    git(at, &["add", "-f", "."])?;
    git(at, &["commit", "-qm", "everything"])?;
    // Not tracked, and only the first is what Git would add.
    repo.write("fresh.rs", "pub fn untracked_word() {}\n")?;
    repo.write("target/debug/noise.rs", "pub fn build_noise() {}\n")?;
    repo.write("node_modules/left/index.js", "dependency_noise()\n")?;
    repo.write("noise.log", "log_noise\n")?;
    repo.write("local/draft.txt", "excluded_noise\n")?;
    repo.write(".git/info/exclude", "local/\n")?;
    Ok(())
}

#[test]
fn all_git_lists_is_indexed_and_every_word_of_it_is_found() -> TestResult {
    let repo = TempDir::new("whole")?;
    nasty(&repo)?;
    let mut built = Built::new(&repo)?;
    let expected = listed(repo.path())?;
    assert_eq!(built.paths()?, expected);
    assert!(expected.len() >= 20, "{expected:?}");

    for (word, place) in [
        ("plain_word", "src/lib.rs:1"),
        ("tracked_in_target", "target/gen/table.rs:1"),
        ("tracked_in_node_modules", "node_modules/patched/index.js:1"),
        ("tracked_in_vendor", "vendor/dep/dep.go:1"),
        ("tracked_in_build", "build/make.py:1"),
        ("tracked_in_dist", "dist/app.js:1"),
        ("tracked_log", "logs/kept.log:1"),
        ("kept_by_a_rule", "out/keep.txt:1"),
        ("in_a_hidden_folder", ".hidden/notes:1"),
        ("no_extension_at_all", "Makefile:1"),
        ("unknown_language", "odd.zzz:1"),
        ("awkward_name", "a folder/é ü.md:1"),
        ("past_the_first_megabyte", "long.txt:70001"),
        ("end_of_the_bundle", "bundle.min.js:1"),
        ("little_endian_word", "wide-le.txt:2"),
        ("big_endian_word", "wide-be.txt:3"),
        ("café_latin_word", "latin.txt:2"),
        ("untracked_word", "fresh.rs:1"),
        ("logo.png", "logo.png:0"),
    ] {
        let found = built.find(word)?;
        assert!(found.iter().any(|hit| hit == place), "{word}: {found:?}");
    }
    for noise in [
        "build_noise",
        "dependency_noise",
        "log_noise",
        "excluded_noise",
    ] {
        assert_eq!(built.find(noise)?, Vec::<String>::new(), "{noise}");
    }

    let found = built.coverage()?;
    assert_eq!(found.files, expected.len() as u64, "{found:?}");
    assert!(found.full && found.checked_with_git, "{found:?}");
    assert_eq!(names(&found, CoverageGap::Binary), ["logo.png"]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn links_are_found_by_path_and_never_followed() -> TestResult {
    use std::os::unix::fs::symlink;
    let outside = TempDir::new("whole-outside")?;
    outside.write("secret.txt", "word_outside_the_root\n")?;
    let repo = TempDir::new("whole-links")?;
    git(repo.path(), &["init", "-q"])?;
    repo.write("src/lib.rs", "pub fn linked_word() {}\n")?;
    symlink("src/lib.rs", repo.join("inside.rs"))?;
    symlink("nowhere", repo.join("dangling"))?;
    symlink("src", repo.join("folder"))?;
    symlink(outside.path().join("secret.txt"), repo.join("outside.txt"))?;
    symlink(outside.path(), repo.join("outside"))?;
    git(repo.path(), &["add", "."])?;

    let mut built = Built::new(&repo)?;
    assert_eq!(built.paths()?, listed(repo.path())?);
    assert_eq!(built.find("dangling")?, ["dangling:0"]);
    assert_eq!(built.find("linked_word")?, ["src/lib.rs:1"]);
    assert_eq!(built.find("word_outside_the_root")?, Vec::<String>::new());
    let found = built.coverage()?;
    assert!(found.full, "{found:?}");
    let links = ["dangling", "folder", "inside.rs", "outside", "outside.txt"];
    assert_eq!(names(&found, CoverageGap::Link), links);
    Ok(())
}

#[test]
fn what_is_not_indexed_is_named_with_its_reason() -> TestResult {
    let repo = TempDir::new("whole-gaps")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write(".gitignore", ".env.local\ncache/\n")?;
    repo.write(".atlasignore", "fixtures/\n")?;
    repo.write("src/lib.rs", "pub fn here() {}\n")?;
    repo.write(".env", "TOKEN=private_value\n")?;
    repo.write(".env.local", "TOKEN=private_value\n")?;
    repo.write("deploy/secrets/db.yaml", "password: private_value\n")?;
    repo.write("fixtures/a.txt", "left_out_by_choice\n")?;
    repo.write("fixtures/b.txt", "left_out_by_choice\n")?;
    repo.write("cache/c.txt", "ignored\n")?;
    repo.write("gone.rs", "pub fn gone() {}\n")?;
    git(at, &["add", "."])?;
    std::fs::remove_file(repo.join("gone.rs"))?;

    let mut built = Built::new(&repo)?;
    assert_eq!(built.find("private_value")?, Vec::<String>::new());
    let found = built.coverage()?;
    assert_eq!(found.files, listed(at)?.len() as u64, "{found:?}");
    assert_eq!(found.indexed, 3, "{found:?}");
    assert!(!found.full);
    assert_eq!(
        names(&found, CoverageGap::Private),
        [".env", "deploy/secrets/db.yaml"]
    );
    assert_eq!(names(&found, CoverageGap::PrivateIgnored), [".env.local"]);
    assert_eq!(names(&found, CoverageGap::AtlasIgnored), ["fixtures/"]);
    assert_eq!(names(&found, CoverageGap::GitIgnored), ["cache/"]);
    assert_eq!(names(&found, CoverageGap::Missing), ["gone.rs"]);

    // A file the index does not know yet is a gap, not a silent difference.
    repo.write("late.rs", "pub fn late() {}\n")?;
    let found = built.coverage()?;
    assert_eq!(names(&found, CoverageGap::NotIndexed), ["late.rs"]);
    assert!(!found.full);
    Ok(())
}

#[test]
fn a_file_past_the_read_limit_says_how_much_was_indexed() -> TestResult {
    let repo = TempDir::new("whole-huge")?;
    let line = "the same few words again and again\n";
    let lines = usize::try_from(FULL_READ_LIMIT)? / line.len() + 10;
    repo.write(
        "huge.txt",
        &format!("near_the_start\n{}at_the_very_end\n", line.repeat(lines)),
    )?;
    let mut built = Built::new(&repo)?;
    assert_eq!(built.find("near_the_start")?, ["huge.txt:1"]);
    let found = built.coverage()?;
    assert!(!found.full && !found.checked_with_git, "{found:?}");
    let [group] = &found.groups[..] else {
        return Err(format!("one group: {found:?}").into());
    };
    assert_eq!(group.why, CoverageGap::Cut);
    assert_eq!(group.names[0].indexed_bytes, Some(FULL_READ_LIMIT));
    assert!(group.names[0].bytes > Some(FULL_READ_LIMIT));
    Ok(())
}

#[test]
fn worktrees_submodules_and_index_formats_are_all_read() -> TestResult {
    let part = TempDir::new("whole-part")?;
    git(part.path(), &["init", "-q"])?;
    part.write("build/part.c", "int part_word;\n")?;
    git(part.path(), &["add", "."])?;
    git(part.path(), &["commit", "-qm", "part"])?;

    let repo = TempDir::new("whole-main")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write(".gitignore", "gen/\n")?;
    repo.write("gen/made.rs", "pub fn made_word() {}\n")?;
    git(at, &["add", "-f", "."])?;
    let source = part.path().to_string_lossy().into_owned();
    git(at, &["submodule", "add", "-q", &source, "part"])?;
    git(at, &["commit", "-qm", "main"])?;
    git(at, &["update-index", "--index-version", "4"])?;

    let mut built = Built::new(&repo)?;
    let mut expected = listed(at)?;
    expected.remove("part");
    expected.insert("part/build/part.c".to_owned());
    assert_eq!(built.paths()?, expected);
    assert!(built.coverage()?.full);

    let side = TempDir::new("whole-side")?;
    let linked = side.path().join("tree");
    let linked_name = linked.to_string_lossy().into_owned();
    git(at, &["worktree", "add", "-q", "--detach", &linked_name])?;
    let found = walk::discover(&IndexSourceRoot::open(&linked)?, &WalkOptions::default())?;
    assert!(
        found.files.iter().any(|path| path == "gen/made.rs"),
        "{found:?}"
    );
    Ok(())
}

/// Agents keep worktrees inside the project. Their files are the project's own
/// over again, unlike those of a submodule or any other repository.
#[test]
fn another_worktree_of_the_repository_is_not_part_of_the_project() -> TestResult {
    let repo = TempDir::new("whole-agents")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write("src/lib.rs", "pub fn once() {}\n")?;
    git(at, &["add", "."])?;
    git(at, &["commit", "-qm", "main"])?;
    repo.write("other/lib.rs", "pub fn of_its_own() {}\n")?;
    git(&repo.join("other"), &["init", "-q"])?;
    for tree in ["agents/one", "agents/two"] {
        git(at, &["worktree", "add", "-q", "--detach", tree])?;
    }
    let paths =
        |built: &Built| -> TestResult<Vec<String>> { Ok(built.paths()?.into_iter().collect()) };

    let mut built = Built::new(&repo)?;
    assert_eq!(paths(&built)?, ["other/lib.rs", "src/lib.rs"]);
    let found = built.coverage()?;
    assert!(found.full, "{found:?}");
    let left = names(&found, CoverageGap::Worktree);
    assert_eq!(left, ["agents/one/", "agents/two/"]);

    // Each is a project of its own, also with another one inside it.
    let one = repo.join("agents/one");
    git(&one, &["worktree", "add", "-q", "--detach", "inner"])?;
    let built = Built::of(IndexSourceRoot::open(&one)?)?;
    assert_eq!(paths(&built)?, ["src/lib.rs"]);
    // `.atlasignore` has the last word.
    repo.write(".atlasignore", "!/agents/two\n")?;
    let built = Built::new(&repo)?;
    assert!(built.paths()?.contains("agents/two/src/lib.rs"));
    assert!(!built.paths()?.contains("agents/one/src/lib.rs"));

    // A repository without files of its own is there for its worktrees.
    let bare = TempDir::new("whole-bare")?;
    let source = at.to_string_lossy().into_owned();
    git(bare.path(), &["clone", "-q", "--bare", &source, ".git"])?;
    git(bare.path(), &["worktree", "add", "-q", "--detach", "tree"])?;
    assert_eq!(paths(&Built::new(&bare)?)?, ["tree/src/lib.rs"]);
    Ok(())
}

/// Lines the matcher reads differently, held to what Git makes of them.
#[test]
fn odd_ignore_lines_mean_what_they_mean_to_git() -> TestResult {
    let repo = TempDir::new("whole-odd")?;
    git(repo.path(), &["init", "-q"])?;
    for path in ["a.py", "B.py", "7.py", "_.py", "sub/a.py", "keep.txt"] {
        repo.write(path, "word\n")?;
    }
    let lines = [
        "*.py\n!\n",
        "*.py\n! \r\n",
        "*.py\n!",
        "*.py\n!a.py\n",
        "[[:alpha:]].py\n",
        "[[:digit:]_].py\n",
        "[^[:alnum:]].py\n",
        "[[:lower:]].py\n![[:upper:]].py\n",
        "A.PY\nSub/\n",
        "*.py\n!b.PY\n",
    ];
    // Git tells capitals apart or not by the disk it stands on.
    for fold in ["false", "true"] {
        git(repo.path(), &["config", "core.ignorecase", fold])?;
        for lines in lines {
            repo.write(".gitignore", lines)?;
            assert_eq!(
                Built::new(&repo)?.paths()?,
                listed(repo.path())?,
                "{lines:?} with core.ignorecase {fold}"
            );
        }
    }
    Ok(())
}

/// A project may be one folder of a repository; the rules above it hold.
#[test]
fn a_project_inside_a_repository_follows_the_rules_above_it() -> TestResult {
    let repo = TempDir::new("whole-inside")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write(
        ".gitignore",
        "hidden/\n*.secret.py\napps/svc/anchored/\n/elsewhere/\n*.log\n",
    )?;
    // Bytes that are not text spoil nothing but their own line.
    let nearer = b"# caf\xe9\n/svc/near.py\n!kept.log\n/src/\n";
    repo.write_bytes("apps/.gitignore", nearer)?;
    for path in [
        "src/a.py",
        "elsewhere/a.py",
        "kept.log",
        ".gitignore",
        "gen/tracked.secret.py",
    ] {
        repo.write(&format!("apps/svc/{path}"), "in_the_project = 1\n")?;
    }
    repo.write("apps/svc/.gitignore", "own/\n!shown.secret.py\n")?;
    repo.write("apps/other/b.py", "in_the_neighbour = 1\n")?;
    git(at, &["add", "."])?;
    git(at, &["add", "-f", "apps/svc/gen/tracked.secret.py"])?;
    git(at, &["commit", "-qm", "base"])?;
    for path in [
        "hidden/h.py",
        "src/x.secret.py",
        "anchored/a.py",
        "near.py",
        "own/o.py",
        "noise.log",
        "excluded/e.py",
        "gen/not_tracked.secret.py",
    ] {
        repo.write(&format!("apps/svc/{path}"), "left_out = 1\n")?;
    }
    repo.write("apps/svc/shown.secret.py", "in_the_project = 1\n")?;
    repo.write(".git/info/exclude", "excluded/\n")?;

    let svc = repo.join("apps/svc");
    let mut built = Built::of(IndexSourceRoot::open(&svc)?)?;
    let expected = listed(&svc)?;
    assert_eq!(built.paths()?, expected);
    assert_eq!(expected.len(), 6, "{expected:?}");
    assert_eq!(built.find("left_out")?, Vec::<String>::new());
    let found = built.coverage()?;
    assert!(found.full && found.checked_with_git, "{found:?}");

    // Rules too long to read leave only what Git tracks certain.
    repo.write(".gitignore", &"#".repeat(MAX_RULE_BYTES + 1))?;
    let tracked = String::from_utf8(git(&svc, &["ls-files"])?)?;
    let tracked: BTreeSet<String> = tracked.lines().map(str::to_owned).collect();
    let built = Built::of(IndexSourceRoot::open(&svc)?)?;
    assert_eq!(built.paths()?, tracked);
    Ok(())
}

/// Someone who opens a folder their repository ignores wants it read, unless
/// Git tracks part of it: then the rest is what the rule leaves out.
#[test]
fn a_project_its_repository_ignores_is_read_as_a_folder_of_its_own() -> TestResult {
    let repo = TempDir::new("whole-ignored")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write(".gitignore", "*\n")?;
    repo.write("work/app/main.py", "opened_on_purpose = 1\n")?;
    let app = repo.join("work/app");
    let built = Built::of(IndexSourceRoot::open(&app)?)?;
    assert_eq!(built.find("opened_on_purpose")?, ["main.py:1"]);

    repo.write("work/app/kept.py", "tracked_on_purpose = 1\n")?;
    git(at, &["add", "-f", "work/app/kept.py"])?;
    let built = Built::of(IndexSourceRoot::open(&app)?)?;
    assert_eq!(built.paths()?, listed(&app)?);
    assert_eq!(built.paths()?, ["kept.py".to_owned()].into());
    Ok(())
}

static LIST: OnceLock<PathBuf> = OnceLock::new();

#[test]
fn the_users_own_ignore_list_ranks_last_and_only_the_user_names_it() -> TestResult {
    let home = TempDir::new("whole-home")?;
    home.write("dotfiles", "private_notes/\n*.scratch\n/top.py\n")?;
    let list = home.join("ignore");
    #[cfg(unix)]
    std::os::unix::fs::symlink(home.join("dotfiles"), &list)?;
    #[cfg(windows)]
    std::fs::rename(home.join("dotfiles"), &list)?;
    let repo = TempDir::new("whole-listed")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    // A repository cannot name a list of its own.
    let hostile = repo.join("hostile").to_string_lossy().into_owned();
    git(at, &["config", "core.excludesFile", &hostile])?;
    repo.write("hostile", "src/\n")?;
    repo.write(".gitignore", "!kept.scratch\n")?;
    repo.write("src/lib.rs", "pub fn plain_word() {}\n")?;
    repo.write("src/top.py", "plain_word = 1\n")?;
    repo.write("tracked.scratch", "plain_word\n")?;
    git(at, &["add", "-f", "."])?;
    repo.write("private_notes/n.py", "left_out = 1\n")?;
    repo.write("src/draft.scratch", "left_out\n")?;
    repo.write("top.py", "left_out = 1\n")?;
    repo.write("kept.scratch", "plain_word\n")?;

    let all = Built::new(&repo)?;
    assert_eq!(all.find("left_out")?.len(), 3);
    let expected = listed_with(at, &list.to_string_lossy())?;
    LIST.set(list).map_err(|_| "set once")?;
    let root = IndexSourceRoot::open(at)?.with_ignore_list(|| LIST.get().cloned());
    let mut built = Built::of(root)?;
    assert_eq!(built.paths()?, expected);
    assert_eq!(built.find("left_out")?, Vec::<String>::new());
    assert_eq!(built.find("plain_word")?.len(), 4);
    assert!(built.coverage()?.full);
    Ok(())
}

/// Git follows a link for a list kept outside the checkout, and for a
/// `.gitignore` it does not.
#[cfg(unix)]
#[test]
fn an_ignore_file_that_is_a_link_counts_where_it_does_for_git() -> TestResult {
    use std::os::unix::fs::symlink;
    let lists = TempDir::new("whole-lists")?;
    lists.write("exclude", "excluded.py\n")?;
    lists.write("above", "above.py\n")?;
    let repo = TempDir::new("whole-linked-rules")?;
    git(repo.path(), &["init", "-q"])?;
    for name in ["kept", "excluded", "above"] {
        repo.write(&format!("svc/{name}.py"), "a_word = 1\n")?;
    }
    let exclude = repo.join(".git/info/exclude");
    std::fs::remove_file(&exclude)?;
    symlink(lists.join("exclude"), &exclude)?;

    let svc = repo.join("svc");
    let mut built = Built::of(IndexSourceRoot::open(&svc)?)?;
    let expected = ["above.py", "kept.py"].map(str::to_owned).into();
    assert_eq!(listed(&svc)?, expected);
    assert_eq!(built.paths()?, expected);
    // Nothing is said to be ignored that was read.
    let found = built.coverage()?;
    assert_eq!(names(&found, CoverageGap::GitIgnored), ["excluded.py"]);

    std::fs::remove_file(&exclude)?;
    symlink(lists.join("nowhere"), &exclude)?;
    let built = Built::of(IndexSourceRoot::open(&svc)?)?;
    assert_eq!(built.paths()?, listed(&svc)?);
    assert_eq!(built.paths()?.len(), 3);

    // A symlinked ancestor `.gitignore` is refused by custody and fails closed
    // (untracked files beneath it are skipped instead of indexed).
    symlink(lists.join("above"), repo.join(".gitignore"))?;
    let built = Built::of(IndexSourceRoot::open(&svc)?)?;
    assert!(built.paths()?.is_empty());
    Ok(())
}

/// A file only the index has is named, but not one it is about to let go.
#[test]
fn what_no_longer_belongs_is_named_and_never_called_full() -> TestResult {
    let repo = TempDir::new("whole-left-over")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write(".gitignore", "gen/\n")?;
    repo.write("gen/kept.rs", "pub fn kept() {}\n")?;
    repo.write("gen/table.rs", "pub fn table() {}\n")?;
    git(at, &["add", "-f", "."])?;
    let mut built = Built::new(&repo)?;
    assert!(built.coverage()?.full);

    git(at, &["rm", "-q", "--cached", "gen/table.rs"])?;
    let found = built.coverage()?;
    assert_eq!(names(&found, CoverageGap::LeftOver), ["gen/table.rs"]);
    assert!(!found.full, "{found:?}");
    assert_eq!((found.files, found.indexed), (2, 2), "{found:?}");

    let db = built.state.join("atlas.db");
    let (mut store, _) = Store::open(&db, &StoreIdentity::default())?;
    let letting_go = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        store
            .remove_file("gen/table.rs")
            .is_ok_and(|removed| removed)
    });
    let found = built.coverage()?;
    assert_eq!(names(&found, CoverageGap::LeftOver), Vec::<&str>::new());
    assert!(found.full, "{found:?}");
    assert!(letting_go.join().is_ok_and(|removed| removed));
    Ok(())
}

/// With part of Git's list out of sight, nothing is claimed about it.
#[test]
fn an_unread_git_list_is_said_and_never_called_full() -> TestResult {
    let repo = TempDir::new("whole-split")?;
    let at = repo.path();
    git(at, &["init", "-q"])?;
    repo.write("src/lib.rs", "pub fn here() {}\n")?;
    git(at, &["add", "."])?;
    git(at, &["update-index", "--split-index"])?;
    let mut built = Built::new(&repo)?;
    assert_eq!(built.paths()?, listed(at)?);
    let found = built.coverage()?;
    assert!(!found.full && !found.checked_with_git, "{found:?}");
    assert!(
        found.notes.iter().any(|note| note.contains("splitIndex")),
        "{found:?}"
    );
    Ok(())
}

/// Outside Git a folder is left out for what is in it or beside it, not for
/// its name alone.
#[test]
fn without_git_only_folders_a_tool_wrote_are_left_out() -> TestResult {
    let repo = TempDir::new("whole-plain")?;
    repo.write("build/notes.txt", "source_kept_in_build\n")?;
    repo.write("app/package.json", "{}\n")?;
    repo.write("app/build/out.js", "made_from_a_manifest\n")?;
    repo.write("app/node_modules/x/index.js", "made_by_a_package_manager\n")?;
    repo.write("venv/pyvenv.cfg", "home = /usr\n")?;
    repo.write("venv/lib/x.py", "made_by_python\n")?;
    let tag = "Signature: 8a477f597d28d172789f06886806bc55\n";
    repo.write("odd-cache/CACHEDIR.TAG", tag)?;
    repo.write("odd-cache/x.txt", "made_by_a_cache\n")?;
    let built = Built::new(&repo)?;
    let expected = ["app/package.json", "build/notes.txt"];
    assert_eq!(built.paths()?, expected.map(str::to_owned).into());
    let found = walk::discover(&built.root, &WalkOptions::default())?;
    assert_eq!(found.count(Why::BuildOutput), 4, "{found:?}");
    Ok(())
}

fn holds(found: &Extracted, word: &str) -> bool {
    let word = word.to_lowercase();
    found.tokens.iter().any(|(token, _)| token.contains(&word))
}

/// The search side trusts this: a file with no flag has every word of its
/// text in the vocabulary, and a flag says which kind is missing.
#[test]
fn a_file_without_a_flag_has_every_word_listed() {
    let missing = flags::TRUNCATED | flags::LONG_TOKENS;
    let plain = extract("a.txt", b"every ordinary word is here", false);
    assert_eq!(plain.flags & missing, 0);
    assert!(
        ["every", "ordinary", "word", "is", "here"]
            .iter()
            .all(|word| holds(&plain, word))
    );

    // A long word is kept in pieces that overlap, so any run of it up to 128
    // bytes is inside one of them.
    let long: String = (0..400).map(|at| format!("x{at:03}")).collect();
    let found = extract("a.txt", format!("before {long} after").as_bytes(), false);
    assert_eq!(found.flags & missing, 0);
    assert!((0..=long.len() - 128).all(|at| holds(&found, &long[at..at + 128])));

    // Past the bound on pieces only the long words are incomplete.
    let endless: String = (0..200_000).map(|at| format!("{at:06}")).collect();
    let found = extract("a.txt", format!("{endless} after").as_bytes(), false);
    assert_eq!(found.flags & missing, flags::LONG_TOKENS);
    assert!(holds(&found, "after"));

    // More keys than an outline could show cost a data file its outline, not
    // its words.
    let keys: String = (0..25_000)
        .map(|at| format!("\"key{at}\": {at},\n"))
        .collect();
    let found = extract(
        "big.json",
        format!("{{\n{keys}\"last\": 0}}\n").as_bytes(),
        false,
    );
    assert_eq!(found.flags & missing, 0);
    assert_ne!(found.flags & flags::MINIFIED, 0);
    assert!(found.symbols.is_empty() && holds(&found, "key24999"));

    // So does nesting nothing real reaches, whose outline would take minutes.
    let deep = "function f<T extends {\n".repeat(20_000);
    let found = extract("deep.ts", deep.as_bytes(), false);
    assert_eq!(found.flags & missing, 0);
    assert!(found.symbols.is_empty() && holds(&found, "extends"));

    // Past the bound on different words, words are missing outright.
    let many: String = (0..1_100_000).map(|at| format!("w{at} ")).collect();
    let found = extract("a.txt", many.as_bytes(), false);
    assert_ne!(found.flags & flags::TRUNCATED, 0);
}
