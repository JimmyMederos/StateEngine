//! The open seam keeps NOFOLLOW on Unix: a symlinked final name is refused
//! behind a trusted ancestor, while a real final file still opens.
#![cfg(unix)]
use super::open;
use rusqlite::OpenFlags;
use std::{error::Error, os::unix::fs::symlink};
// A std-only fixture root: the seam test needs no state-file custody, so it
// keeps this crate's tests free of the shared custody-backed directory
// helper.
struct TempRoot(std::path::PathBuf);
impl std::ops::Deref for TempRoot {
    type Target = std::path::Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl TempRoot {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "se-store-seam-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir(&dir)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn unix_open_refuses_a_symlinked_final_name_behind_a_trusted_ancestor() -> Result<(), Box<dyn Error>>
{
    let root = TempRoot::new()?;
    let real = root.join("real");
    std::fs::create_dir(&real)?;
    // A real database at the real location: the refusal is about the name,
    // not the content.
    {
        let db = rusqlite::Connection::open(real.join("db.sqlite"))?;
        db.execute_batch("CREATE TABLE probe (x INTEGER)")?;
    }
    let alias = root.join("alias");
    symlink(&real, &alias)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let opened = open(&alias.join("db.sqlite"), flags);
    assert!(
        opened.is_ok(),
        "trusted ancestor with a real final file refused: {opened:?}"
    );
    drop(opened);
    let linked_name = real.join("linked.sqlite");
    symlink(real.join("db.sqlite"), &linked_name)?;
    let refused = open(&alias.join("linked.sqlite"), flags);
    assert!(
        refused.is_err(),
        "a symlinked final name opened at the seam"
    );
    Ok(())
}

/// The calls that can compile a cached statement, each with the positions of
/// its arguments that become SQL: a whole statement; or a table, a filter and
/// the column of the original event.
const CACHED_CALLS: [(&str, &[usize]); 4] = [
    (".prepare_cached(", &[0]),
    (".cached_row(", &[0]),
    (".head(", &[0, 1, 3]),
    (".head_with(", &[0, 1, 3]),
];

/// The length of the string literal that `source` starts with, if it does.
fn literal(source: &str) -> Option<usize> {
    let mut escaped = false;
    let end = source.strip_prefix('"')?.find(|c| {
        let ends = c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        ends
    })?;
    Some(end + 2)
}

/// The arguments of a call, given the source that follows its parenthesis.
fn arguments(source: &str) -> Vec<String> {
    let mut found = vec![String::new()];
    let (mut depth, mut at) = (0, 0);
    while let Some(next) = source[at..].chars().next() {
        let rest = &source[at..];
        if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        let length = literal(rest).unwrap_or(next.len_utf8());
        match next {
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => depth -= 1,
            '(' | '[' | '{' => depth += 1,
            _ => {}
        }
        if next == ',' && depth == 0 {
            found.push(String::new());
        } else if let Some(argument) = found.last_mut() {
            argument.push_str(&rest[..length]);
        }
        at += length;
    }
    found
        .iter()
        .map(|argument| argument.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// Whether an argument is one string literal, or an option that names its text.
fn fixed(argument: &str) -> bool {
    let named = argument
        .strip_prefix("Some(")
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(argument);
    argument == "None" || literal(named) == Some(named.len())
}

/// How many cached calls the sources under `folder` make. `built` receives each
/// one whose SQL is not all fixed text, with the arguments that are not.
fn cached_sites(folder: &std::path::Path, built: &mut Vec<String>) -> std::io::Result<usize> {
    let mut sites = 0;
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            sites += cached_sites(&path, built)?;
        } else if path.extension().is_some_and(|kind| kind == "rs") && !path.ends_with("tests.rs") {
            let source = std::fs::read_to_string(&path)?;
            let file = path.file_name().unwrap_or_default().to_string_lossy();
            for (call, texts) in CACHED_CALLS {
                for (at, _) in source.match_indices(call) {
                    sites += 1;
                    let given = arguments(&source[at + call.len()..]);
                    let open: Vec<_> = texts
                        .iter()
                        .map(|text| given.get(*text).map_or("missing", String::as_str))
                        .filter(|argument| !fixed(argument))
                        .collect();
                    if !open.is_empty() {
                        built.push(format!("{file} {call}{})", open.join(", ")));
                    }
                }
            }
        }
    }
    Ok(sites)
}

/// Protects: one `se status` finds each statement still compiled when it comes
/// to the next agent. Its statements are bounded by this crate's cached call
/// sites. This says nothing of a connection that serves every kind of mail
/// listing: those filters combine into more statements, one listing at a time.
#[test]
fn the_statement_cache_holds_what_one_status_can_reach() -> Result<(), Box<dyn Error>> {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut built = Vec::new();
    let sites = cached_sites(&source, &mut built)?;
    built.sort();
    // Every other site names one fixed statement. The first three here only
    // pass on the text of their callers, which are counted. Status gives two
    // texts to each of the others: the newest mail of a sender, to anyone or to
    // one recipient; and a project's head, in its own scope or in the registry.
    // Add a new site here only with the number of texts status can give it.
    let known = [
        "access.rs .cached_row(&format!( \"SELECT revision,last_seq,{} FROM {table} WHERE {filter}\", original.unwrap_or(\"NULL\") ))",
        "access.rs .head_with(table, filter, original)",
        "access.rs .prepare_cached(sql)",
        "message.rs .prepare_cached(&statement)",
        "project.rs .head(&filter)",
    ];
    assert_eq!(built, known);
    let shapes = sites + 2;
    assert!(shapes <= super::CACHED_STATEMENTS, "{shapes}");
    let root = TempRoot::new()?;
    let path = root.join("db.sqlite");
    rusqlite::Connection::open(&path)?.execute_batch("CREATE TABLE probe (x INTEGER)")?;
    let db = super::connect(&path, false, std::time::Duration::from_secs(1))?;
    for earlier_runs in 0..2 {
        for shape in 0..shapes {
            let mut kept = db.prepare_cached(&format!("SELECT {shape}"))?;
            let runs = kept.get_status(rusqlite::StatementStatus::Run);
            assert_eq!(runs, earlier_runs, "statement {shape} of {shapes}");
            kept.query_row([], |row| row.get::<_, i64>(0))?;
        }
    }
    Ok(())
}
