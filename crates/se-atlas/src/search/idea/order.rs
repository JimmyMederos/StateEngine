//! What stands before what: where a whole phrase can be, and tests after the
//! code they test.
use super::{
    Guess, MAX_WORKERS, squash,
    words::{Idea, spellings},
};
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    store::ReadSnapshot,
};
use crate::search::{Budget, Scope};
use rusqlite::OptionalExtension;
use std::{
    collections::HashSet,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

/// Files read to see whether the whole description stands in them.
const MOST_READ: usize = 600;
/// More files than this with the whole description in them: it is a common
/// phrase or name, which an ordinary search ranks.
const MOST_FOUND: usize = 60;
/// Guesses looked through for a test to follow its code.
const TESTS_AMONG: usize = 40;

/// The files in scope where the whole query stands on one line as written, or
/// in the path, but for case and punctuation. `None` when they are too many
/// to name, or the deadline fell first.
pub(super) fn holding_whole(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    (query, ideas): (&str, &[Idea]),
    scope: &Scope,
    budget: &Budget,
) -> Result<Option<Vec<String>>> {
    let Some(paths) = holders(snapshot, ideas, scope, budget)? else {
        return Ok(None);
    };
    let whole = squash(query);
    let mut named = named_whole(snapshot, &whole, scope)?;
    let next = AtomicUsize::new(0);
    let look = || {
        let mut found = Vec::new();
        while let Some(path) = paths.get(next.fetch_add(1, Ordering::Relaxed)) {
            if budget.expired() {
                return None;
            }
            // A file that cannot be read shows no line, here or anywhere.
            if let Ok(GuardedRead::Source(source)) = root.read_guarded_file(path)
                && let Some(text) = decode::text(&source.bytes)
                && has_line(&text, &whole)
            {
                found.push(path.clone());
            }
        }
        Some(found)
    };
    let workers = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let workers = workers.min(MAX_WORKERS).min(paths.len().div_ceil(4));
    let found = thread::scope(|scope| {
        let threads: Vec<_> = (0..workers).map(|_| scope.spawn(look)).collect();
        let mut found = Vec::new();
        for thread in threads {
            found.extend(thread.join().ok().flatten()?);
        }
        Some(found)
    });
    Ok(found
        .map(|mut found| {
            found.append(&mut named);
            found.sort_unstable();
            found.dedup();
            found
        })
        .filter(|found| found.len() <= MOST_FOUND))
}

/// The files in scope whose path holds `whole`.
fn named_whole(snapshot: &ReadSnapshot<'_>, whole: &str, scope: &Scope) -> Result<Vec<String>> {
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT path, lang FROM files WHERE length(path) >= ?1")?;
    let least = i64::try_from(whole.chars().count()).unwrap_or(i64::MAX);
    let mut rows = select.query([least])?;
    let mut named = Vec::new();
    while let Some(row) = rows.next()? {
        let (path, lang) = (row.get_ref(0)?, row.get_ref(1)?);
        if let (Ok(path), Ok(lang)) = (path.as_str(), lang.as_str())
            && squash(path).contains(whole)
            && scope.admits(path, lang)
        {
            named.push(path.to_owned());
        }
    }
    Ok(named)
}

/// Whether a line of `text` holds `whole`, letters and digits alone compared.
fn has_line(text: &str, whole: &str) -> bool {
    let mut flat = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            flat.push(c.to_ascii_lowercase());
        } else if c == '\n' {
            flat.push(c);
        } else if !c.is_ascii() && c.is_alphanumeric() {
            flat.extend(c.to_lowercase());
        }
    }
    flat.contains(whole)
}

/// The files in scope that hold every word of the description, the only ones
/// where it can stand as written. `None` when they are too many to read, or
/// the deadline fell first.
fn holders(
    snapshot: &ReadSnapshot<'_>,
    ideas: &[Idea],
    scope: &Scope,
    budget: &Budget,
) -> Result<Option<Vec<String>>> {
    let mut words = Vec::new();
    for idea in ideas {
        let (mut ids, mut files) = (Vec::new(), 0u64);
        let own = idea.stems.first().map_or("", |(stem, _)| stem.as_str());
        for spelling in spellings(own) {
            if let Some(id) = snapshot.token_id(&spelling)? {
                files += snapshot.effective_df(id)?;
                ids.push(id);
            }
        }
        words.push((files, ids));
    }
    // The rarest word first: it leaves the fewest files to compare.
    words.sort_unstable();
    let mut held: Option<HashSet<i64>> = None;
    for (_, ids) in &words {
        if budget.expired() {
            return Ok(None);
        }
        let mut with = HashSet::new();
        for id in ids {
            for (file, _) in snapshot.read_postings(*id)? {
                if held.as_ref().is_none_or(|held| held.contains(&file)) {
                    with.insert(file);
                }
            }
        }
        let none = with.is_empty();
        held = Some(with);
        if none {
            break;
        }
    }
    let held = held.unwrap_or_default();
    if held.len() > MOST_READ {
        return Ok(None);
    }
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT path, lang FROM files WHERE id=?1")?;
    let mut paths = Vec::new();
    for file in held {
        let row = select
            .query_row([file], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .optional()?;
        paths.extend(
            row.filter(|(path, lang)| scope.admits(path, lang))
                .map(|(path, _)| path),
        );
    }
    Ok(Some(paths))
}

/// Move the best guess in the code a test tests to just above the test.
/// `guesses` are in order, best first.
pub(super) fn code_before_tests(
    snapshot: &ReadSnapshot<'_>,
    guesses: &mut Vec<Guess>,
) -> Result<()> {
    let mut at = 0;
    while at < guesses.len().min(TESTS_AMONG) {
        let Some(test) = guesses.get(at).filter(|guess| guess.test) else {
            at += 1;
            continue;
        };
        let tested = tested_by(snapshot, &test.hit.path)?;
        let home = home_of(&test.hit.path);
        let is_code = |guess: &Guess| {
            let path = guess.hit.path.as_str();
            !guess.test && (tested.contains(path) || home.is_some_and(|home| beside(path, home)))
        };
        if !guesses.iter().take(at).any(is_code)
            && let Some(code) = guesses.iter().skip(at).position(is_code)
        {
            let code = guesses.remove(at + code);
            guesses.insert(at, code);
            at += 1;
        }
        at += 1;
    }
    Ok(())
}

/// The files the index knows a test file to cover.
fn tested_by(snapshot: &ReadSnapshot<'_>, test: &str) -> Result<HashSet<String>> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT code.path FROM covers c JOIN files test ON test.id = c.test_file
         JOIN files code ON code.id = c.target_file WHERE test.path=?1",
    )?;
    let paths = select
        .query_map([test], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(paths)
}

/// The directory a test file sits in, unless that holds tests alone.
fn home_of(test: &str) -> Option<&str> {
    let (home, _) = test.rsplit_once('/')?;
    let marked = crate::index::extract::covers::is_test_path(&format!("{home}/a"));
    (!marked).then_some(home)
}

/// Whether `path` is in `home` or is the file that `home` is named for.
fn beside(path: &str, home: &str) -> bool {
    path.strip_prefix(home).is_some_and(|rest| {
        rest.strip_prefix('/')
            .or_else(|| rest.strip_prefix('.'))
            .is_some_and(|rest| !rest.contains('/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_holds_the_query_whatever_its_case_and_punctuation() {
        let whole = squash("Delete session");
        assert!(has_line("x\n  fn delete_session() {}", &whole));
        assert!(has_line("DeleteSession", &whole));
        assert!(!has_line("delete\nsession", &whole));
        assert!(!has_line("delete the session", &whole));
        assert!(has_line("caf\u{c9} noir", &squash("caf\u{e9} NOIR")));
    }

    #[test]
    fn a_test_belongs_with_the_code_beside_it() {
        let home = home_of("src/safety/tests.rs").unwrap_or("");
        assert!(beside("src/safety/rules.rs", home));
        assert!(beside("src/safety.rs", home));
        assert!(!beside("src/safety/deep/rules.rs", home));
        assert!(!beside("src/safety_net.rs", home));
        assert_eq!(home_of("tests/unit/check.py"), None);
        assert_eq!(home_of("check_test.go"), None);
    }
}
