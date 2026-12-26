//! Whether the index really holds everything. Its rows are set against two
//! counts of their own: a fresh walk of the folder, and the list Git keeps of
//! what it tracks. A tracked file the walk did not bring up is looked into
//! one by one, so neither count can hide what the other missed. A file only
//! the index has is looked at again before it is named: it may just have left.
use crate::index::{
    Result,
    custody::{FULL_READ_LIMIT, GuardedOpen, IndexSourceRoot},
    extract::flags,
    git::TrackedKind,
    policy,
    rules::Why,
    store::Reader,
    walk::{self, Discovery, WalkOptions},
};
use rusqlite::Connection;
use se_types::code::{CoverageGap, CoverageGroup, CoverageName, RepoCoverage};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::{Duration, Instant},
};

/// Names kept per reason.
pub const MAX_NAMES: usize = 1_000;
/// How long the index may take to let go of a file that left. It looks at the
/// rules outside the folder every two seconds.
const LETS_GO: Duration = Duration::from_secs(3);
const LOOK_AGAIN: Duration = Duration::from_millis(250);

/// Count the root again and hold the index to it. `current` says whether the
/// index had caught up with the folder when this began.
pub fn coverage(
    reader: &mut Reader,
    root: &IndexSourceRoot,
    current: bool,
    deadline: Instant,
) -> Result<RepoCoverage> {
    let (mut found, mut rows) = look(reader, root, deadline)?;
    let first = rows.keys().filter(|path| is_left_over(path, &found, &rows));
    let mut left_over: Vec<String> = first.cloned().collect();
    let until = deadline.min(Instant::now() + LETS_GO);
    while !left_over.is_empty() && Instant::now() < until {
        std::thread::sleep(LOOK_AGAIN);
        (found, rows) = look(reader, root, deadline)?;
        left_over.retain(|path| is_left_over(path, &found, &rows));
    }
    let mut tally = Tally::default();
    for path in &left_over {
        tally.name(CoverageGap::LeftOver, path, None, None);
    }
    tally.admitted(&found, &rows);
    tally.skipped(&found);
    let checked_with_git = tally.tracked(root, &found, deadline)?;
    if !found.complete && !found.lost_folders() {
        tally.note("the folder could not be counted in full before the time limit");
    }
    if !current {
        tally.note("the index is still catching up with the folder");
    }
    for (folder, reason) in &found.untold {
        let place = if folder.is_empty() { "." } else { folder };
        tally.note(&format!("{reason}, so {place} was counted without it"));
    }
    Ok(tally.report(checked_with_git))
}

fn look(
    reader: &mut Reader,
    root: &IndexSourceRoot,
    deadline: Instant,
) -> Result<(Discovery, HashMap<String, Row>)> {
    let options = WalkOptions {
        deadline: Some(deadline),
        ..WalkOptions::default()
    };
    let found = walk::discover(root, &options)?;
    // Read after the walk: a file it saw has had the time to be indexed.
    let rows = super::within(reader, deadline, |reader| {
        rows(reader.snapshot()?.connection())
    })?;
    Ok((found, rows))
}

/// Whether only the index has `path`. Never said when folders are missing from
/// the walk: that is told already, and the file may well be in one.
fn is_left_over(path: &String, found: &Discovery, rows: &HashMap<String, Row>) -> bool {
    let belongs = |paths: &[String]| paths.binary_search(path).is_ok();
    found.complete && rows.contains_key(path) && !belongs(&found.files) && !belongs(&found.links)
}

/// What the index holds of one file.
struct Row {
    bytes: u64,
    flags: u32,
}

fn rows(conn: &Connection) -> Result<HashMap<String, Row>> {
    let mut select =
        conn.prepare("SELECT path, coalesce(size, 0), coalesce(flags, 0) FROM files")?;
    let rows = select.query_map([], |row| {
        let row_of = Row {
            bytes: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
            flags: row.get(2)?,
        };
        Ok((row.get(0)?, row_of))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn gap(why: Why) -> CoverageGap {
    match why {
        Why::Private => CoverageGap::Private,
        Why::PrivateIgnored => CoverageGap::PrivateIgnored,
        Why::Unnameable => CoverageGap::Unnameable,
        Why::Special => CoverageGap::Special,
        Why::Unreadable | Why::Vanished | Why::RulesUnreadable => CoverageGap::Unreadable,
        Why::TooDeep => CoverageGap::TooDeep,
        Why::RulesTooLarge => CoverageGap::RulesTooLarge,
        Why::BuildOutput => CoverageGap::BuildOutput,
        Why::Worktree => CoverageGap::Worktree,
        Why::AtlasIgnored => CoverageGap::AtlasIgnored,
        Why::GitIgnored => CoverageGap::GitIgnored,
    }
}

/// Whether Git lists a file skipped for this reason even when it is untracked.
fn listed_untracked(why: Why) -> bool {
    matches!(why, Why::Private | Why::Unnameable)
}

#[derive(Default)]
struct Group {
    files: u64,
    named: u64,
    /// The first [`MAX_NAMES`] in order, with size and indexed size.
    names: BTreeMap<String, (Option<u64>, Option<u64>)>,
}

#[derive(Default)]
struct Tally {
    indexed: u64,
    groups: BTreeMap<CoverageGap, Group>,
    notes: Vec<String>,
}

impl Tally {
    fn note(&mut self, text: &str) {
        self.notes.push(text.to_owned());
    }

    fn name(&mut self, why: CoverageGap, path: &str, bytes: Option<u64>, indexed: Option<u64>) {
        let group = self.groups.entry(why).or_default();
        group.named += 1;
        group.names.insert(path.to_owned(), (bytes, indexed));
        if group.names.len() > MAX_NAMES {
            group.names.pop_last();
        }
    }

    fn lacks(&mut self, why: CoverageGap, path: &str) {
        self.name(why, path, None, None);
        self.groups.entry(why).or_default().files += 1;
    }

    /// Set what the walk admitted against the index.
    fn admitted(&mut self, found: &Discovery, rows: &HashMap<String, Row>) {
        for path in &found.links {
            match rows.get(path) {
                Some(row) if row.flags & flags::LINK != 0 => {
                    self.indexed += 1;
                    self.name(CoverageGap::Link, path, None, None);
                }
                _ => self.lacks(CoverageGap::NotIndexed, path),
            }
        }
        for path in &found.files {
            let Some(row) = rows.get(path).filter(|row| row.flags & flags::LINK == 0) else {
                self.lacks(CoverageGap::NotIndexed, path);
                continue;
            };
            let bytes = Some(row.bytes);
            if row.flags & flags::BINARY != 0 {
                self.indexed += 1;
                self.name(CoverageGap::Binary, path, bytes, None);
            } else if row.flags & (flags::TRUNCATED | flags::LONG_TOKENS) != 0 {
                let why = if row.flags & flags::TRUNCATED != 0 {
                    CoverageGap::Cut
                } else {
                    CoverageGap::LongWords
                };
                let read = (row.bytes > FULL_READ_LIMIT).then_some(FULL_READ_LIMIT);
                self.name(why, path, bytes, read);
                self.groups.entry(why).or_default().files += 1;
            } else {
                self.indexed += 1;
                if row.flags & (flags::MINIFIED | flags::EXTRACT_FAILED) != 0 {
                    self.name(CoverageGap::NoOutline, path, bytes, None);
                }
            }
        }
    }

    /// Name what the walk left out.
    fn skipped(&mut self, found: &Discovery) {
        for (why, skipped) in &found.skipped {
            for name in &skipped.names {
                self.name(gap(*why), name, None, None);
            }
            let unnamed = u64::from(skipped.total).saturating_sub(skipped.names.len() as u64);
            let group = self.groups.entry(gap(*why)).or_default();
            group.named += unnamed;
            if listed_untracked(*why) {
                let files = skipped.names.iter().filter(|name| !name.ends_with('/'));
                group.files += files.count() as u64 + unnamed;
            }
        }
    }

    /// Find a reason for every tracked name the walk did not admit. False
    /// when Git's list of the root itself could not be used.
    fn tracked(
        &mut self,
        root: &IndexSourceRoot,
        found: &Discovery,
        deadline: Instant,
    ) -> Result<bool> {
        let admitted: HashSet<&str> = [&found.files, &found.links]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        let mut checked = false;
        for (folder, repository) in &found.repositories {
            let Some(tracked) = repository.tracked() else {
                continue;
            };
            checked |= folder.is_empty();
            for (name, kind) in tracked.iter() {
                // The walk names one that is not UTF-8 when it is there.
                let Ok(name) = std::str::from_utf8(name) else {
                    continue;
                };
                let path = if folder.is_empty() {
                    name.to_owned()
                } else {
                    format!("{folder}/{name}")
                };
                if admitted.contains(path.as_str()) {
                    continue;
                }
                if Instant::now() >= deadline {
                    self.note("Git's list could not be checked in full before the time limit");
                    return Ok(checked);
                }
                match kind {
                    TrackedKind::Submodule if found.repositories.contains_key(&path) => {}
                    TrackedKind::Submodule => {
                        self.name(CoverageGap::Submodule, &format!("{path}/"), None, None);
                    }
                    TrackedKind::Sparse => self.name(CoverageGap::Missing, &path, None, None),
                    TrackedKind::File | TrackedKind::Link => self.explain(root, found, &path)?,
                }
            }
        }
        Ok(checked)
    }

    fn explain(&mut self, root: &IndexSourceRoot, found: &Discovery, path: &str) -> Result<()> {
        for (why, skipped) in &found.skipped {
            if skipped.names.contains(path) {
                if !listed_untracked(*why) {
                    self.groups.entry(gap(*why)).or_default().files += 1;
                }
                return Ok(());
            }
            // Its folder is named already.
            let below = path
                .match_indices('/')
                .filter_map(|(at, _)| path.get(..=at))
                .any(|folder| skipped.names.contains(folder));
            if below {
                self.groups.entry(gap(*why)).or_default().files += 1;
                return Ok(());
            }
        }
        if policy::file_denied(path) {
            self.lacks(CoverageGap::Private, path);
            return Ok(());
        }
        let there = match root.open_guarded_file(path) {
            Ok(GuardedOpen::Absent) => false,
            Ok(GuardedOpen::Refused) => root.is_link(path)?,
            Ok(GuardedOpen::File(_) | GuardedOpen::Denied) | Err(_) => true,
        };
        if there {
            self.lacks(CoverageGap::NotIndexed, path);
        } else {
            self.name(CoverageGap::Missing, path, None, None);
        }
        Ok(())
    }

    fn report(self, checked_with_git: bool) -> RepoCoverage {
        let short: u64 = self.groups.values().map(|group| group.files).sum();
        let gaps = self.groups.keys().any(|why| why.is_gap());
        let groups = self.groups.into_iter().map(|(why, group)| CoverageGroup {
            why,
            files: group.files,
            more: group.named.saturating_sub(group.names.len() as u64),
            names: group
                .names
                .into_iter()
                .map(|(path, (bytes, indexed_bytes))| CoverageName {
                    path,
                    bytes,
                    indexed_bytes,
                })
                .collect(),
        });
        RepoCoverage {
            files: self.indexed + short,
            indexed: self.indexed,
            full: short == 0 && !gaps && self.notes.is_empty(),
            checked_with_git,
            groups: groups.collect(),
            notes: self.notes,
        }
    }
}
