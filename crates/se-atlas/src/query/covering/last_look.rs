//! The last look before an answer says no test reaches a target.
//!
//! The walk follows resolved links and files whose code clearly uses the
//! target. When that finds no test at all, weaker evidence decides whether
//! "none" is true: a test whose code names the target in any way, a direct
//! caller's own inline tests, and tests naming what calls the target (or, for
//! a file, what it declares). Whatever is found is a possible test.
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{flags, same_family},
    store::ReadSnapshot,
};
use crate::query::{
    Resolved, Target, TargetOf,
    homonyms::bound_elsewhere,
    impact::{CallerVia, ImpactIncomplete, Postings, WalkedCallers},
    name_postings,
    refs::{decode_scan_names, scan_profile},
    target::{FileRef, file_symbols, resolve_in, symbol_scope, tightest_enclosing},
};
use crate::search::{
    Budget, FileRead,
    ref_lines::{RefScanSpec, TargetProfile, scan_ref_file},
};
use std::collections::{BTreeSet, HashSet};

/// Direct callers whose enclosing declarations are looked up in tests.
const MAX_CALLER_FILES: usize = 32;
/// Declarations looked up in tests for one answer.
const MAX_NAMES: usize = 64;

/// A possible test, and the files the target reaches it through.
pub(super) struct Sighting {
    pub(super) id: i64,
    pub(super) path: String,
    pub(super) chain: Vec<i64>,
}

pub(super) struct LastLook<'a> {
    pub(super) snapshot: &'a ReadSnapshot<'a>,
    pub(super) root: Option<&'a IndexSourceRoot>,
    pub(super) target: &'a TargetOf,
    pub(super) files: &'a [FileRef],
    pub(super) walked: &'a WalkedCallers,
    pub(super) postings: &'a Postings,
    pub(super) budget: &'a Budget,
    pub(super) incomplete: ImpactIncomplete,
    pub(super) deadline_reached: bool,
}

/// How strictly a test must use a name to count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Any use in code, such as an attribute or a value.
    Loose,
    /// A use the target's kind and qualifiers allow.
    Strict,
}

impl LastLook<'_> {
    pub(super) fn tests(&mut self) -> Result<Vec<Sighting>> {
        let Some(first) = self.files.first().map(|file| file.id) else {
            return Ok(Vec::new());
        };
        let target = self.target;
        if !target.symbols().is_empty() {
            let found = self.naming(target, Reading::Loose, &[first])?;
            if !found.is_empty() {
                return Ok(found);
            }
        }
        let found = self.callers_inline_tests()?;
        if !found.is_empty() {
            return Ok(found);
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (path, name, chain) in self.related_names()? {
            if self.budget.expired() {
                self.deadline_reached = true;
                break;
            }
            let related = Target::InFile { path, name };
            let Resolved::Symbols { symbols, capped } = resolve_in(self.snapshot, &related)? else {
                continue;
            };
            let related = TargetOf::Symbols { symbols, capped };
            for found in self.naming(&related, Reading::Strict, &chain)? {
                if seen.insert(found.id) {
                    out.push(found);
                }
            }
        }
        Ok(out)
    }

    /// Direct callers that carry inline tests of their own.
    fn callers_inline_tests(&self) -> Result<Vec<Sighting>> {
        let mut out = Vec::new();
        for file in self.direct_callers() {
            let (path, bits) = self.file(file)?;
            if bits & flags::INLINE_TESTS != 0 {
                let chain = self.chain_to(file);
                out.push(Sighting {
                    id: file,
                    path,
                    chain,
                });
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn direct_callers(&self) -> Vec<i64> {
        let symbol = !self.target.symbols().is_empty();
        self.walked
            .found
            .iter()
            .filter(|(depth, via, file)| match via {
                CallerVia::Imports if symbol => self.walked.named.contains(file),
                CallerVia::Imports => *depth == 1,
                CallerVia::Possible => true,
                CallerVia::Dependent | CallerVia::NameOnly => false,
            })
            .map(|(_, _, file)| *file)
            .collect()
    }

    fn chain_to(&self, file: i64) -> Vec<i64> {
        self.walked
            .chains
            .get(&file)
            .cloned()
            .unwrap_or_else(|| vec![file])
    }

    /// `(path, name, chain)` of the declarations a test may use instead of the
    /// target: what a file target declares, or what encloses a symbol's uses.
    fn related_names(&mut self) -> Result<Vec<(String, String, Vec<i64>)>> {
        let mut names: BTreeSet<(String, String, Vec<i64>)> = BTreeSet::new();
        for file in self.files {
            let declared: Vec<String> = if self.target.symbols().is_empty() {
                file_symbols(self.snapshot, file.id)?
                    .into_iter()
                    .filter(|symbol| symbol.parent.is_none())
                    .map(|symbol| symbol.name)
                    .collect()
            } else {
                self.postings
                    .extra_names_for(file.id)
                    .map(str::to_owned)
                    .collect()
            };
            names.extend(
                declared
                    .into_iter()
                    .map(|name| (file.path.clone(), name, vec![file.id])),
            );
        }
        if !self.target.symbols().is_empty() {
            let callers = self.direct_callers();
            self.incomplete.limit_reached |= callers.len() > MAX_CALLER_FILES;
            for caller in callers.into_iter().take(MAX_CALLER_FILES) {
                let (path, _) = self.file(caller)?;
                let chain = self.chain_to(caller);
                for name in self.enclosing_names(caller, &path)? {
                    names.insert((path.clone(), name, chain.clone()));
                }
            }
        }
        self.incomplete.limit_reached |= names.len() > MAX_NAMES;
        Ok(names.into_iter().take(MAX_NAMES).collect())
    }

    /// The declarations of `file` whose bodies use the target.
    fn enclosing_names(&self, file: i64, path: &str) -> Result<BTreeSet<String>> {
        let mut lines = Vec::new();
        self.scan(self.target, Reading::Strict, file, path, |line| {
            lines.push(line);
        })?;
        let symbols = file_symbols(self.snapshot, file)?;
        Ok(lines
            .into_iter()
            .filter_map(|line| tightest_enclosing(&symbols, line))
            .map(|symbol| symbol.name.clone())
            .collect())
    }

    /// Tests whose code names `target`, reached through `chain`.
    fn naming(
        &mut self,
        target: &TargetOf,
        reading: Reading,
        chain: &[i64],
    ) -> Result<Vec<Sighting>> {
        let holders = name_postings(self.snapshot, target)?;
        let elsewhere = bound_elsewhere(self.snapshot, target, &holders, self.budget)?;
        let containers = match reading {
            Reading::Loose => Vec::new(),
            Reading::Strict => self.containers(target)?,
        };
        let mut out = Vec::new();
        for id in holders {
            if self.budget.expired() {
                self.deadline_reached = true;
                break;
            }
            let (path, bits) = self.file(id)?;
            let placed = elsewhere.contains(&id)
                || (reading == Reading::Loose && self.walked.excluded.contains(&id));
            // A member is called through a value, so its name alone says
            // little unless the test names its type too.
            let known = containers.is_empty() || containers.iter().any(|held| held.contains(&id));
            let callable = target
                .files()
                .iter()
                .any(|file| same_family(&file.path, &path));
            if bits & flags::TEST == 0 || placed || !known || !callable {
                continue;
            }
            let mut named = false;
            let read = self.scan(target, reading, id, &path, |_| named = true)?;
            match read {
                Some(FileRead::Refused | FileRead::Failed) => {
                    self.incomplete.unreadable_source = true;
                }
                Some(FileRead::Done { partial: true, .. }) if !named => {
                    self.incomplete.partial_source = true;
                }
                Some(FileRead::Done { .. } | FileRead::Absent) | None => {}
            }
            if named {
                let mut chain = chain.to_vec();
                chain.push(id);
                out.push(Sighting { id, path, chain });
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// The files naming the type that holds each member of `target`.
    fn containers(&self, target: &TargetOf) -> Result<Vec<HashSet<i64>>> {
        let mut out = Vec::new();
        for symbol in target.symbols() {
            let (member, scopes) = symbol_scope(self.snapshot, symbol)?;
            if let Some(container) = scopes.last().filter(|_| member) {
                let mut held = HashSet::new();
                if let Some(token) = self.snapshot.token_id(container)? {
                    held.extend(
                        self.snapshot
                            .read_postings(token)?
                            .into_iter()
                            .map(|(f, _)| f),
                    );
                }
                out.push(held);
            }
        }
        Ok(out)
    }

    fn scan(
        &self,
        target: &TargetOf,
        reading: Reading,
        file: i64,
        path: &str,
        mut hit: impl FnMut(u32),
    ) -> Result<Option<FileRead>> {
        let (Some(root), Some(symbol)) = (self.root, target.symbols().first()) else {
            return Ok(None);
        };
        let (profile, qualifiers) = match reading {
            Reading::Loose => (TargetProfile::Value, HashSet::new()),
            Reading::Strict => scan_profile(self.snapshot, target)?,
        };
        let own_name = [symbol.name.clone()];
        let spec = RefScanSpec {
            names: &decode_scan_names(&own_name, &symbol.name, true),
            profile,
            declarations: &HashSet::new(),
            expected_qualifiers: &qualifiers,
            kinds: &[],
        };
        let name_only = reading == Reading::Strict;
        Ok(Some(scan_ref_file(
            root,
            path,
            file,
            name_only,
            &spec,
            |line, _, _| hit(line),
        )))
    }

    fn file(&self, id: i64) -> Result<(String, u32)> {
        Ok(self
            .snapshot
            .connection()
            .prepare_cached("SELECT path, flags FROM files WHERE id=?1")?
            .query_row([id], |row| {
                Ok((row.get(0)?, row.get::<_, Option<u32>>(1)?.unwrap_or(0)))
            })?)
    }
}
