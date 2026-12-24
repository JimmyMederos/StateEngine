//! Who uses an inspect target: its callers' lines, then the tests that name
//! it, then the tests that only reach it, and one count for everything
//! further off. A file listed by its lines is never listed again by name.
use super::pages::{MAYBE, available, covered, record, row, whole};
use super::reach::{NEAR, Tests, hops};
use super::rows::{Limits, Row, count, list};
use super::*;
use crate::index::extract::covers::is_test_path;
use se_types::Page;
use std::collections::{BTreeMap, BTreeSet};

/// Uses shown with their code, and under one file once there are more.
const USES: Limits = Limits {
    rows: 20,
    per_file: 4,
    room: 4096,
    places: 600,
};
const TEST_USES: Limits = Limits {
    rows: 6,
    per_file: 2,
    room: 1024,
    places: 400,
};
const LOOSE_USES: Limits = Limits {
    rows: 3,
    per_file: 2,
    room: 512,
    places: 300,
};
/// The nearest of all lines that say the name, where none is a certain use.
const OTHER_LINES: Limits = Limits {
    rows: 8,
    per_file: 4,
    ..TEST_USES
};
/// Files listed by name alone in one block.
const FILES: usize = 8;

/// The parts of an inspect answer this block reads.
pub(super) struct Uses<'a> {
    pub refs: &'a Answer<Read<Page<ReferenceHit>>>,
    pub impact: &'a Answer<Read<Impact>>,
    /// The file that defines the target, whose inline tests stand in it.
    pub home: Option<&'a RelativePath>,
    /// A file target: which of its names an import takes is worth its line.
    pub file: bool,
    /// Its calls are traced: when all were, a file without one makes none.
    pub traced: bool,
}

/// The uses and tests, and what the packet's closing line adds for the rest.
/// Each `shrink` halves every list, for a budget the whole block overflows.
pub(super) fn uses(parts: &Uses<'_>, surface: Surface, shrink: u32) -> (String, Option<String>) {
    let mut out = String::new();
    let found = match available(&parts.refs.data) {
        Ok(found) => Some(found),
        Err(text) => {
            out.push_str(&format!("uses: {text}"));
            None
        }
    };
    let impact = match available(&parts.impact.data) {
        Ok(impact) => Some(impact),
        Err(text) if out.ends_with(&text) => None,
        Err(text) => {
            out.push_str(&format!("tests: {text}"));
            None
        }
    };
    let mut seen = BTreeSet::new();
    let lines = found.map_or_else(Lines::default, |found| Lines::new(found, impact, parts));
    if let Some(found) = found {
        if lines.code.is_empty() && unfollowed(&parts.refs.index) {
            out.push_str(&format!("# cannot tell who uses it: {UNFOLLOWED}\n"));
        } else {
            lines.callers(&mut out, found, surface, shrink);
        }
        seen.extend(lines.all().map(|row| row.path));
        seen.extend(lines.imports.keys());
    }
    let Some(impact) = impact else {
        return (out, None);
    };
    let known = lines.loose.iter().map(|row| row.path);
    let known: BTreeSet<&str> = seen.iter().copied().chain(known).collect();
    let told = lines.all && lines.all().next().is_some();
    let caveat = found.map(|found| Caveat::new(whole(found), &parts.refs.index.coverage));
    let seen_all = caveat.as_ref().is_some_and(Caveat::sees_all);
    let whole = parts.traced && seen_all;
    let more = further(impact, (&known, told, whole), &mut out, surface);
    lines.tests(&mut out, parts.impact, impact, &seen, shrink);
    if let Some(caveat) = caveat.filter(|_| !unfollowed(&parts.refs.index)) {
        let more = found.is_some_and(|found| found.next().is_some());
        if !lines.loose.is_empty() && !lines.code.is_empty() {
            out.push_str(MAYBE);
            // Once all that can hold a use was read, the nearest will do.
            let near = lines.loose.get(..LOOSE_USES.rows).filter(|_| seen_all);
            let near = near.unwrap_or(&lines.loose);
            let listed = list(&mut out, near, LOOSE_USES.shrunk(shrink));
            lines.rest(&mut out, listed.total(), more, surface);
        }
        if lines.unread.is_none() {
            out.push_str(&caveat.line(&[]));
        }
    }
    for hit in &impact.records {
        out.push_str(&record(hit));
        out.push('\n');
    }
    (out, more)
}

/// Reference rows by what they tell.
#[derive(Default)]
struct Lines<'a> {
    code: Vec<Row<'a>>,
    tests: Vec<Row<'a>>,
    /// Same name, nothing more.
    loose: Vec<Row<'a>>,
    /// How many lines say the name.
    said: Option<String>,
    /// The file and line of each import that only brings the name in.
    imports: BTreeMap<&'a str, u32>,
    /// Every line that uses the target was read, so a file without one
    /// reaches it only through other code.
    all: bool,
    /// How far it read, where the headline says that.
    unread: Option<String>,
}

impl<'a> Lines<'a> {
    fn new(found: &'a Page<ReferenceHit>, impact: Option<&'a Impact>, parts: &Uses<'a>) -> Self {
        let home = parts.home.map(|path| path.as_str());
        // A file of tests by content, whatever it is called.
        let tests: BTreeSet<&str> = impact
            .into_iter()
            .flat_map(|impact| &impact.tests)
            .map(|test| test.pointer.path.as_str())
            .filter(|path| Some(*path) != home)
            .collect();
        let is_test = |site: &Reference| {
            let path = site.site.path.as_str();
            let by_path = is_test_path(path) || tests.contains(path);
            site.in_test.unwrap_or(by_path)
        };
        let caveat = Caveat::new(whole(found), &parts.refs.index.coverage);
        let mut out = Self {
            all: caveat.sees_all(),
            said: caveat.said(),
            ..Self::default()
        };
        for hit in found.items() {
            let ReferenceHit::Code(site) = hit else {
                continue;
            };
            let row = row(site);
            if site.accuracy == Accuracy::NameOnly {
                out.loose.push(row);
            } else if site.kind == ReferenceKind::Import && !parts.file {
                let line = row.line.unwrap_or_default();
                out.imports.entry(row.path).or_insert(line);
            } else if is_test(site) {
                out.tests.push(row);
            } else {
                out.code.push(row);
            }
        }
        let imports = &out.imports;
        for row in out.code.iter_mut().chain(&mut out.tests) {
            row.note.import = imports.get(row.path).copied();
        }
        // An import is the use itself where nothing else in the file is.
        let used: BTreeSet<&str> = out.all().map(|row| row.path).collect();
        for hit in found.items() {
            if let ReferenceHit::Code(site) = hit
                && site.kind == ReferenceKind::Import
                && site.accuracy != Accuracy::NameOnly
                && !parts.file
                && !used.contains(site.site.path.as_str())
            {
                let row = row(site);
                let rows = if is_test(site) {
                    &mut out.tests
                } else {
                    &mut out.code
                };
                rows.push(row);
            }
        }
        // What is certain comes first, so it is all listed once more is.
        out.all &= found.next().is_none() || !out.loose.is_empty();
        let headline = out.code.is_empty() && out.said.is_none();
        out.unread = caveat.reach().filter(|_| headline);
        out
    }

    fn all(&self) -> impl Iterator<Item = &Row<'a>> {
        self.code.iter().chain(&self.tests)
    }

    /// `# used by …` and the callers' lines.
    fn callers(&self, out: &mut String, found: &Page<ReferenceHit>, surface: Surface, shrink: u32) {
        let files = |rows: &[Row<'_>]| {
            let paths: BTreeSet<&str> = rows.iter().map(|row| row.path).collect();
            paths.len() as u64
        };
        let more = found.next().is_some() && self.loose.is_empty();
        if self.code.is_empty() {
            let place = match self.tests.is_empty() {
                true => "",
                false => " outside tests",
            };
            out.push_str(&match (&self.said, &self.unread, more) {
                (Some(said), ..) => format!("# no certain uses{place}; {said}\n"),
                (None, Some(unread), _) => {
                    format!("# cannot tell who uses it{place}: {unread}\n")
                }
                (None, None, true) => {
                    format!("# cannot tell who uses it{place}: not every use was listed\n")
                }
                (None, None, false) => format!("# no uses found{place}{UNSEEN}\n"),
            });
            let listed = list(out, &self.loose, OTHER_LINES.shrunk(shrink));
            let more = found.next().is_some() && !self.loose.is_empty();
            self.rest(out, listed.total(), more, surface);
            return;
        }
        let total = count(self.code.len() as u64, files(&self.code), more);
        let said = self.said.as_ref();
        let said = said.map_or(String::new(), |said| format!(" ({said})"));
        out.push_str(&format!("# used by {total}{said}\n"));
        let listed = list(out, &self.code, USES.shrunk(shrink));
        let rest = self.code.len() - listed.total();
        if rest > 0 || more {
            let ask = section(InspectSection::Refs, surface);
            let floor = match (rest, more) {
                (0, _) => "more lines".to_owned(),
                (_, true) => format!("+{rest} or more lines"),
                (_, false) => format!("+{rest} more lines"),
            };
            out.push_str(&format!("  {floor}: {ask}\n"));
        }
    }

    /// How to see the lines that only say the name past the `listed` ones.
    fn rest(&self, out: &mut String, listed: usize, more: bool, surface: Surface) {
        if more || self.loose.len() > listed {
            let ask = section(InspectSection::Refs, surface);
            out.push_str(&format!("  the rest: {ask}\n"));
        }
    }

    /// The tests that name the target with their lines, then by path those
    /// that reach it: near ones first, far ones as a few and a count.
    fn tests(
        &self,
        out: &mut String,
        answer: &Answer<Read<Impact>>,
        impact: &Impact,
        seen: &BTreeSet<&str>,
        shrink: u32,
    ) {
        let mut tests = Tests::default();
        for test in &impact.tests {
            if hops(test) == 0 {
                let path = test.pointer.path.as_str();
                if self.tests.iter().all(|row| row.path != path) {
                    tests.inline.push(test);
                }
            } else if !seen.contains(test.pointer.path.as_str()) {
                // Every line that uses the target was read, and this file
                // has none.
                let near = !self.all && hops(test) <= NEAR && !test.has_name_only_hop();
                let list = if near {
                    &mut tests.near
                } else {
                    &mut tests.far
                };
                list.push(test);
            }
        }
        if self.tests.is_empty() && tests.is_empty() {
            out.push_str(if covered(answer, impact) {
                "# tests: none reach this target\n"
            } else {
                "# tests: none found, but not everything was checked\n"
            });
            return;
        }
        out.push_str("# tests\n");
        tests.inline(out);
        let listed = list(out, &self.tests, TEST_USES.shrunk(shrink));
        let rest = self.tests.len() - listed.total();
        if rest > 0 {
            out.push_str(&format!("  +{rest} more test lines\n"));
        }
        tests.others(out, !self.tests.is_empty());
    }
}

/// Files that call the target but whose lines the page did not reach, then
/// how many more are only connected to it. When every line that uses the
/// target was `told`, those reach it through the callers shown and are not
/// worth another question; when the `whole` of its calls was traced, no file
/// has one that is not listed.
fn further(
    impact: &Impact,
    (seen, told, whole): (&BTreeSet<&str>, bool, bool),
    out: &mut String,
    surface: Surface,
) -> Option<String> {
    let mut callers = Vec::new();
    let mut beyond = impact.omitted_frontier;
    for row in &impact.dependents {
        let direct = match row.relation {
            Some(DependentRelation::Caller) => true,
            None => !row.has_name_only_hop() && row.file_hops.len() <= NEAR,
            Some(DependentRelation::PossibleCaller | DependentRelation::Indirect) => false,
        };
        let path = row.pointer.path.as_str();
        if seen.contains(path) {
            continue;
        }
        if direct && !whole {
            callers.push(path);
        } else {
            beyond += 1;
        }
    }
    if !callers.is_empty() {
        out.push_str("also used in:\n");
        for path in callers.iter().take(FILES) {
            out.push_str(&format!("{}\n", escape(path)));
        }
        beyond += callers.len().saturating_sub(FILES) as u64;
    }
    if told && callers.len() <= FILES {
        return None;
    }
    let ask = section(InspectSection::Impact, surface);
    let floor = if impact.frontier_count_complete {
        ""
    } else {
        "+"
    };
    match beyond {
        0 if floor.is_empty() => None,
        0 => Some(format!("more files may depend on it ({ask})")),
        1 => Some(format!(
            "1{floor} more file may depend on it or test it through others ({ask})"
        )),
        _ => Some(format!(
            "{beyond}{floor} more files may depend on it or test it, mostly through others ({ask})"
        )),
    }
}

/// How this surface asks for one whole section.
pub(super) fn section(section: InspectSection, surface: Surface) -> String {
    match surface {
        Surface::Cli => format!("--section {}", section.name()),
        Surface::Tool => format!("section \"{}\"", section.name()),
    }
}
