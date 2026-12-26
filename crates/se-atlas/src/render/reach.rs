//! What a diff reaches, kept short. Its next step is the lines it broke,
//! listed before this; so its callers and its tests are paths alone, ready to
//! open or run, and what is only connected through other code is a count.
use super::pages::{covered, dependent_relation, record};
use super::*;
use std::collections::BTreeSet;

/// Files one list names.
const FILES: usize = 12;
/// Tests that only reach a change through other code: enough to run when
/// none names it, a hint when some do.
const FAR_TESTS: usize = 4;
const MAYBE: &str = "maybe (through other code, or by name alone):\n";
/// Steps from a change past which a file is a guess.
pub(super) const NEAR: usize = 1;

/// How the page of one diff is read.
pub(super) struct View<'a> {
    /// False when the diff changed nothing, so no target was walked, or
    /// changed a test itself, so an empty list would read as untested.
    pub targeted: bool,
    /// Files already listed with their lines.
    pub listed: BTreeSet<&'a str>,
}

pub(super) fn hops(row: &Dependent) -> usize {
    row.hops.len() + row.file_hops.len()
}

fn path_line(row: &Dependent) -> String {
    let path = escape(row.pointer.path.as_str());
    format!("{path}{}\n", pointer::freshness(row.pointer.freshness))
}

/// Test files by how they reach a target.
#[derive(Default)]
pub(super) struct Tests<'a> {
    /// The defining file, whose tests stand in it.
    pub inline: Vec<&'a Dependent>,
    pub near: Vec<&'a Dependent>,
    /// Through other code, or by name alone.
    pub far: Vec<&'a Dependent>,
}

impl Tests<'_> {
    pub fn is_empty(&self) -> bool {
        self.inline.is_empty() && self.near.is_empty() && self.far.is_empty()
    }

    pub fn inline(&self, out: &mut String) {
        for test in &self.inline {
            out.push_str(&path_line(test).replace('\n', " (inline tests)\n"));
        }
    }

    /// The near ones, then a few far ones when `named` says that no nearer
    /// test is known, then a count of the rest.
    pub fn others(&self, out: &mut String, named: bool) {
        for test in self.near.iter().take(FILES) {
            out.push_str(&path_line(test));
        }
        let named = named || !self.near.is_empty();
        let shown = if named {
            0
        } else {
            FAR_TESTS.min(self.far.len())
        };
        if shown > 0 {
            out.push_str(MAYBE);
            for test in self.far.iter().take(shown) {
                out.push_str(&path_line(test));
            }
        }
        let rest = self.far.iter().skip(shown);
        let alike = rest.filter(|test| test.has_name_only_hop()).count();
        let rest = self.near.len().saturating_sub(FILES) + self.far.len() - shown - alike;
        if rest > 0 {
            let s = if rest == 1 { " reaches" } else { "s reach" };
            out.push_str(&format!(
                "  +{rest} more test file{s} it through other code\n"
            ));
        }
        if alike > 0 {
            let s = if alike == 1 {
                " only holds"
            } else {
                "s only hold"
            };
            out.push_str(&format!("  +{alike} more test file{s} the same name\n"));
        }
    }
}

/// The callers, dependents and tests of a diff, and what is left out.
pub(super) fn reach(
    answer: &Answer<Read<Impact>>,
    value: &Impact,
    view: &View<'_>,
    surface: Surface,
) -> String {
    let mut out = String::new();
    let (mut callers, mut dependents) = (Vec::new(), Vec::new());
    let (mut through, mut unproven) = (0usize, 0usize);
    let known = |row: &&Dependent| view.listed.contains(row.pointer.path.as_str());
    for row in value.dependents.iter().filter(|row| !known(row)) {
        match dependent_relation(row) {
            Some(DependentRelation::Caller) => callers.push(row),
            None if hops(row) <= NEAR => dependents.push(row),
            Some(DependentRelation::PossibleCaller) => unproven += 1,
            Some(DependentRelation::Indirect) | None => through += 1,
        }
    }
    for (heading, rows) in [("callers:\n", callers), ("dependents:\n", dependents)] {
        if !rows.is_empty() {
            out.push_str(heading);
        }
        for row in rows.iter().take(FILES) {
            out.push_str(&path_line(row));
        }
        through += rows.len().saturating_sub(FILES);
    }
    let mut tests = Tests::default();
    for test in &value.tests {
        // Listed with its lines above, it uses what changed.
        let list = if known(&test) {
            &mut tests.near
        } else if hops(test) == 0 {
            &mut tests.inline
        } else if hops(test) <= NEAR && !test.has_name_only_hop() {
            &mut tests.near
        } else {
            &mut tests.far
        };
        list.push(test);
    }
    if !tests.is_empty() {
        out.push_str("possible tests:\n");
        tests.inline(&mut out);
        tests.others(&mut out, false);
    }
    for hit in &value.records {
        out.push_str(&record(hit));
        out.push('\n');
    }
    let ask = match surface {
        Surface::Cli => "--json",
        Surface::Tool => "format \"json\"",
    };
    let files = |count: usize| if count == 1 { "file" } else { "files" };
    let mut left = Vec::new();
    if through > 0 {
        let more = files(through);
        left.push(format!(
            "{through} more {more} connected through other code"
        ));
    }
    if unproven > 0 {
        let more = files(unproven);
        left.push(format!("{unproven} {more} that only use the same name"));
    }
    if !left.is_empty() {
        out.push_str(&format!(
            "[not listed: {}; {ask} names them]\n",
            left.join(", ")
        ));
    }
    if view.targeted && tests.is_empty() {
        out.push_str(if covered(answer, value) {
            "tests: none reach this target\n"
        } else {
            "tests: none found, but not everything was checked\n"
        });
    }
    if out.is_empty() {
        out.push_str("nothing else reached\n");
    }
    out
}
