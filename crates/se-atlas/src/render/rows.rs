//! Lines of code under one header per file: the path is said once, the
//! function around a line once per run of lines in it, and what no longer
//! fits still keeps its line numbers.
use super::{escape, pointer::freshness};
use se_types::code::*;
use std::fmt::Write as _;

/// One line of code to list.
#[derive(Clone, Copy)]
pub(super) struct Row<'a> {
    pub path: &'a str,
    pub line: Option<u32>,
    /// The function or type the line sits in.
    pub within: Option<&'a str>,
    /// What kind of use it is, when its code alone does not say.
    pub tag: &'static str,
    pub text: &'a str,
    /// What the path's header adds, the same for every row of the file.
    pub note: Note<'a>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Note<'a> {
    /// The defining file it reaches, when the target names several.
    pub of: Option<&'a str>,
    pub stale: Option<SnapshotFreshness>,
    /// The line that imports what the rows use.
    pub import: Option<u32>,
}

impl<'a> Row<'a> {
    /// The function around the line, unless the line itself declares it.
    fn holder(&self) -> Option<&'a str> {
        self.within.filter(|name| {
            let mut found = self.text.match_indices(name);
            !found.any(|(at, _)| {
                let before = self.text.get(..at).unwrap_or_default();
                let after = self.text.get(at + name.len()..).unwrap_or_default();
                let word = |c: char| c.is_alphanumeric() || c == '_';
                let declared = before.ends_with(' ') && {
                    let word = before.split_whitespace().next_back().unwrap_or_default();
                    DECLARES.contains(&word)
                };
                let assigned = before.trim().is_empty()
                    && after.trim_start().starts_with([':', '='])
                    && !after.trim_start().starts_with("==");
                !after.starts_with(word) && (declared || assigned)
            })
        })
    }
}

/// Words that a declared name follows.
const DECLARES: [&str; 12] = [
    "fn",
    "def",
    "function",
    "func",
    "fun",
    "class",
    "struct",
    "enum",
    "interface",
    "trait",
    "const",
    "static",
];

impl Note<'_> {
    fn text(self) -> String {
        let mut out = self
            .stale
            .map_or_else(String::new, |state| freshness(state).to_owned());
        if let Some(of) = self.of {
            let _ = write!(out, " (uses the one in {})", escape(of));
        }
        if let Some(line) = self.import {
            let _ = write!(out, " (import L{line})");
        }
        out
    }
}

/// How much of a listing was written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Listed {
    /// Rows shown with their code.
    pub shown: usize,
    /// Rows after those named by file and line number only.
    pub placed: usize,
}

impl Listed {
    pub fn total(self) -> usize {
        self.shown + self.placed
    }
}

/// How much of a listing to write.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    /// Rows shown with their code, in all and under one file.
    pub rows: usize,
    pub per_file: usize,
    /// Bytes for those, and then for line numbers alone.
    pub room: usize,
    pub places: usize,
}

impl Limits {
    pub const ALL: Self = Self {
        rows: usize::MAX,
        per_file: usize::MAX,
        room: usize::MAX,
        places: usize::MAX,
    };

    /// Halved `times` over.
    pub fn shrunk(self, times: u32) -> Self {
        let less = |n: usize| n.checked_shr(times).unwrap_or(0);
        Self {
            rows: less(self.rows),
            per_file: less(self.per_file),
            room: less(self.room),
            places: less(self.places),
        }
    }
}

/// Write `rows`, whose files stand together, into `out`: with their code
/// first, then by line number alone.
pub(super) fn list(out: &mut String, rows: &[Row<'_>], limits: Limits) -> Listed {
    let limit = out.len().saturating_add(limits.room);
    let mut listed = Listed::default();
    let files = rows.chunk_by(|a, b| (a.path, a.note) == (b.path, b.note));
    for file in files.clone() {
        let left = limits.rows.saturating_sub(listed.shown);
        let Some(first) = file.first().filter(|_| left > 0) else {
            break;
        };
        // One more line of code is no longer than saying where it is.
        let most = if file.len() <= limits.per_file.saturating_add(1) {
            left
        } else {
            left.min(limits.per_file)
        };
        let mut text = format!("{}{}\n", escape(first.path), first.note.text());
        let mut shown = 0;
        for run in file
            .get(..most.min(file.len()))
            .unwrap_or_default()
            .chunk_by(|a, b| a.holder() == b.holder())
        {
            let lines = run_lines(run);
            if out.len() + text.len() + lines.len() > limit {
                break;
            }
            text.push_str(&lines);
            shown += run.len();
        }
        if shown == 0 {
            break;
        }
        out.push_str(&text);
        listed.shown += shown;
        let rest = file.get(shown..).unwrap_or_default();
        if !rest.is_empty() {
            let also = format!("  also {}\n", numbers(rest));
            if out.len() + also.len() > limit {
                break;
            }
            out.push_str(&also);
            listed.placed += rest.len();
        }
    }
    let limit = out.len().saturating_add(limits.places);
    for file in rows
        .get(listed.total()..)
        .unwrap_or_default()
        .chunk_by(|a, b| a.path == b.path)
    {
        let Some(first) = file.first() else { continue };
        let text = format!("{} {}\n", escape(first.path), numbers(file));
        if out.len() + text.len() > limit {
            break;
        }
        out.push_str(&text);
        listed.placed += file.len();
    }
    listed
}

/// Lines of one function: its name once, before one line or over several.
fn run_lines(run: &[Row<'_>]) -> String {
    let mut out = String::new();
    let within = run.first().and_then(Row::holder).map(escape);
    let nested = within.as_ref().filter(|_| run.len() > 1);
    if let Some(within) = nested {
        let _ = writeln!(out, "  in {within}:");
    }
    for row in run {
        let place = row
            .line
            .map_or_else(String::new, |line| format!("L{line} "));
        let code = escape(row.text);
        let tag = row.tag;
        let _ = match &within {
            None => writeln!(out, "  {place}{tag}{code}"),
            Some(_) if nested.is_some() => writeln!(out, "    {place}{tag}{code}"),
            Some(within) => writeln!(out, "  {place}in {within}: {tag}{code}"),
        };
    }
    out
}

fn numbers(rows: &[Row<'_>]) -> String {
    let lines = rows.iter().filter_map(|row| row.line);
    let lines: Vec<String> = lines.map(|line| format!("L{line}")).collect();
    lines.join(", ")
}

/// `1 line in 1 file`, with a `+` when there may be more.
pub(super) fn count(lines: u64, files: u64, at_least: bool) -> String {
    let more = if at_least { "+" } else { "" };
    let s = |n: u64| if n == 1 { "" } else { "s" };
    format!("{lines}{more} line{} in {files} file{}", s(lines), s(files))
}
