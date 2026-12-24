//! Compact text is budgeted as UTF-8 and escapes source/record terminal
//! controls, BiDi and invisible characters through the shared sanitizer.
mod coverage;
mod diff;
mod find;
mod inspect;
mod members;
mod names;
mod pages;
mod pointer;
mod reach;
mod rows;
mod trace;
mod uses;
use crate::errors::{AtlasResult, capacity};
use crate::query::trace::MANY;
use crate::search::Signal;
pub use coverage::coverage;
pub use diff::{Beside, fit_report, impact_report};
pub use find::{hit_line, search};
pub use inspect::{INSPECT_SINGLE_RESERVE, InspectSections, Surface, focus, inspect, map};
pub use pages::{
    changes, drop_impact_rows, fewest_dropped, fit_impact, impact, impact_rows, outline, refs,
};
use pointer::{extent, location, pointer};
use se_types::{OmissionReason, Read, code::*, terminal};
pub use trace::trace;
/// Hits shown under one file; the rest of that file's hits on the page are
/// counted, so one noisy file cannot fill the screen.
pub const HITS_PER_FILE: usize = 3;
/// The longest worktree folder an index line shows in full.
const WORKTREE_BYTES: usize = 256;
/// One line of untrusted text: controls, BiDi and invisible characters escaped.
pub fn escape(text: &str) -> String {
    terminal::line(text).into_owned()
}
/// `--full` source keeps its lines and tabs (CRLF read as LF); every other
/// control, BiDi and invisible character is still shown escaped.
pub fn escape_body(text: &str) -> String {
    terminal::text(&text.replace("\r\n", "\n")).into_owned()
}
/// The continuation line: the token to repeat the same request with, named
/// as the reader's surface spells it.
fn more(cursor: &str, surface: Surface) -> String {
    match surface {
        Surface::Cli => format!("more: --cursor {}\n", escape(cursor)),
        Surface::Tool => format!("more: cursor {}\n", escape(cursor)),
    }
}
pub fn resume(code: &ResumeCode) -> AtlasResult<String> {
    let mut output = format!("code {:?}", code.state);
    for item in &code.items {
        match item {
            ResumeChange::File {
                pointer,
                kinds,
                changes,
                author,
                late_attribution,
                baseline_reset,
                ..
            } => {
                output.push_str(&format!(
                    "\n{} {:?} ×{}",
                    self::pointer(pointer),
                    kinds,
                    changes
                ));
                if let Some((_, name)) = author.agent() {
                    output.push_str(&format!(" by {}", escape(name)));
                }
                if *late_attribution {
                    output.push_str(" [late attribution]");
                }
                if *baseline_reset {
                    output.push_str(" [baseline reset]");
                }
            }
            ResumeChange::Bulk(bulk) => output.push_str(&format!(
                "\nrepository activity: {} files {:?}{}",
                bulk.files,
                bulk.reason,
                if bulk.complete { "" } else { " [incomplete]" }
            )),
        }
    }
    if code.unattributed_omitted.is_some_and(|n| n > 0) {
        output.push_str(&format!(
            "\nunattributed: {}",
            code.unattributed_omitted.unwrap_or(0)
        ));
    }
    if !code.complete {
        output.push_str("\n[summary incomplete]");
    }
    if let Some(cursor) = &code.omitted_since {
        output.push_str(&format!("\natlas changes --since {}", cursor.as_str()));
    }
    if output.len() > 600 {
        return Err(capacity(
            "Atlas resume context bytes",
            output.len() as u64,
            600,
        ));
    }
    Ok(output)
}
/// An empty page: honest when complete, otherwise a gap with a next step.
fn none(complete: bool) -> &'static str {
    if complete {
        "no matches\n"
    } else {
        "no matches in what was read; there may be more\n"
    }
}
/// What an answer about uses cannot promise, to be said once: how far it
/// read, and how many lines say the name with nothing that ties them to what
/// was asked about.
struct Caveat<'a> {
    read: bool,
    coverage: &'a Coverage,
}

impl<'a> Caveat<'a> {
    /// `complete` is false too when some of the lines are tied to nothing.
    fn new(complete: bool, coverage: &'a Coverage) -> Self {
        let read = coverage.untied_lines.is_some() && coverage.reasons.is_empty();
        Self {
            read: complete || read,
            coverage,
        }
    }

    /// Whether every file that can hold a use was read.
    fn sees_all(&self) -> bool {
        self.read || matches!(self.coverage.type_read, Some((_, 0)))
    }

    /// How far it read, when that was not everywhere.
    fn reach(&self) -> Option<String> {
        match &self.coverage.type_read {
            _ if self.read => None,
            Some((ty, 0)) => Some(format!("every file that names {} was read", escape(ty))),
            Some((ty, 1)) => Some(format!("1 file that names {} was not read", escape(ty))),
            Some((ty, n)) => Some(format!("{n} files that name {} were not read", escape(ty))),
            None => Some("not every file was read".to_owned()),
        }
    }

    /// `82 lines`, `100+ other lines`: a floor when some file was not read.
    fn lines(&self, lines: u64, word: &str) -> String {
        let floor = !self.read || lines >= MANY as u64;
        let lines = lines.min(MANY as u64);
        match (lines, floor) {
            (1, false) => format!("1 {word}line"),
            (_, false) => format!("{lines} {word}lines"),
            (_, true) => format!("{lines}+ {word}lines"),
        }
    }

    /// All of it on a line of its own, then what is `further` left out; empty
    /// when there is nothing to say.
    fn line(&self, further: &[&str]) -> String {
        let mut parts: Vec<String> = self.reach().into_iter().collect();
        match self.coverage.untied_lines {
            Some(lines) => {
                let (lines, says) = (self.lines(lines, "other "), lines == 1 && self.read);
                let says = if says { "says" } else { "say" };
                parts.push(format!("{lines} {says} this name, not tied to it"));
            }
            None if self.read => {}
            None => parts.push("there may be more uses".to_owned()),
        }
        if let Some(lines) = self.coverage.said_lines {
            let lines = self.lines(lines, "");
            parts.push(format!(
                "the name also stands on {lines} in a string, a template or settings, or as a parameter"
            ));
        }
        parts.extend(further.iter().map(|part| (*part).to_owned()));
        match parts.is_empty() {
            true => String::new(),
            false => format!("[{}]\n", parts.join("; ")),
        }
    }
}
const UNFOLLOWED: &str = "Atlas does not follow what uses this kind of file";
/// Whether an answer about uses is empty because of the kind of file it is
/// about, which reading more or asking again cannot change.
fn unfollowed(index: &IndexSummary) -> bool {
    let reasons = &index.coverage.reasons;
    reasons.contains(&CoverageReason::UnresolvedImport)
}
/// `index` for the footer of an answer whose [`Caveat`] says how far it read.
fn said_above(index: &IndexSummary) -> IndexSummary {
    let mut index = index.clone();
    let reasons = &mut index.coverage.reasons;
    reasons.retain(|reason| *reason != CoverageReason::TimeLimit);
    index
}
/// One plain line: index state, file count, and any gap a reader should weigh.
fn footer(index: &IndexSummary) -> String {
    let state = match &index.state {
        IndexState::Current => "current",
        IndexState::Partial { .. } => "partial",
        IndexState::Disabled => "disabled",
        IndexState::NotBuilt => "not built",
        IndexState::Dormant => "dormant",
        IndexState::Absent => "absent",
        IndexState::Opening => "opening",
        IndexState::ColdIndexing { .. } => "indexing",
        IndexState::Updating { .. } => "updating",
        IndexState::VerificationNeeded { .. } => "verification needed",
        IndexState::Suspended { .. } => "suspended",
        IndexState::Unreadable { .. } => "unreadable",
        IndexState::Draining => "draining",
        IndexState::Closed => "closed",
    };
    let c = &index.coverage;
    let mut line = match &index.state {
        IndexState::ColdIndexing {
            discovered_files: 0,
            ..
        } => format!("index: {state} · still listing files"),
        IndexState::ColdIndexing {
            discovered_files, ..
        } => format!(
            "index: {state} · {} of {discovered_files} files so far",
            c.indexed_files
        ),
        _ => format!("index: {state} · {} files", c.indexed_files),
    };
    if let IndexState::Suspended { reason } = &index.state {
        line.push_str(&format!(" · {}", escape(&reason.message())));
    }
    for (count, what) in [
        (c.stale_files, "stale"),
        (c.partial_files + c.failed_files, "incomplete"),
        (c.deferred_files, "skipped"),
    ] {
        if count > 0 {
            line.push_str(&format!(" · {count} {what}"));
        }
    }
    for reason in &c.reasons {
        line.push_str(match reason {
            CoverageReason::TimeLimit => " · deadline reached",
            CoverageReason::StaleSnapshot => " · unverified snapshot",
            CoverageReason::ChangedDuringRead => " · source changed during the read",
            CoverageReason::ReadFailure => " · some files unreadable",
            CoverageReason::SourceBytesLimit => " · extraction cap hit",
            CoverageReason::RetentionGap => " · retained since the oldest kept change",
            _ => continue,
        });
    }
    // Named on every answer: this folder, not the project's own checkout.
    if let Some(worktree) = &index.worktree {
        line.push_str(" · worktree ");
        line.push_str(&terminal::preview_line(&worktree.path, WORKTREE_BYTES, "…"));
    }
    line.push('\n');
    line
}

fn oid(id: &GitObjectId) -> String {
    let bytes = match id {
        GitObjectId::Sha1(v) => v.as_slice(),
        GitObjectId::Sha256(v) => v.as_slice(),
    };
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
