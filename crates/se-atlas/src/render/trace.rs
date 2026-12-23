//! A call trace as text: callers or calls as an indented tree, and ways from
//! one function to another as numbered steps. Each line is a place to open,
//! the function there and the code that makes the call.
use super::{
    escape, footer,
    inspect::Surface,
    pages::{available, fewest_dropped},
    rows::{Limits, Note, Row, list},
    unfollowed,
};
use crate::{
    errors::{AtlasResult, capacity},
    query::trace::{MAX_DEPTH, understood},
};
use se_types::{Read, code::*};
use std::{collections::HashSet, fmt::Write as _};

const UNFOLLOWED: &str = "Atlas does not follow imports in this kind of file";
/// Most characters of a code line shown beside a call.
const CODE: usize = 110;
/// Names listed where a count stands for the rest.
const NAMED: usize = 4;

pub fn trace(answer: &Answer<Read<Trace>>, max: usize, surface: Surface) -> AtlasResult<String> {
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => return bounded(text + &footer(&answer.index), max),
    };
    let text = |cut: usize| {
        let mut out = String::new();
        let shown = Shown {
            value,
            told: !unfollowed(&answer.index),
            so_far: so_far(&answer.index.coverage.reasons, value),
            calls: value.calls.get(..value.calls.len() - cut).unwrap_or(&[]),
            surface,
        };
        match &value.ways {
            Some(TraceWays::Found(ways)) => shown.ways(&mut out, ways),
            Some(TraceWays::None(gap)) => shown.gap(&mut out, gap),
            None => shown.tree(&mut out),
        }
        shown.limits(&mut out, cut as u64 + value.omitted_calls);
        out + &footer(&answer.index)
    };
    // Ways are few and short; only a tree is cut, from its far end inwards.
    let total = match value.ways {
        Some(_) => 0,
        None => value.calls.len(),
    };
    let cut = match text(0).len() <= max {
        true => 0,
        false => fewest_dropped(total, |cut| text(cut).len() <= max),
    };
    bounded(text(cut), max)
}

/// What ends a "none found" that is only so far.
fn so_far(reasons: &[CoverageReason], value: &Trace) -> &'static str {
    let unread = |reason: &CoverageReason| {
        matches!(
            reason,
            CoverageReason::TimeLimit
                | CoverageReason::ReadFailure
                | CoverageReason::ResultLimit
                | CoverageReason::SourceBytesLimit
        )
    };
    if reasons.iter().any(unread) {
        " so far: not every file was read"
    } else if reasons.contains(&CoverageReason::StaleSnapshot) {
        " so far: the latest edits are not indexed yet"
    } else if value.unparsed.is_some() {
        " so far: not every file that holds the name is understood"
    } else {
        ""
    }
}

fn bounded(text: String, max: usize) -> AtlasResult<String> {
    if text.len() > max {
        return Err(capacity(
            "Atlas compact response bytes",
            text.len() as u64,
            max as u64,
        ));
    }
    Ok(text)
}

struct Shown<'a> {
    value: &'a Trace,
    /// Every file followed is of a kind whose calls are followed, so finding
    /// nothing means there is nothing.
    told: bool,
    /// Why finding nothing does not mean there is nothing, when it does not.
    so_far: &'static str,
    calls: &'a [TraceCall],
    surface: Surface,
}

/// The branch being written: what was already opened, what is open now, and
/// the file of the line above, which the next line does not name again.
#[derive(Default)]
struct Branch<'a> {
    opened: HashSet<u32>,
    open: Vec<u32>,
    above: Option<&'a str>,
}

impl<'a> Shown<'a> {
    fn place(&self, at: u32) -> Option<&'a TracePlace> {
        self.value.places.get(at as usize)
    }

    fn is_test(&self, at: u32) -> bool {
        self.place(at)
            .is_some_and(|place| place.role == Some(TraceRole::Test))
    }

    /// Every caller, or every call, of the one end given.
    fn tree(&self, out: &mut String) {
        let (end, callers) = match (&self.value.to, &self.value.from) {
            (Some(end), _) => (end, true),
            (None, Some(end)) => (end, false),
            (None, None) => return,
        };
        let what = if callers { "callers of" } else { "calls from" };
        let _ = writeln!(
            out,
            "{what} {} · depth {}",
            self.titled(end),
            self.value.depth
        );
        if end.declarations > 1 {
            let _ = writeln!(
                out,
                "{} declarations share the name; path:line names one",
                end.declarations
            );
        }
        let (mut quiet, mut tested) = (Vec::new(), Vec::new());
        let mut cut = Vec::new();
        let mut branch = Branch::default();
        branch.opened.extend(&end.places);
        let flat = callers && self.flat(end);
        for &root in &end.places {
            if self.under(root, callers).next().is_none() {
                match self.lost(root, callers) {
                    true => cut.push(root),
                    false => quiet.push(root),
                }
                continue;
            }
            if callers && self.under(root, true).all(|call| self.is_test(call.from)) {
                tested.push(root);
                continue;
            }
            if flat {
                self.listed(out);
                continue;
            }
            let mut depth = 0;
            if end.places.len() > 1 {
                let _ = writeln!(out, "{}", self.at(root));
                branch.above = self.place(root).map(|place| place.path.as_str());
                depth = 1;
            }
            branch.open.push(root);
            self.children(out, root, callers, depth, &mut branch);
            branch.open.pop();
        }
        let known = |at: &u32| {
            self.place(*at)
                .is_none_or(|place| understood(place.path.as_str()))
        };
        let (quiet, untold): (Vec<u32>, Vec<u32>) = quiet.into_iter().partition(known);
        let what = if callers { "callers" } else { "calls" };
        let none = format!("no {what} found{}", self.so_far);
        self.quiet(out, &none, &quiet, end);
        self.quiet(out, &format!("{what} found but cut to fit"), &cut, end);
        let what = if callers {
            "who calls it"
        } else {
            "what it calls"
        };
        self.quiet(
            out,
            &format!("cannot tell {what}: {UNFOLLOWED}"),
            &untold,
            end,
        );
        let (tested, untold): (Vec<u32>, Vec<u32>) = tested.into_iter().partition(known);
        self.quiet(out, "no callers outside tests", &tested, end);
        self.quiet(out, "only tests are known to call it", &untold, end);
        if callers {
            self.tests(out);
        }
        self.further(out, end);
    }

    /// Whether calls of `at` were found and then cut to fit.
    fn lost(&self, at: u32, callers: bool) -> bool {
        self.place(at).is_some_and(|place| place.unfollowed)
            || self.value.calls.iter().any(|call| {
                let near = if callers { call.to } else { call.from };
                near == at
            })
    }

    /// The end's own functions that did not fit.
    fn further(&self, out: &mut String, end: &TraceEnd) {
        if end.omitted > 0 {
            let s = if end.omitted == 1 { "" } else { "s" };
            let _ = writeln!(
                out,
                "{} further function{s} of {} left out to fit: ask about one of them",
                end.omitted,
                escape(&end.name)
            );
        }
    }

    /// Whether every caller listed calls the one end itself.
    fn flat(&self, end: &TraceEnd) -> bool {
        let ([root], 0) = (end.places.as_slice(), end.omitted) else {
            return false;
        };
        let mut listed = self.calls.iter().filter(|call| !self.is_test(call.from));
        listed.all(|call| call.to == *root)
    }

    /// Callers with none of their own to show, under one header per file as
    /// every other answer lists lines of code.
    fn listed(&self, out: &mut String) {
        for certain in [true, false] {
            let wanted = |call: &&TraceCall| call.certain == certain && !self.is_test(call.from);
            let mut lines: Vec<_> = self
                .calls
                .iter()
                .filter(wanted)
                .filter_map(|call| {
                    let from = self.place(call.from)?;
                    let within = format!("{}{}", from.name, self.entry(from, call.from));
                    Some((from.path.as_str(), call, within, shortened(call)))
                })
                .collect();
            lines.sort_by_key(|(path, call, ..)| (*path, call.line));
            if lines.is_empty() {
                continue;
            }
            if !certain {
                out.push_str("maybe (the name fits; the receiver's type is not proven):\n");
            }
            let rows: Vec<Row<'_>> = lines
                .iter()
                .map(|(path, call, within, text)| Row {
                    path,
                    line: Some(call.line),
                    within: Some(within),
                    tag: how(call),
                    text,
                    note: Note::default(),
                    more: 0,
                })
                .collect();
            list(out, &rows, Limits::ALL);
        }
    }

    /// The calls on the far side of `at`.
    fn under(&self, at: u32, callers: bool) -> impl Iterator<Item = &'a TraceCall> {
        self.calls
            .iter()
            .filter(move |call| at == if callers { call.to } else { call.from })
    }

    fn children(
        &self,
        out: &mut String,
        at: u32,
        callers: bool,
        depth: usize,
        branch: &mut Branch<'a>,
    ) {
        for call in self.under(at, callers) {
            let far = if callers { call.from } else { call.to };
            // Tests share one line at the end.
            if callers && self.is_test(far) {
                continue;
            }
            let more = self.under(far, callers).next().is_some();
            let again = match (more, branch.open.contains(&far)) {
                (_, true) => " (cycle)",
                (true, false) if branch.opened.contains(&far) => " (shown elsewhere)",
                _ => "",
            };
            let row = if callers {
                self.caller(call, branch)
            } else {
                self.callee(call)
            };
            let _ = writeln!(out, "{:width$}{row}{again}", "", width = depth * 2);
            if again.is_empty() && more {
                branch.opened.insert(far);
                branch.open.push(far);
                self.children(out, far, callers, depth + 1, branch);
                branch.open.pop();
            }
        }
    }

    /// `path:line caller [entry]: code`, or `L` and the line alone in the
    /// file of the line above.
    fn caller(&self, call: &TraceCall, branch: &mut Branch<'a>) -> String {
        let Some(from) = self.place(call.from) else {
            return String::new();
        };
        let path = from.path.as_str();
        let place = match branch.above.replace(path) == Some(path) {
            true => format!("L{}", call.line),
            false => format!("{}:{}", escape(path), call.line),
        };
        format!(
            "{}{place} {}{}{}",
            doubt(call),
            escape(&from.name),
            self.entry(from, call.from),
            code(call)
        )
    }

    /// Why the function may run with no caller listed. Being exported says so
    /// only where its callers were looked for and none was found.
    fn entry(&self, place: &TracePlace, at: u32) -> String {
        match &place.role {
            None => String::new(),
            Some(TraceRole::Main) => " [main]".to_owned(),
            Some(TraceRole::Test) => " [test]".to_owned(),
            Some(TraceRole::Exported) => {
                let looked = !place.unfollowed && understood(place.path.as_str());
                let ends = looked && self.under(at, true).next().is_none();
                if ends { " [exported]" } else { "" }.to_owned()
            }
            Some(TraceRole::Registered(mark)) => format!(" [{}]", escape(mark)),
            Some(TraceRole::Implements(name)) => format!(" [implements {}]", escape(name)),
        }
    }

    /// `line callee (where it is defined): code`.
    fn callee(&self, call: &TraceCall) -> String {
        format!(
            "{}L{} {}{}",
            doubt(call),
            call.line,
            self.at(call.to),
            code(call)
        )
    }

    /// `name (path:line)`.
    fn at(&self, at: u32) -> String {
        self.place(at).map_or_else(String::new, |place| {
            format!(
                "{} ({}:{})",
                escape(&place.name),
                escape(place.path.as_str()),
                place.lines.0
            )
        })
    }

    fn titled(&self, end: &TraceEnd) -> String {
        match (end.places.as_slice(), end.omitted) {
            ([one], 0) => self.at(*one),
            (places, omitted) => {
                let count = places.len() as u64 + u64::from(omitted);
                format!("{} ({count} functions)", escape(&end.name))
            }
        }
    }

    /// The end's own functions with nothing on their far side to list.
    fn quiet(&self, out: &mut String, what: &str, quiet: &[u32], end: &TraceEnd) {
        let Some(&first) = quiet.first() else {
            return;
        };
        if end.places.len() == 1 && end.omitted == 0 {
            let entry = self.place(first).map(|place| self.entry(place, first));
            let _ = writeln!(out, "{what}{}", entry.unwrap_or_default());
            return;
        }
        let names = quiet.iter().filter_map(|at| self.place(*at));
        let names = names.map(|place| escape(&place.name));
        let _ = writeln!(out, "{what} for {}", listed(names, quiet.len()));
    }

    /// Every test met, in one line, the nearest first.
    fn tests(&self, out: &mut String) {
        let mut seen = HashSet::new();
        let tests: Vec<&TraceCall> = self
            .calls
            .iter()
            .filter(|call| self.is_test(call.from) && seen.insert(call.from))
            .collect();
        if tests.is_empty() {
            return;
        }
        let names = tests.iter().filter_map(|call| {
            let place = self.place(call.from)?;
            let path = escape(place.path.as_str());
            Some(format!("{path}:{} {}", call.line, escape(&place.name)))
        });
        let _ = writeln!(out, "tests: {}", listed(names, tests.len()));
    }

    fn ways(&self, out: &mut String, ways: &[Vec<u32>]) {
        self.ends(out);
        for (index, way) in ways.iter().enumerate() {
            let calls = way.len();
            let plural = if calls == 1 { "" } else { "s" };
            let _ = writeln!(out, "way {}: {calls} call{plural}", index + 1);
            self.steps(out, way);
        }
    }

    fn ends(&self, out: &mut String) {
        if let (Some(from), Some(to)) = (&self.value.from, &self.value.to) {
            let _ = writeln!(out, "from {} to {}", self.titled(from), self.titled(to));
            self.further(out, from);
            self.further(out, to);
        }
    }

    /// `path:line caller → callee: code`, one call a line.
    fn steps(&self, out: &mut String, way: &[u32]) {
        let calls = way.iter().filter_map(|at| self.calls.get(*at as usize));
        for call in calls {
            let (Some(from), Some(to)) = (self.place(call.from), self.place(call.to)) else {
                continue;
            };
            let _ = writeln!(
                out,
                "  {}{}:{} {} → {}{}",
                doubt(call),
                escape(from.path.as_str()),
                call.line,
                escape(&from.name),
                escape(&to.name),
                code(call)
            );
        }
    }

    fn gap(&self, out: &mut String, gap: &TraceGap) {
        self.ends(out);
        if gap.from.places == 0 {
            out.push_str("both ends name the same function\n");
            return;
        }
        if self.told {
            let _ = writeln!(out, "no way found{}", self.so_far);
        } else {
            let _ = writeln!(
                out,
                "cannot tell whether one reaches the other: {UNFOLLOWED}"
            );
        }
        for (looked, what, side) in [
            (gap.from, "calls followed from the first", "calls"),
            (gap.to, "callers followed from the second", "callers"),
        ] {
            let end = match looked.whole {
                true if self.told => format!("no {side} left to follow"),
                true => format!("no more {side} found"),
                false => "stopped before the end".to_owned(),
            };
            let _ = writeln!(
                out,
                "  {what}: {} deep, {} functions, {end}",
                looked.depth, looked.places
            );
        }
        if let Some((from, to)) = gap.nearest {
            let _ = writeln!(out, "  nearest: {} and {}", self.at(from), self.at(to));
        }
        if !gap.reversed.is_empty() {
            out.push_str("the other direction has one:\n");
            self.steps(out, &gap.reversed);
        }
    }

    /// What the answer leaves out, each only when there is some.
    fn limits(&self, out: &mut String, cut: u64) {
        let value = self.value;
        let flat = value.to.as_ref().is_some_and(|end| self.flat(end));
        let marked = value.ways.is_some() || !flat;
        if marked && self.calls.iter().any(|call| !call.certain) {
            out.push_str("? = maybe: the name fits, the receiver's type is not proven\n");
        }
        if !self.told && !out.contains(UNFOLLOWED) {
            let _ = writeln!(out, "more may exist: {UNFOLLOWED}");
        }
        if cut > 0 {
            let more = match (self.surface, value.depth) {
                (Surface::Cli, 1) => "a larger --budget",
                (Surface::Cli, _) => "a larger --budget or a lower --depth",
                (Surface::Tool, 1) => "a larger byte_budget",
                (Surface::Tool, _) => "a larger byte_budget or a lower depth",
            };
            let s = if cut == 1 { "" } else { "s" };
            let _ = writeln!(out, "{cut} further call{s} cut to fit: {more} shows them");
        }
        let depth = u32::from(value.depth);
        let ended = |place: &&TracePlace| place.unfollowed && place.level >= depth;
        let ended = value.places.iter().filter(ended).count();
        if ended > 0 && value.ways.is_none() {
            let more = match self.surface {
                _ if depth >= MAX_DEPTH => "ask about one of them".to_owned(),
                Surface::Cli => format!("--depth {}", depth + 1),
                Surface::Tool => format!("depth {}", depth + 1),
            };
            let s = if ended == 1 { "" } else { "s" };
            let _ = writeln!(out, "{ended} function{s} not followed further: {more}");
        }
        if let Some(unparsed) = &value.unparsed {
            let first = escape(unparsed.first.as_str());
            let _ = match unparsed.files {
                1 => writeln!(
                    out,
                    "{first} holds these names too, but is minified or not parsed: se atlas refs lists its lines"
                ),
                files => writeln!(
                    out,
                    "{files} files hold these names too, but are minified or not parsed ({first} first): se atlas refs lists their lines"
                ),
            };
        }
        if value.unclear_uses > 0 {
            let _ = writeln!(
                out,
                "{} uses of these names left out: the receiver's type is not known",
                value.unclear_uses
            );
        }
    }
}

/// A call no declaration settles is marked before its place.
fn doubt(call: &TraceCall) -> &'static str {
    if call.certain { "" } else { "? " }
}

/// How the call is made when it is no plain call.
fn how(call: &TraceCall) -> &'static str {
    match call.link {
        TraceLink::Calls => "",
        TraceLink::Renders => "renders it: ",
        TraceLink::Passes => "passes it on: ",
    }
}

/// The call's own line, and how many more the caller makes.
fn shortened(call: &TraceCall) -> String {
    let text = call.text.trim();
    let mut shown: String = text.chars().take(CODE).collect();
    if shown.len() < text.len() {
        shown.push('…');
    }
    if call.more > 0 {
        let _ = write!(shown, " (+{} more here)", call.more);
    }
    shown
}

fn code(call: &TraceCall) -> String {
    format!(": {}{}", how(call), escape(&shortened(call)))
}

/// The first few names, then how many more.
fn listed(names: impl Iterator<Item = String>, total: usize) -> String {
    let mut text = names.take(NAMED).collect::<Vec<_>>().join(", ");
    if total > NAMED {
        let _ = write!(text, " +{} more", total - NAMED);
    }
    text
}
