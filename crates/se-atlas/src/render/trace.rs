//! A call trace as text: callers or calls as an indented tree, and ways from
//! one function to another as numbered steps. Each line is a place to open,
//! the function there and the code that makes the call.
use super::{
    Caveat, escape, footer,
    inspect::Surface,
    pages::{Fit, available, fewest_dropped, finish},
    said_above, unfollowed,
};
use crate::{
    errors::AtlasResult,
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
    trace_checked(answer, max, surface).map(|(text, _)| text)
}

pub fn trace_checked(
    answer: &Answer<Read<Trace>>,
    max: usize,
    surface: Surface,
) -> AtlasResult<(String, bool)> {
    let fit = Fit { max, surface };
    let value = match available(&answer.data) {
        Ok(value) => value,
        Err(text) => return finish(text, &answer.index, true, None, fit).map(|s| (s, false)),
    };
    let room = max.saturating_sub(footer(&answer.index).len());
    let text = |cut: usize| {
        let mut out = String::new();
        let shown = Shown {
            value,
            told: !unfollowed(&answer.index),
            so_far: so_far(&answer.index.coverage, value),
            coverage: &answer.index.coverage,
            calls: value.calls.get(..value.calls.len() - cut).unwrap_or(&[]),
            surface,
        };
        match &value.ways {
            Some(TraceWays::Found(ways)) => shown.ways(&mut out, ways),
            Some(TraceWays::None(gap)) => shown.gap(&mut out, gap),
            None => shown.tree(&mut out),
        }
        shown.limits(&mut out, cut as u64 + value.omitted_calls);
        out
    };
    // Ways are few and short; only a tree is cut, from its far end inwards.
    let total = match value.ways {
        Some(_) => 0,
        None => value.calls.len(),
    };
    let cut = match text(0).len() <= room {
        true => 0,
        false => fewest_dropped(total, |cut| text(cut).len() <= room),
    };
    let index = match value.own_read {
        Some(_) => &said_above(&answer.index),
        None => &answer.index,
    };
    Ok((finish(text(cut), index, true, None, fit)?, cut > 0))
}

/// What ends a "none found" that is only so far.
fn so_far(coverage: &Coverage, value: &Trace) -> &'static str {
    let unread = |reason: &CoverageReason| {
        matches!(
            reason,
            CoverageReason::TimeLimit
                | CoverageReason::ReadFailure
                | CoverageReason::ResultLimit
                | CoverageReason::SourceBytesLimit
        )
    };
    if value.own_read == Some(false) {
        // The line that follows says why.
        " so far"
    } else if coverage.reasons.iter().any(unread) {
        " so far: not every file was read"
    } else if coverage.reasons.contains(&CoverageReason::StaleSnapshot) {
        " so far: the latest edits are not indexed yet"
    } else if value.unparsed.is_some() {
        " so far: not every file that holds the name is understood"
    } else if value.unclear_uses > 0 {
        " for certain"
    } else {
        ""
    }
}

struct Shown<'a> {
    value: &'a Trace,
    /// Every file followed is of a kind whose calls are followed, so finding
    /// nothing means there is nothing.
    told: bool,
    /// Why finding nothing does not mean there is nothing, when it does not.
    so_far: &'static str,
    coverage: &'a Coverage,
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

    fn caveat(&self) -> Caveat<'a> {
        Caveat {
            read: self.value.own_read != Some(false),
            coverage: self.coverage,
        }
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
        let mut idle: Vec<(String, Vec<u32>)> = Vec::new();
        let mut branch = Branch::default();
        branch.opened.extend(&end.places);
        for &root in &end.places {
            if let Some(why) = self.idle(root, callers) {
                match idle.iter_mut().find(|(known, _)| *known == why) {
                    Some((_, roots)) => roots.push(root),
                    None => idle.push((why, vec![root])),
                }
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
        for (why, roots) in &idle {
            self.quiet(out, why, roots, end);
        }
        if callers {
            self.tests(out);
        }
        self.further(out, end);
    }

    /// Why nothing is listed under one of the end's own functions.
    fn idle(&self, at: u32, callers: bool) -> Option<String> {
        let (what, unknown) = match callers {
            true => ("callers", "who calls it"),
            false => ("calls", "what it calls"),
        };
        let place = self.place(at)?;
        let known = understood(place.path.as_str());
        // The lines that say the name; those that declare a namesake do too.
        let ends = self.value.to.as_ref().map_or(0, |end| end.declarations);
        let namesake = (ends > 1).then(|| "other declarations share the name".to_owned());
        let said = self.caveat().said().or(namesake).filter(|_| callers);
        let mut listed = self.under(at, callers).peekable();
        Some(if listed.peek().is_none() {
            // The calls found of it were cut to fit.
            let near = |call: &TraceCall| if callers { call.to } else { call.from };
            if place.unfollowed || self.value.calls.iter().any(|call| near(call) == at) {
                format!("{what} found but cut to fit")
            } else if known && let Some(said) = said {
                format!("no certain callers; {said}")
            } else if known {
                format!("no {what} found{}", self.so_far)
            } else {
                format!("cannot tell {unknown}: {UNFOLLOWED}")
            }
        } else if !callers || listed.any(|call| !self.is_test(call.from)) {
            return None;
        } else if known {
            let certain = if said.is_some() { "certain " } else { "" };
            format!("no {certain}callers outside tests{}", self.so_far)
        } else {
            "only tests are known to call it".to_owned()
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
        let names = listed(names, quiet.len());
        let _ = match what.split_once("; ") {
            Some((what, why)) => writeln!(out, "{what} for {names}; {why}"),
            None => writeln!(out, "{what} for {names}"),
        };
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
        if !gap.reversed.is_empty() {
            out.push_str("the other direction has one:\n");
            self.steps(out, &gap.reversed);
        }
    }

    /// What the answer leaves out, each only when there is some.
    fn limits(&self, out: &mut String, cut: u64) {
        let value = self.value;
        let unsure = self.calls.iter().any(|call| !call.certain);
        if unsure && value.own_read.is_none() {
            out.push_str("? = maybe: the name fits, the receiver's type is not proven\n");
        }
        if !self.told && !out.contains(UNFOLLOWED) {
            let _ = writeln!(out, "more may exist: {UNFOLLOWED}");
        }
        if cut > 0 {
            let more = match (self.surface, value.depth) {
                (Surface::Cli, 1) => "a larger --budget",
                (Surface::Cli, _) => "a larger --budget or a lower --depth",
                (Surface::Tool, _) => "a larger byte_budget",
            };
            let s = if cut == 1 { "" } else { "s" };
            let _ = writeln!(out, "{cut} further call{s} cut to fit: {more} shows them");
        }
        let depth = u32::from(value.depth);
        let ended = |place: &&TracePlace| place.unfollowed && place.level >= depth;
        let ended = value.places.iter().filter(ended).count();
        if ended > 0 && value.ways.is_none() {
            let more = match self.surface {
                Surface::Cli if depth < MAX_DEPTH => format!("--depth {}", depth + 1),
                _ => "ask about one of them".to_owned(),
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
        if let Some(read) = value.own_read {
            let coverage = self.coverage;
            let left = value.unclear_uses > 0 || !coverage.reasons.is_empty();
            let further = read && left && !self.calls.is_empty();
            let further = further.then_some("callers further up may be missing");
            let unsure = unsure.then_some("? = maybe");
            let further = unsure.into_iter().chain(further).map(str::to_owned);
            let caveat = self.caveat();
            let said = caveat.said().filter(|_| !self.calls.is_empty());
            let further: Vec<String> = said.into_iter().chain(further).collect();
            out.push_str(&caveat.line(&further));
        } else if value.unclear_uses > 0 {
            let _ = match value.unclear_uses {
                1 => writeln!(out, "left out: 1 place says the name, not tied to it"),
                places => writeln!(
                    out,
                    "left out: {places} places say these names, not tied to them"
                ),
            };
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
