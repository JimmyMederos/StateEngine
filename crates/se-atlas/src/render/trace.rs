//! A call trace as text: callers or calls as an indented tree, and ways from
//! one function to another as numbered steps. Each line is a place to open,
//! the function there and the code that makes the call.
use super::{
    escape, footer,
    inspect::Surface,
    pages::{available, fewest_dropped},
};
use crate::errors::{AtlasResult, capacity};
use se_types::{Read, code::*};
use std::{collections::HashSet, fmt::Write as _};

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
    calls: &'a [TraceCall],
    surface: Surface,
}

/// The branch being written: what was already opened, and what is open now.
#[derive(Default)]
struct Branch {
    opened: HashSet<u32>,
    open: Vec<u32>,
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
        let mut quiet = Vec::new();
        let mut branch = Branch::default();
        branch.opened.extend(&end.places);
        for &root in &end.places {
            if self.under(root, callers).next().is_none() {
                quiet.push(root);
                continue;
            }
            let mut depth = 0;
            if end.places.len() > 1 {
                let _ = writeln!(out, "{}", self.at(root));
                depth = 1;
            }
            branch.open.push(root);
            self.children(out, root, callers, depth, &mut branch);
            branch.open.pop();
        }
        self.quiet(out, &quiet, end, callers);
        if callers {
            self.tests(out);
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
        branch: &mut Branch,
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
                self.caller(call)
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

    /// `path:line caller [entry]: code`.
    fn caller(&self, call: &TraceCall) -> String {
        let Some(from) = self.place(call.from) else {
            return String::new();
        };
        format!(
            "{}{}:{} {}{}{}",
            doubt(call),
            escape(from.path.as_str()),
            call.line,
            escape(&from.name),
            entry(from),
            code(call)
        )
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
        match end.places.as_slice() {
            [one] => self.at(*one),
            places => format!("{} ({} functions)", escape(&end.name), places.len()),
        }
    }

    /// The end's own functions with nothing on their far side.
    fn quiet(&self, out: &mut String, quiet: &[u32], end: &TraceEnd, callers: bool) {
        if quiet.is_empty() {
            return;
        }
        let what = if callers { "callers" } else { "calls" };
        if end.places.len() == 1 {
            let entry = quiet.first().and_then(|at| self.place(*at)).map(entry);
            let _ = writeln!(out, "no {what} found{}", entry.unwrap_or_default());
            return;
        }
        let names = quiet.iter().filter_map(|at| self.place(*at));
        let _ = writeln!(
            out,
            "no {what} found for {}",
            listed(names.map(|place| escape(&place.name)), quiet.len())
        );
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
        out.push_str("no way found\n");
        for (looked, what, side) in [
            (gap.from, "calls followed from the first", "calls"),
            (gap.to, "callers followed from the second", "callers"),
        ] {
            let end = match looked.whole {
                true => format!("no {side} left to follow"),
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
        if self.calls.iter().any(|call| !call.certain) {
            out.push_str("? = possible: the name fits, the receiver's type is not proven\n");
        }
        if cut > 0 {
            let more = match self.surface {
                Surface::Cli => "--budget or a lower --depth",
                Surface::Tool => "byte_budget or a lower depth",
            };
            let _ = writeln!(out, "{cut} further calls cut to fit: {more} shows them");
        }
        let unfollowed = value.places.iter().filter(|place| place.unfollowed).count();
        if unfollowed > 0 && value.ways.is_none() {
            let deeper = u32::from(value.depth) + 1;
            let more = match self.surface {
                Surface::Cli => format!("--depth {deeper}"),
                Surface::Tool => format!("depth {deeper}"),
            };
            let _ = writeln!(out, "{unfollowed} functions not followed further: {more}");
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

fn entry(place: &TracePlace) -> String {
    match &place.role {
        None => String::new(),
        Some(TraceRole::Main) => " [main]".to_owned(),
        Some(TraceRole::Test) => " [test]".to_owned(),
        Some(TraceRole::Exported) => " [exported]".to_owned(),
        Some(TraceRole::Registered(mark)) => format!(" [{}]", escape(mark)),
        Some(TraceRole::Implements(name)) => format!(" [implements {}]", escape(name)),
    }
}

/// How the call is made when it is no plain call, then its code.
fn code(call: &TraceCall) -> String {
    let how = match call.link {
        TraceLink::Calls => "",
        TraceLink::Renders => " renders it",
        TraceLink::Passes => " passes it on",
    };
    let more = match call.more {
        0 => String::new(),
        more => format!(" (+{more} more here)"),
    };
    let text = call.text.trim();
    let mut shown: String = text.chars().take(CODE).collect();
    if shown.len() < text.len() {
        shown.push('…');
    }
    format!("{how}{more}: {}", escape(&shown))
}

/// The first few names, then how many more.
fn listed(names: impl Iterator<Item = String>, total: usize) -> String {
    let mut text = names.take(NAMED).collect::<Vec<_>>().join(", ");
    if total > NAMED {
        let _ = write!(text, " +{} more", total - NAMED);
    }
    text
}
