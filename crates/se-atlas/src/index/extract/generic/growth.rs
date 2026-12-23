//! Every reader takes time in step with the length of its file, whatever the
//! file holds. Each language is given long runs of the marks and words its own
//! rules look for, which is where a scan that starts over at every mark shows.
use super::{Spec, table};
use crate::index::extract::{Grammar, extract, lex};
use std::{
    collections::{BTreeSet, HashSet},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// Extensions of the languages with a reader of their own.
const BUILT_IN: &str = "rs ts tsx js py go c cpp cs java kt zig sh md toml yaml json sql mk";
/// Marks most languages give a meaning to.
const COMMON: &str = "( [ { < - = $ : =/[ <<A";
/// Lines that hold two of them: a bracket that never closes before others
/// that do, a path with no end, an element left open. Then two long words.
const MIXED: [&str; 9] = [
    "=/[",
    "x=/[x )\n",
    "=./",
    "x \"\"\"x =/[\n",
    ") x { ",
    "<a <a>\n",
    "x->x .\n",
    "-",
    "_",
];
const WORKERS: usize = 4;
const LONG: usize = 16 << 10;
/// One long file takes as long as this many short ones that add up to it, and
/// this many times longer when each mark costs a pass over the rest.
const PARTS: usize = 8;
const TOO_MUCH: u32 = 3;
/// Time for `LONG` bytes that is not looked at further.
const QUICK: Duration = Duration::from_millis(20);

/// A file name the row claims, and what its text must start with.
fn file_of(spec: &Spec) -> Option<(String, String)> {
    let first = |list: &'static str| list.split(' ').find(|entry| !entry.is_empty());
    if let Some(ext) = first(spec.ext) {
        return Some((format!("a.{ext}"), String::new()));
    }
    if let Some(name) = first(spec.names) {
        return Some((name.to_owned(), String::new()));
    }
    first(spec.run).map(|run| ("a".to_owned(), format!("#!/usr/bin/env {run}\n")))
}

/// What opens and closes the language's comments, strings and spliced code.
fn marks(spec: &lex::LexSpec) -> BTreeSet<String> {
    let blocks = spec.blocks.iter().chain(spec.raw);
    let texts = blocks.flat_map(|(open, close)| [*open, *close]);
    let texts = texts.chain(spec.line.iter().chain(spec.start).copied());
    let texts = texts.map(|text| text.trim_start_matches(['^', '|', '7']));
    let mut marks: BTreeSet<String> = texts
        .chain([spec.interpolation])
        .map(str::to_owned)
        .chain(spec.quotes.iter().map(|byte| char::from(*byte).into()))
        .collect();
    marks.remove("");
    marks
}

/// The words that lead its declarations and imports.
fn words(spec: &Spec) -> BTreeSet<&'static str> {
    let forms = spec.forms.iter().map(|form| form.pattern);
    forms
        .chain(spec.imports.iter().copied())
        .filter_map(|pattern| {
            let mut words = pattern.split(|c: char| !c.is_alphabetic());
            words.find(|word| word.len() > 1)
        })
        .collect()
}

/// A file name, what its text starts with and what is repeated in it.
type Case = (String, String, Vec<String>);

/// The language's own marks on one line and one a line after a name.
fn own(spec: &lex::LexSpec) -> Vec<String> {
    let marks = marks(spec).into_iter();
    let each = marks.flat_map(|mark| [format!("x {mark}\n"), mark]);
    each.collect()
}

fn shared() -> impl Iterator<Item = String> {
    let common = COMMON.split(' ').map(|mark| format!("x {mark}\n"));
    MIXED.map(str::to_owned).into_iter().chain(common)
}

/// Every language with its own marks and each of its words one a line before
/// a name. What all have in common goes to one of those that read alike.
fn cases() -> Vec<Case> {
    let built_in = BUILT_IN.split(' ').filter_map(|ext| {
        let path = format!("a.{ext}");
        let lexed = lex::spec_for(Grammar::detect(&path))?;
        let units = own(&lexed).into_iter().chain(shared()).collect();
        Some((path, String::new(), units))
    });
    let mut seen = HashSet::new();
    let described = table::all().filter_map(|spec| {
        let (path, head) = file_of(spec)?;
        let mut units = own(&spec.lex);
        units.extend(words(spec).into_iter().map(|word| format!("{word} x\n")));
        let reads = (spec.lex.features, spec.traits, format!("{:?}", spec.shape));
        if seen.insert(reads) {
            units.extend(shared());
        }
        Some((path, head, units))
    });
    let mut cases: Vec<Case> = built_in.collect();
    cases.extend(described);
    cases
}

/// How long this thread has run. Where the system tells, the time it waited
/// for a processor does not count: a busy machine must not fail the test.
fn clock() -> Duration {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|text| text.split(' ').next()?.parse().ok())
        .map_or_else(|| start.elapsed(), Duration::from_nanos)
}

/// The time to read `LONG` bytes of `unit`, cut into `parts` files.
fn time(path: &str, head: &str, unit: &str, parts: usize) -> Duration {
    let lines = "x\n".repeat(60);
    let text = format!("{head}{lines}{}", unit.repeat(LONG / parts / unit.len()));
    let start = clock();
    for _ in 0..parts {
        let _ = extract(path, text.as_bytes(), false);
    }
    clock().saturating_sub(start)
}

fn grows_too_fast(path: &str, head: &str, unit: &str) -> Option<String> {
    if time(path, head, unit, 1) < QUICK {
        return None;
    }
    // A shared processor can slow one run, so the best of three counts.
    let best = |parts| (0..3).map(|_| time(path, head, unit, parts)).min();
    let (short, long) = (best(PARTS)?, best(1)?);
    (long > QUICK && long > short * TOO_MUCH)
        .then(|| format!("{path} {unit:?}: {PARTS} parts {short:?}, whole {long:?}"))
}

#[test]
fn every_language_reads_its_own_marks_in_time_that_follows_length() {
    let (cases, next) = (cases(), AtomicUsize::new(0));
    let slow = || {
        let mut slow = Vec::new();
        while let Some((path, head, units)) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
            let units = units.iter();
            slow.extend(units.filter_map(|unit| grows_too_fast(path, head, unit)));
        }
        slow
    };
    let found: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS).map(|_| scope.spawn(slow)).collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_else(|_| vec!["panicked".into()]))
            .collect()
    });
    let count = found.len();
    assert!(found.is_empty(), "{count} slow:\n{}", found.join("\n"));
}
