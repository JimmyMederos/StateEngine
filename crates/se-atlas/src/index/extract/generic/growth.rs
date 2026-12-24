//! Every reader takes time in step with the length of its file, whatever the
//! file holds. Each language is given long runs of the marks and words its own
//! rules look for, which is where a scan that starts over at every mark shows.
use super::{Spec, table};
use crate::index::extract::{Grammar, extract, lex};
use std::{
    collections::{BTreeSet, HashSet},
    sync::OnceLock,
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
/// Every case is read at these lengths in turn, until a byte of one text costs
/// no more than `LEVEL` of what it does in the text a quarter as long. Nearly
/// all stop at the second. Nested blocks cost more up to the depth they are
/// followed to, and stop at the third.
const STEPS: [usize; 3] = [1 << 10, 1 << 12, 1 << 14];
const LEVEL: f64 = 1.2;
/// What is left is decided between texts this far apart. A byte of the long
/// one costs up to 16 times as much in a reader that starts over at every
/// mark, and at least 4 times in the mildest that comes this far. The most in
/// any reader as it should be is about 2, for elements left open, which look a
/// fixed distance back.
const SHORT: usize = 1 << 12;
const LONG: usize = 1 << 16;
const TOO_MUCH: f64 = 3.0;
/// A busy machine makes some runs dearer and none cheaper, so one good round
/// clears a case, and only a reader slow in all of them fails.
const ROUNDS: usize = 6;
/// Cases one test reports. A slow reader shows in many.
const ENOUGH: usize = 5;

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
type Case = (String, String, String);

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
    let each = |(path, head, units): (String, String, Vec<String>)| {
        let units = units.into_iter();
        units.map(move |unit| (path.clone(), head.clone(), unit))
    };
    built_in.chain(described).flat_map(each).collect()
}

/// How long this thread has run. Where the system tells, the time it waited
/// for a processor does not count.
fn clock() -> Duration {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    // Adding up the whole process brings this thread's own count up to date,
    // which is otherwise a millisecond behind.
    let _ = std::fs::read("/proc/self/stat");
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|text| text.split(' ').next()?.parse().ok())
        .map_or_else(|| start.elapsed(), Duration::from_nanos)
}

/// What a byte costs in `long` bytes of `unit`, the least of `runs`.
fn per_byte((path, head, unit): &Case, long: usize, runs: usize) -> f64 {
    let lines = "x\n".repeat(60);
    let text = format!("{head}{lines}{}", unit.repeat(long / unit.len()));
    let run = |_| {
        let start = clock();
        let _ = extract(path, text.as_bytes(), false);
        clock().saturating_sub(start)
    };
    let least = (0..runs).map(run).min().unwrap_or_default();
    least.as_secs_f64() / text.len() as f64
}

fn grows_too_fast(case: &Case) -> Option<String> {
    let mut before = per_byte(case, STEPS[0], 2);
    for length in &STEPS[1..] {
        let cost = per_byte(case, *length, 1);
        if cost <= before * LEVEL {
            return None;
        }
        before = cost;
    }
    let (mut short, mut long) = (f64::MAX, f64::MAX);
    for _ in 0..ROUNDS {
        short = short.min(per_byte(case, SHORT, 3));
        long = long.min(per_byte(case, LONG, 1));
        if long <= short * TOO_MUCH {
            return None;
        }
    }
    let ((path, _, unit), times) = (case, long / short);
    Some(format!(
        "{path} {unit:?}: a byte costs {times:.1} times as much in {LONG} bytes as in {SHORT}"
    ))
}

/// The cases are shared out to tests that run side by side.
macro_rules! parts {
    ($($name:ident $at:literal,)+) => {
        const PARTS: usize = [$($at),+].len();
        $(#[test]
        fn $name() {
            let mine = cases().into_iter().skip($at).step_by(PARTS);
            let slow = mine.filter_map(|case| grows_too_fast(&case));
            let slow: Vec<String> = slow.take(ENOUGH).collect();
            assert!(slow.is_empty(), "time outgrows length:\n{}", slow.join("\n"));
        })+
    };
}

parts! {
    every_language_reads_its_marks_in_time_that_follows_length_1 0,
    every_language_reads_its_marks_in_time_that_follows_length_2 1,
    every_language_reads_its_marks_in_time_that_follows_length_3 2,
    every_language_reads_its_marks_in_time_that_follows_length_4 3,
    every_language_reads_its_marks_in_time_that_follows_length_5 4,
    every_language_reads_its_marks_in_time_that_follows_length_6 5,
    every_language_reads_its_marks_in_time_that_follows_length_7 6,
    every_language_reads_its_marks_in_time_that_follows_length_8 7,
}
