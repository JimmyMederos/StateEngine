//! Finding code from a description, when nobody knows the name.
//!
//! `auto approve file removal` names nothing in the index, and the lines that
//! happen to hold two of its words are rarely the answer. So a description is
//! answered with definitions, in two stages. [`files`] ranks the indexed
//! files by the words they hold, letting other forms and close words stand in
//! ([`words`]), and keeps the best that fit a read budget. Those are read through
//! custody by a few threads, cut into definitions along the stored line
//! ranges ([`parts`]), and each definition is scored on its name, owner,
//! comment, signature, text and code ([`score`]).
//!
//! These hits are guesses and say so: they are [`MatchKind::Idea`] and list
//! the words each one matched. Lines and names that hold the query exactly as
//! written still come first, and the plain word matches follow the guesses.
mod files;
mod order;
mod parts;
mod score;
mod words;

use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{SymbolKind, display_name},
    store::ReadSnapshot,
};
use crate::query::made::{Judge, settled};
use crate::search::{
    Budget, Hit, HitField, HitSource, KindFilter, MAX_LIMIT, MatchKind, PageEnd, Scope,
    SearchOutcome, SearchRequest, Slice,
    live::{self, Progress},
    query::{Literal, Word},
    rank, run,
};
use files::{Allowance, Choice, Chosen, Term};
use parts::{Definition, Dictionary, Meaning, Meanings, Page};
use score::{Standing, Wanted};
use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, PoisonError, mpsc},
    thread,
};
use words::Kinship;

/// Whether a search may answer with definitions that fit a description.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ideas {
    /// Only for a query of several plain words, after the exact matches.
    #[default]
    Auto,
    /// Nothing else, whatever the query.
    Only,
    /// Never: words match as written or by spelling.
    Off,
}

/// Definitions offered for one description.
const MAX_IDEAS: usize = 40;
/// Definitions kept until the code of a test has been looked for among them.
const KEPT: usize = 3 * MAX_IDEAS;
/// Exact lines shown before the guesses; a definition named exactly always is.
const LEADING_LINES: usize = 3;
/// Matches among which the exact ones are looked for: the same for every
/// page, however far down the list it is.
const LEADING_HITS: usize = MAX_LIMIT;
const MAX_WORKERS: usize = 8;
/// Files one worker is worth starting for.
const FILES_PER_WORKER: usize = 8;
/// The share of the deadline guesses may spend when exact matches are looked
/// for too, so a slow disk never costs those.
const DEADLINE_SHARE: f64 = 0.6;
/// The share of a description, by how telling its words are, that a
/// definition must speak of to be offered at all.
const LEAST_COVERED: f64 = 0.3;

/// A text search: matches of the words, and definitions that fit them when
/// the query reads as a description.
pub(crate) fn text(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    request: &SearchRequest,
    words: &[Word],
    literals: &[Literal],
    budget: &Budget,
) -> Result<SearchOutcome> {
    let ideas = if describes(request) {
        words::ideas(&request.query)
    } else {
        Vec::new()
    };
    let enough = match request.ideas {
        Ideas::Auto => 2,
        Ideas::Only | Ideas::Off => 1,
    };
    if ideas.len() < enough {
        let page = request.slice();
        return run::text(snapshot, root, request, words, literals, budget, page);
    }
    let mut looked = SearchOutcome::default();
    if request.ideas == Ideas::Only {
        let guesses = guess(snapshot, root, request, &ideas, budget, &mut looked)?;
        // The words themselves were not looked for.
        looked.omitted_at_least = true;
        return Ok(merge(request, guesses, looked, 0));
    }
    let share = Budget::start(request.deadline.mul_f64(DEADLINE_SHARE));
    let guesses = guess(snapshot, root, request, &ideas, &share, &mut looked)?;
    // Every page is cut from the same list, so a later page never repeats or
    // skips a hit of an earlier one: what leads, the guesses, the other
    // matches as an ordinary search ranks them.
    let list = |limit: usize| Slice {
        offset: 0,
        limit,
        max_bytes: usize::MAX,
    };
    let all = list(request.slice().reach().max(LEADING_HITS));
    let find = |request: &SearchRequest, list: Slice| {
        run::text(snapshot, root, request, words, literals, budget, list)
    };
    let query = (request.query.as_str(), ideas.as_slice());
    let Some(paths) = leading_files(snapshot, root, query, request, budget)? else {
        let mut matched = find(request, all)?;
        matched.ideas.cut = looked.deadline_reached;
        return Ok(merge(request, guesses, matched, LEADING_HITS));
    };
    let mut lead = SearchOutcome::default();
    if !paths.is_empty() {
        let mut narrow = request.clone();
        narrow.in_paths = paths;
        lead = find(&narrow, list(LEADING_HITS))?;
    }
    let leading = lead.hits.len();
    // The other matches are most of the work, so they are looked for once the
    // guesses run out.
    if first(request, &lead.hits, &guesses, leading) > request.slice().reach() {
        lead.files_read += looked.files_read;
        lead.ideas.cut = looked.deadline_reached;
        lead.ideas.matches_later = true;
        return Ok(merge(request, guesses, lead, leading));
    }
    let mut matched = find(request, all)?;
    matched.ideas.cut = looked.deadline_reached;
    // What leads is among the matches, and already counted there.
    let listed: HashSet<(&str, u32)> = places(&matched.hits).collect();
    let unlisted = places(&lead.hits).filter(|place| !listed.contains(place));
    matched.omitted = matched.omitted.saturating_sub(unlisted.count());
    matched.hits.splice(0..0, lead.hits);
    Ok(merge(request, guesses, matched, leading))
}

/// The files to look in for what leads the guesses: those holding the query as
/// written, and those the index has not caught up with. `None` when they are
/// too many or not known, so that only a search of every file tells.
fn leading_files(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    query: (&str, &[words::Idea]),
    request: &SearchRequest,
    budget: &Budget,
) -> Result<Option<Vec<String>>> {
    if request.unsettled || live::progress(snapshot.connection())? != Progress::Built {
        return Ok(None);
    }
    let scope = Scope::new(request);
    let mut paths = order::holding_whole(snapshot, root, query, &scope, budget)?;
    if let Some(paths) = &mut paths {
        let changed = request.changed.iter().filter(|path| scope.may_admit(path));
        paths.extend(changed.cloned());
    }
    Ok(paths)
}

fn places(hits: &[Hit]) -> impl Iterator<Item = (&str, u32)> {
    hits.iter().map(|hit| (hit.path.as_str(), hit.line))
}

/// Whether the query may be a description: plain words, with no more
/// punctuation than a sentence has.
fn describes(request: &SearchRequest) -> bool {
    if request.ideas == Ideas::Off
        || !matches!(request.kind, KindFilter::All | KindFilter::Symbol)
        || request.query.contains('"')
    {
        return false;
    }
    let plain = |word: &str| {
        word.trim_end_matches(['.', ',', ';', ':', '?', '!'])
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '\'' | '/'))
    };
    let mut tokens = request.query.split_whitespace();
    request.ideas == Ideas::Only || (tokens.clone().count() >= 2 && tokens.all(plain))
}

/// Whether each of `hits` leads the guesses: among the first `leading`, those
/// that hold the whole query, but only a few of them lines.
fn leads(request: &SearchRequest, hits: &[Hit], leading: usize) -> Vec<bool> {
    let whole = squash(&request.query);
    let mut lines = 0usize;
    let first = hits.iter().take(leading).map(|hit| {
        let exact = hit.terms_matched == hit.terms && squash(&hit.text).contains(&whole);
        let line = exact && hit.field != HitField::Symbol;
        lines += usize::from(line);
        exact && (!line || lines <= LEADING_LINES)
    });
    first.collect()
}

/// How many places come before the other matches.
fn first(request: &SearchRequest, hits: &[Hit], guesses: &[Hit], leading: usize) -> usize {
    let leads = leads(request, hits, leading);
    let lead = places(hits).zip(leads).filter(|(_, leads)| *leads);
    let seen: HashSet<_> = lead
        .map(|(place, _)| place)
        .chain(places(guesses))
        .collect();
    seen.len()
}

/// The page of what leads, then the guesses, then the other matches.
/// `outcome` holds the matches from the first one on, and counts them all.
fn merge(
    request: &SearchRequest,
    guesses: Vec<Hit>,
    mut outcome: SearchOutcome,
    leading: usize,
) -> SearchOutcome {
    let mut leads = leads(request, &outcome.hits, leading).into_iter();
    let (lead, rest): (Vec<Hit>, Vec<Hit>) = outcome
        .hits
        .drain(..)
        .partition(|_| leads.next().unwrap_or(false));
    let mut seen = HashSet::new();
    let ranked: Vec<Hit> = lead
        .into_iter()
        .chain(guesses)
        .chain(rest)
        .filter(|hit| seen.insert((hit.path.clone(), hit.line)))
        .collect();
    let guessed = |hit: &&Hit| hit.match_kind == MatchKind::Idea;
    outcome.ideas.count = ranked.iter().filter(guessed).count();
    if !ranked.is_empty() {
        outcome.guesses.clear();
    }
    let (total, slice) = (ranked.len(), request.slice());
    let (hits, end) = rank::page(ranked, slice);
    outcome.omitted += total.saturating_sub(slice.offset.saturating_add(hits.len()));
    outcome.page_end = match end {
        PageEnd::Complete if outcome.omitted > 0 => PageEnd::Limit,
        end => end,
    };
    outcome.hits = hits;
    outcome.omitted_at_least |= outcome.ideas.matches_later || outcome.stopped_early();
    outcome
}

/// Letters and digits alone, lowercase: `Delete session` and
/// `delete_session` are the same.
fn squash(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// One file with the definitions to weigh in it.
struct Work {
    file: Choice,
    rows: Vec<Row>,
}

/// One definition as the index stores it.
struct Row {
    id: i64,
    parent: Option<i64>,
    kind: Option<SymbolKind>,
    line: u32,
    end: u32,
    /// Its name in lowercase, and as declared in its header.
    lower: String,
    header: Option<String>,
}

impl Row {
    fn name(&self) -> String {
        display_name(self.header.as_deref(), &self.lower)
    }
}

/// What every worker reads.
struct Task<'a> {
    root: &'a IndexSourceRoot,
    budget: &'a Budget,
    terms: &'a [Term],
    /// How much of the description each term is.
    shares: Vec<f64>,
    meanings: Meanings,
    wanted: Wanted,
    /// Words of the description, found in the index or not.
    asked: usize,
}

/// A definition that fits, and how well.
struct Guess {
    score: f64,
    /// A test, which the description did not ask for.
    test: bool,
    hit: Hit,
}

#[derive(Default)]
struct Found {
    guesses: Vec<Guess>,
    outcome: SearchOutcome,
}

/// The definitions that fit `ideas` best, best first.
fn guess(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    request: &SearchRequest,
    ideas: &[words::Idea],
    budget: &Budget,
    outcome: &mut SearchOutcome,
) -> Result<Vec<Hit>> {
    let prose = words::asks_for(ideas, &["doc", "document", "readm", "markdown", "guid"]);
    let scope = Scope::new(request);
    let Chosen { terms, files, cut } = files::choose(snapshot, ideas, &scope, prose, budget)?;
    outcome.deadline_reached = cut;
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    let task = Task {
        root,
        budget,
        meanings: meanings(&terms),
        shares: score::shares(&terms),
        terms: &terms,
        wanted: Wanted {
            tests: words::asks_for(ideas, &["test", "spec", "fixtur", "mock", "fak", "stub"]),
        },
        asked: ideas.len(),
    };
    let mut guesses = Vec::new();
    for found in task.run(snapshot, files)? {
        guesses.extend(found.guesses);
        outcome.candidate_files += found.outcome.candidate_files;
        outcome.files_read += found.outcome.files_read;
        outcome.files_absent += found.outcome.files_absent;
        outcome.files_refused += found.outcome.files_refused;
        outcome.files_read_failed += found.outcome.files_read_failed;
        outcome.deadline_reached |= found.outcome.deadline_reached;
    }
    // Each worker kept as many of its own, so these are the best of all,
    // whichever worker had which file.
    keep_best(&mut guesses);
    order::code_before_tests(snapshot, &mut guesses)?;
    guesses.truncate(MAX_IDEAS);
    Ok(guesses.into_iter().map(|guess| guess.hit).collect())
}

/// Order by score, then path and line, and keep the best.
fn keep_best(guesses: &mut Vec<Guess>) {
    guesses.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.hit.path.cmp(&b.hit.path))
            .then(a.hit.line.cmp(&b.hit.line))
    });
    guesses.truncate(KEPT);
}

fn meanings(terms: &[Term]) -> Meanings {
    let mut out = Meanings::default();
    for (term, known) in terms.iter().enumerate() {
        for (stem, kinship, share) in &known.stems {
            let meaning = Meaning {
                term,
                kinship: *kinship,
                share: *share,
            };
            out.add(stem, meaning);
        }
    }
    out
}

/// What the index holds of a file, by line. A name passed to a macro is a
/// definition only if the macro makes it one, and has no kind otherwise.
fn rows(snapshot: &ReadSnapshot<'_>, file: &Choice, judge: &mut Judge) -> Result<Vec<Row>> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT s.id, s.parent, s.kind, s.line, coalesce(s.end_line, s.line), v.tok, s.sig,
                s.accuracy
         FROM sym s JOIN vocab v ON v.id = s.name WHERE s.file=?1 ORDER BY s.line, s.id",
    )?;
    let stored = select
        .query_map([file.id], |row| {
            let kind: i64 = row.get(2)?;
            let accuracy: Option<i64> = row.get(7)?;
            let found = Row {
                id: row.get(0)?,
                parent: row.get(1)?,
                kind: SymbolKind::from_code(kind),
                line: u32::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                end: u32::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                lower: row.get(5)?,
                header: row.get(6)?,
            };
            Ok((found, kind, accuracy))
        })?
        .collect::<rusqlite::Result<Vec<(Row, i64, Option<i64>)>>>()?;
    let mut rows = Vec::with_capacity(stored.len());
    for (mut row, kind, accuracy) in stored {
        // The words of the call stand for a header it does not have.
        let words = row.header.as_deref().unwrap_or(&row.lower);
        let made = settled(
            judge,
            snapshot.connection(),
            &file.path,
            (kind, Some(words), accuracy),
        )?;
        row.kind = made.and_then(SymbolKind::from_code);
        rows.push(row);
    }
    Ok(rows)
}

/// The definitions among `rows` that a description can be about.
fn definitions(rows: &[Row], headings: bool) -> Vec<Definition> {
    let by_id: HashMap<i64, usize> = rows.iter().enumerate().map(|(at, r)| (r.id, at)).collect();
    let mut out = Vec::new();
    for row in rows {
        let Some(kind) = row.kind.filter(|kind| answers(*kind, headings)) else {
            continue;
        };
        let (mut owners, mut in_tests) = (Vec::new(), false);
        let mut parent = row.parent;
        // Bounded: a nesting deeper than this says nothing more.
        for _ in 0..6 {
            let Some(owner) = parent
                .and_then(|id| by_id.get(&id))
                .and_then(|at| rows.get(*at))
            else {
                break;
            };
            let name = owner.name();
            match owner.kind {
                Some(SymbolKind::Module | SymbolKind::Namespace) => {
                    in_tests |= matches!(name.as_str(), "tests" | "test");
                }
                _ => owners.insert(0, name),
            }
            parent = owner.parent;
        }
        out.push(Definition {
            line: row.line,
            end: row.end.max(row.line),
            kind,
            name: row.name(),
            header: row.header.clone().unwrap_or_else(|| row.lower.clone()),
            owners,
            in_tests,
        });
    }
    out
}

/// Kinds that can be the answer to a description. An enum value or a field
/// is part of its type, which is offered instead, and an `impl` block or
/// module is only a place where answers are.
fn answers(kind: SymbolKind, headings: bool) -> bool {
    match kind {
        SymbolKind::Section => headings,
        SymbolKind::Function
        | SymbolKind::Method
        | SymbolKind::Test
        | SymbolKind::Struct
        | SymbolKind::Enum
        | SymbolKind::Interface
        | SymbolKind::Class
        | SymbolKind::Type
        | SymbolKind::Const
        | SymbolKind::Variable
        | SymbolKind::Macro
        | SymbolKind::Table
        | SymbolKind::Target
        | SymbolKind::Stage => true,
        SymbolKind::Module
        | SymbolKind::Impl
        | SymbolKind::Namespace
        | SymbolKind::Key
        | SymbolKind::Item
        | SymbolKind::Variant
        | SymbolKind::Field => false,
    }
}

impl Task<'_> {
    /// Weigh the files on a few threads while this one, which holds the
    /// index, reads their definitions, best file first: at the deadline the
    /// likeliest files are done. The result does not depend on which thread
    /// took which file.
    fn run(&self, snapshot: &ReadSnapshot<'_>, files: Vec<Choice>) -> Result<Vec<Found>> {
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_WORKERS)
            .min(files.len().div_ceil(FILES_PER_WORKER));
        let (send, receive) = mpsc::channel();
        let receive = Mutex::new(receive);
        thread::scope(|scope| {
            let threads: Vec<_> = (0..workers)
                .map(|_| scope.spawn(|| self.weigh(&receive)))
                .collect();
            let mut all = Found::default();
            let sent = self.feed(snapshot, files, &send, &mut all.outcome);
            drop(send);
            let mut out = vec![all];
            for thread in threads {
                out.push(thread.join().unwrap_or_else(|_| {
                    let mut lost = Found::default();
                    lost.outcome.files_read_failed = 1;
                    lost
                }));
            }
            sent.map(|()| out)
        })
    }

    /// Hand out the best files that fit what may be read and define something.
    fn feed(
        &self,
        snapshot: &ReadSnapshot<'_>,
        files: Vec<Choice>,
        send: &mpsc::Sender<Work>,
        outcome: &mut SearchOutcome,
    ) -> Result<()> {
        let mut allowance = Allowance::default();
        let mut judge = Judge::default();
        for file in files {
            if allowance.spent() {
                break;
            }
            if self.budget.expired() {
                outcome.deadline_reached = true;
                break;
            }
            if !allowance.fits(&file) {
                continue;
            }
            let rows = rows(snapshot, &file, &mut judge)?;
            let answer = |row: &Row| row.kind.is_some_and(|kind| answers(kind, file.headings));
            if !rows.iter().any(answer) {
                continue;
            }
            allowance.spend(&file);
            outcome.candidate_files += 1;
            // Sending fails only when every worker is gone, which joining
            // them reports.
            if send.send(Work { file, rows }).is_err() {
                outcome.files_read_failed += 1;
            }
        }
        Ok(())
    }

    fn weigh(&self, work: &Mutex<mpsc::Receiver<Work>>) -> Found {
        let mut found = Found::default();
        let mut dictionary = Dictionary::default();
        loop {
            let next = work.lock().unwrap_or_else(PoisonError::into_inner).recv();
            let Ok(work) = next else { break };
            if self.budget.expired() {
                found.outcome.deadline_reached = true;
                break;
            }
            let outcome = &mut found.outcome;
            match self.root.read_guarded_file(&work.file.path) {
                Ok(GuardedRead::Source(source)) => {
                    outcome.files_read += 1;
                    let Some(text) = decode::text(&source.bytes) else {
                        continue;
                    };
                    self.weigh_file(&work, &text, &mut dictionary, &mut found.guesses);
                    keep_best(&mut found.guesses);
                }
                Ok(GuardedRead::Absent) => outcome.files_absent += 1,
                Ok(GuardedRead::Denied | GuardedRead::Refused) => outcome.files_refused += 1,
                Err(_) => outcome.files_read_failed += 1,
            }
        }
        found
    }

    fn weigh_file(
        &self,
        work: &Work,
        text: &str,
        dictionary: &mut Dictionary,
        guesses: &mut Vec<Guess>,
    ) {
        let path = work.file.path.as_str();
        let page = Page::read(path, text, &self.meanings, dictionary);
        let standing = Standing::of(path);
        for definition in &definitions(&work.rows, work.file.headings) {
            let (shares, least) = (&self.shares, LEAST_COVERED);
            if !page.may_cover(definition, shares, least, &self.meanings, dictionary)
                || !page.holds(definition)
            {
                continue;
            }
            let parts = page.parts(definition, &self.meanings, dictionary);
            let fit = score::fit(
                &self.shares,
                &parts,
                definition,
                standing,
                self.wanted,
                dictionary,
            );
            if fit.covered < LEAST_COVERED {
                continue;
            }
            let words = self.words(&fit, dictionary);
            guesses.push(Guess {
                score: fit.score,
                test: fit.test,
                hit: Hit {
                    path: path.to_owned(),
                    line: definition.line,
                    column: 0,
                    field: HitField::Symbol,
                    symbol_kind: Some(definition.kind),
                    text: definition.header.clone(),
                    match_kind: MatchKind::Idea,
                    terms_matched: words.len(),
                    terms: self.asked,
                    words,
                    score: (fit.score * 100.0) as i64,
                    source: HitSource::Index,
                },
            });
        }
    }

    /// The words of the description a definition matched, each with the word
    /// that stood for it when that was another one.
    fn words(&self, fit: &score::Fit, dictionary: &Dictionary) -> Vec<String> {
        self.terms
            .iter()
            .zip(&fit.found)
            .filter_map(|(term, found)| {
                let (kinship, place) = (*found)?;
                Some(match kinship {
                    Kinship::Own => term.word.clone(),
                    _ => format!("{} ({})", term.word, dictionary.word(place)),
                })
            })
            .collect()
    }
}
