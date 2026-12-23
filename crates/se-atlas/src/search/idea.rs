//! Finding code from a description, when nobody knows the name.
//!
//! `auto approve file removal` names nothing in the index, and the lines that
//! happen to hold two of its words are rarely the answer. So a description is
//! answered with definitions, in two stages. [`files`] ranks the indexed
//! files by the words they hold, letting other forms and close words stand in
//! ([`words`]), and keeps the best couple of hundred. Those are read through
//! custody by a few threads, cut into definitions along the stored line
//! ranges ([`parts`]), and each definition is scored on its name, owner,
//! comment, signature, text and code ([`score`]).
//!
//! These hits are guesses and say so: they are [`MatchKind::Idea`] and list
//! the words each one matched. Lines and names that hold the query exactly as
//! written still come first, and the plain word matches follow the guesses.
mod files;
mod parts;
mod score;
mod words;

use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    extract::{SymbolKind, display_name},
    store::ReadSnapshot,
};
use crate::search::{
    Budget, Hit, HitField, HitSource, KindFilter, MAX_LIMIT, MAX_MAX_BYTES, MatchKind, PageEnd,
    Scope, SearchOutcome, SearchRequest, index,
    query::{Literal, Word},
};
use files::{Choice, Chosen, Term};
use parts::{Definition, Dictionary, Meaning, Meanings, Page};
use score::{Standing, Wanted};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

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
/// Exact lines shown before the guesses; a definition named exactly always is.
const LEADING_LINES: usize = 3;
const MAX_WORKERS: usize = 8;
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
        return index::text(snapshot, root, request, words, literals, budget);
    }
    let mut outcome = SearchOutcome::default();
    let guesses = guess(snapshot, root, request, &ideas, budget, &mut outcome)?;
    let matched = if request.ideas == Ideas::Only {
        SearchOutcome::default()
    } else {
        // Every page is cut from the same list, so a later page never
        // repeats or skips a hit of an earlier one.
        let mut whole = request.clone();
        (whole.limit, whole.max_bytes) = (MAX_LIMIT, MAX_MAX_BYTES);
        index::text(snapshot, root, &whole, words, literals, budget)?
    };
    Ok(merge(request, outcome, guesses, matched))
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

/// Exact matches, then the guesses, then the other matches.
fn merge(
    request: &SearchRequest,
    ideas: SearchOutcome,
    guesses: Vec<Hit>,
    mut matched: SearchOutcome,
) -> SearchOutcome {
    let whole = squash(&request.query);
    let mut lines = 0usize;
    let (lead, rest): (Vec<Hit>, Vec<Hit>) = matched.hits.drain(..).partition(|hit| {
        let exact = hit.terms_matched == hit.terms && squash(&hit.text).contains(&whole);
        let line = exact && hit.field != HitField::Symbol;
        lines += usize::from(line);
        exact && (!line || lines <= LEADING_LINES)
    });
    let mut seen = HashSet::new();
    let ranked: Vec<Hit> = lead
        .into_iter()
        .chain(guesses)
        .chain(rest)
        .filter(|hit| seen.insert((hit.path.clone(), hit.line)))
        .collect();
    let mut outcome = matched;
    outcome.files_read += ideas.files_read;
    outcome.files_absent += ideas.files_absent;
    outcome.files_refused += ideas.files_refused;
    outcome.files_read_failed += ideas.files_read_failed;
    outcome.deadline_reached |= ideas.deadline_reached;
    outcome.candidate_files = outcome.candidate_files.max(ideas.candidate_files);
    let total = ranked.len();
    let (hits, end) = page(ranked, request);
    outcome.omitted += total - hits.len();
    outcome.page_end = match end {
        PageEnd::Complete if outcome.omitted > 0 => PageEnd::Limit,
        end => end,
    };
    if !hits.is_empty() {
        outcome.guesses.clear();
    }
    outcome.hits = hits;
    outcome.omitted_at_least |= outcome.stopped_early();
    outcome
}

fn page(ranked: Vec<Hit>, request: &SearchRequest) -> (Vec<Hit>, PageEnd) {
    let mut hits: Vec<Hit> = Vec::new();
    let mut bytes = 0usize;
    for hit in ranked {
        if hits.len() == request.limit() {
            return (hits, PageEnd::Limit);
        }
        bytes += hit.path.len() + hit.text.len() + super::rank::HIT_OVERHEAD;
        if bytes > request.max_bytes() && !hits.is_empty() {
            return (hits, PageEnd::Bytes);
        }
        hits.push(hit);
    }
    (hits, PageEnd::Complete)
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
    definitions: Vec<Definition>,
}

/// What every worker reads.
struct Task<'a> {
    root: &'a IndexSourceRoot,
    budget: &'a Budget,
    terms: &'a [Term],
    meanings: Meanings,
    wanted: Wanted,
    work: Vec<Work>,
    next: AtomicUsize,
}

/// One definition that fits.
struct Guess {
    file: usize,
    definition: usize,
    score: f64,
    /// The words of the description it matched, each with the word that
    /// stood for it when that was another one.
    words: Vec<String>,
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
    outcome.candidate_files = files.len();
    let mut work = Vec::new();
    for file in files {
        if budget.expired() {
            outcome.deadline_reached = true;
            break;
        }
        let definitions = definitions(snapshot, file.id)?;
        if !definitions.is_empty() {
            work.push(Work { file, definitions });
        }
    }
    let task = Task {
        root,
        budget,
        meanings: meanings(&terms),
        terms: &terms,
        wanted: Wanted {
            tests: words::asks_for(ideas, &["test", "spec", "fixtur"]),
        },
        work,
        next: AtomicUsize::new(0),
    };
    let mut guesses = Vec::new();
    for found in task.run() {
        guesses.extend(found.guesses);
        outcome.files_read += found.outcome.files_read;
        outcome.files_absent += found.outcome.files_absent;
        outcome.files_refused += found.outcome.files_refused;
        outcome.files_read_failed += found.outcome.files_read_failed;
        outcome.deadline_reached |= found.outcome.deadline_reached;
    }
    task.keep_best(&mut guesses);
    Ok(guesses
        .into_iter()
        .map(|guess| task.hit(guess, ideas.len()))
        .collect())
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

/// The definitions of a file a description can be about, by line.
fn definitions(snapshot: &ReadSnapshot<'_>, file: i64) -> Result<Vec<Definition>> {
    struct Row {
        id: i64,
        parent: Option<i64>,
        kind: Option<SymbolKind>,
        line: u32,
        end: u32,
        name: String,
        header: String,
    }
    let mut select = snapshot.connection().prepare_cached(
        "SELECT s.id, s.parent, s.kind, s.line, coalesce(s.end_line, s.line), v.tok, s.sig
         FROM sym s JOIN vocab v ON v.id = s.name WHERE s.file=?1 ORDER BY s.line, s.id",
    )?;
    let rows = select
        .query_map([file], |row| {
            let lower: String = row.get(5)?;
            let header: Option<String> = row.get(6)?;
            Ok(Row {
                id: row.get(0)?,
                parent: row.get(1)?,
                kind: SymbolKind::from_code(row.get(2)?),
                line: u32::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                end: u32::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                name: display_name(header.as_deref(), &lower),
                header: header.unwrap_or(lower),
            })
        })?
        .collect::<rusqlite::Result<Vec<Row>>>()?;
    let by_id: HashMap<i64, usize> = rows.iter().enumerate().map(|(at, r)| (r.id, at)).collect();
    let mut out = Vec::new();
    for row in &rows {
        let Some(kind) = row.kind.filter(|kind| answers(*kind)) else {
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
            match owner.kind {
                Some(SymbolKind::Module | SymbolKind::Namespace) => {
                    in_tests |= matches!(owner.name.as_str(), "tests" | "test");
                }
                _ => owners.insert(0, owner.name.clone()),
            }
            parent = owner.parent;
        }
        out.push(Definition {
            line: row.line,
            end: row.end.max(row.line),
            kind,
            name: row.name.clone(),
            header: row.header.clone(),
            owners,
            in_tests,
        });
    }
    Ok(out)
}

/// Kinds that can be the answer to a description. An enum value or a field
/// is part of its type, which is offered instead, and an `impl` block or
/// module is only a place where answers are.
fn answers(kind: SymbolKind) -> bool {
    match kind {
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
        | SymbolKind::Section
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
    /// Weigh every file on a few threads. The result does not depend on
    /// which thread took which file.
    fn run(&self) -> Vec<Found> {
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_WORKERS)
            .min(self.work.len().div_ceil(8));
        if workers <= 1 {
            return vec![self.weigh()];
        }
        thread::scope(|scope| {
            let threads: Vec<_> = (0..workers).map(|_| scope.spawn(|| self.weigh())).collect();
            threads
                .into_iter()
                .map(|thread| {
                    thread.join().unwrap_or_else(|_| Found {
                        outcome: SearchOutcome {
                            files_read_failed: 1,
                            ..SearchOutcome::default()
                        },
                        ..Found::default()
                    })
                })
                .collect()
        })
    }

    fn weigh(&self) -> Found {
        let mut found = Found::default();
        let mut dictionary = Dictionary::default();
        loop {
            let at = self.next.fetch_add(1, Ordering::Relaxed);
            let Some(work) = self.work.get(at) else {
                break;
            };
            if self.budget.expired() {
                found.outcome.deadline_reached = true;
                break;
            }
            let bytes = match self.root.read_guarded_file(&work.file.path) {
                Ok(GuardedRead::Source(source)) => source.bytes,
                Ok(GuardedRead::Absent) => {
                    found.outcome.files_absent += 1;
                    continue;
                }
                Ok(GuardedRead::Denied | GuardedRead::Refused) => {
                    found.outcome.files_refused += 1;
                    continue;
                }
                Err(_) => {
                    found.outcome.files_read_failed += 1;
                    continue;
                }
            };
            found.outcome.files_read += 1;
            self.weigh_file(
                at,
                work,
                &String::from_utf8_lossy(&bytes),
                &mut dictionary,
                &mut found,
            );
            self.keep_best(&mut found.guesses);
        }
        found
    }

    fn weigh_file(
        &self,
        at: usize,
        work: &Work,
        text: &str,
        dictionary: &mut Dictionary,
        found: &mut Found,
    ) {
        let page = Page::read(&work.file.path, text, &self.meanings, dictionary);
        let standing = Standing::of(&work.file.path);
        for (place, definition) in work.definitions.iter().enumerate() {
            if !page.holds(definition) {
                continue;
            }
            let parts = page.parts(definition, &self.meanings, dictionary);
            let fit = score::fit(
                self.terms,
                &parts,
                definition,
                standing,
                self.wanted,
                dictionary,
            );
            if fit.covered < LEAST_COVERED {
                continue;
            }
            let words = self
                .terms
                .iter()
                .zip(&fit.found)
                .filter_map(|(term, found)| {
                    let (kinship, place) = (*found)?;
                    Some(if kinship == words::Kinship::Own {
                        term.word.clone()
                    } else {
                        format!("{} ({})", term.word, dictionary.word(place))
                    })
                })
                .collect();
            found.guesses.push(Guess {
                file: at,
                definition: place,
                score: fit.score,
                words,
            });
        }
    }

    /// Order by score, then path and line, and keep the best.
    fn keep_best(&self, guesses: &mut Vec<Guess>) {
        guesses.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| {
                    self.work[a.file]
                        .file
                        .path
                        .cmp(&self.work[b.file].file.path)
                })
                .then(a.definition.cmp(&b.definition))
        });
        guesses.truncate(MAX_IDEAS);
    }

    fn hit(&self, guess: Guess, terms: usize) -> Hit {
        let work = &self.work[guess.file];
        let definition = &work.definitions[guess.definition];
        Hit {
            path: work.file.path.clone(),
            line: definition.line,
            field: HitField::Symbol,
            symbol_kind: Some(definition.kind),
            text: definition.header.clone(),
            match_kind: MatchKind::Idea,
            terms_matched: guess.words.len(),
            terms,
            words: guess.words,
            score: (guess.score * 100.0) as i64,
            source: HitSource::Index,
        }
    }
}
