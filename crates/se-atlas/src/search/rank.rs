//! Scoring, de-duplication and paging of search candidates.
//!
//! Each candidate records the best evidence it holds for every query term.
//! Order is: more terms matched first, then fewer typo-matched terms (so an
//! exact match always outranks a typo match covering the same terms), then
//! the project's own files before data, generated and vendored ones, then the
//! capitals asked for, then [`Signal`], then score, then path and line. The score adds per-term
//! evidence and live idf, subtracts a field penalty, and adds bonuses for a
//! full separator-stripped match and for matching every term.
use crate::index::extract::{SymbolKind, flags};
use crate::query::leftovers::data;
use crate::search::{Hit, HitField, HitSource, MatchKind, PageEnd, Slice};
use std::{cmp::Reverse, collections::HashMap};

/// What kind of place a hit is, best first: among hits with equal evidence,
/// a definition in production code leads, then other production source,
/// then tests, then docs and fixtures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signal {
    Definition,
    Source,
    Test,
    Docs,
}

impl Signal {
    /// The signal of a hit at root-relative `path`; `definition` marks a
    /// symbol declaration. Directory and file names compare ignoring ASCII
    /// case, and docs win over tests, so `tests/fixtures/` is a fixture.
    pub fn of(path: &str, definition: bool) -> Self {
        let mut parts = path.rsplit(['/', '\\']);
        let name = parts.next().unwrap_or_default().to_ascii_lowercase();
        let in_dir = |names: &[&str]| {
            parts
                .clone()
                .any(|dir| names.iter().any(|name| dir.eq_ignore_ascii_case(name)))
        };
        let (_, extension) = name.rsplit_once('.').unwrap_or((name.as_str(), ""));
        if in_dir(&["docs", "doc", "fixtures", "__fixtures__", "testdata"])
            || matches!(extension, "md" | "mdx" | "markdown" | "rst" | "txt")
        {
            Self::Docs
        } else if crate::index::extract::covers::is_test_path(path) {
            Self::Test
        } else if definition {
            Self::Definition
        } else {
            Self::Source
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Definition => "definition",
            Self::Source => "source",
            Self::Test => "test",
            Self::Docs => "docs",
        }
    }
}

const FULL_COMPACT_BONUS: i64 = 500;
const ALL_TERMS_BONUS: i64 = 300;
const COVERAGE_BONUS: i64 = 100;
const EXACT_CASE_BONUS: i64 = 40;
const COMMENT_LINE_PENALTY: i64 = 50;
/// Bytes charged per hit beyond its path and text.
const HIT_OVERHEAD: usize = 32;

/// The evidence one term has at one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TermHit {
    pub kind: MatchKind,
    pub evidence: u8,
    /// Live inverse document frequency, scaled by 20.
    pub idf: u16,
}

impl TermHit {
    fn better_than(self, other: Self) -> bool {
        (self.evidence, self.idf) > (other.evidence, other.idf)
    }

    fn typo(self) -> bool {
        self.evidence < MatchKind::Compact.evidence()
    }
}

/// Inverse document frequency points for a token in `df` of `files` files.
pub(crate) fn idf(files: u64, df: usize) -> u16 {
    let ratio = files.max(1) as f64 / df.max(1) as f64;
    ((1.0 + ratio).ln() * 20.0)
        .round()
        .clamp(0.0, f64::from(u16::MAX)) as u16
}

/// Whether a line may have been written by hand, readable ones first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Length {
    Readable,
    /// Minified code or data.
    Data,
}

/// Whose text a hit is in: the project's own code and prose come first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Origin {
    #[default]
    Own,
    /// Data and settings, generated files, and other people's code.
    Aside,
}

impl Origin {
    /// `flags` are what the index says of the file, or zero.
    pub fn of(path: &str, flags: u32) -> Self {
        const OTHERS: [&str; 8] = [
            "vendor",
            "vendored",
            "third-party",
            "third_party",
            "thirdparty",
            "node_modules",
            "site-packages",
            "licenses",
        ];
        let mut folders = path.rsplit('/').skip(1);
        let others = folders.any(|name| OTHERS.iter().any(|one| name.eq_ignore_ascii_case(one)));
        if others || flags & (flags::GENERATED | flags::MINIFIED) != 0 || data(path) {
            Self::Aside
        } else {
            Self::Own
        }
    }
}

/// How the query's one word is spelled at a hit, best first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Spelling {
    /// Just as asked, capitals included: whoever asks for `TODO` does not
    /// mean `todo`.
    Capitals,
    /// Just as asked, without capitals: `session` may well mean `Session`.
    Same,
    #[default]
    Other,
}

/// One place a query may have matched, before paging.
#[derive(Clone, Debug)]
pub(crate) struct Candidate {
    /// Index file id, or a scan ordinal for live hits.
    pub file: i64,
    pub path: String,
    pub line: u32,
    pub field: HitField,
    pub symbol_kind: Option<SymbolKind>,
    pub text: String,
    pub terms: Vec<Option<TermHit>>,
    pub full_compact: bool,
    pub spelling: Spelling,
    pub origin: Origin,
    pub comment_line: bool,
    pub length: Length,
    /// The byte of its line where the first match starts, once known.
    pub at: Option<usize>,
}

impl Candidate {
    pub fn new(file: i64, path: &str, line: u32, field: HitField, terms: usize) -> Self {
        Self {
            file,
            path: path.to_owned(),
            line,
            field,
            symbol_kind: None,
            text: String::new(),
            terms: vec![None; terms],
            full_compact: false,
            spelling: Spelling::Other,
            origin: Origin::Own,
            comment_line: false,
            length: Length::Readable,
            at: None,
        }
    }

    pub fn record(&mut self, term: usize, hit: TermHit) {
        if let Some(slot) = self.terms.get_mut(term)
            && slot.is_none_or(|known| hit.better_than(known))
        {
            *slot = Some(hit);
        }
    }

    pub fn matched(&self) -> usize {
        self.terms.iter().flatten().count()
    }

    fn typos(&self) -> usize {
        self.terms.iter().flatten().filter(|hit| hit.typo()).count()
    }

    fn score(&self) -> i64 {
        let total = self.terms.len().max(1) as i64;
        let matched = self.matched() as i64;
        let evidence: i64 = self
            .terms
            .iter()
            .flatten()
            .map(|hit| i64::from(hit.evidence) * 10 + i64::from(hit.idf))
            .sum();
        let mut score = evidence - i64::from(self.field.penalty()) * 10;
        score += COVERAGE_BONUS * matched / total;
        if matched == total {
            score += ALL_TERMS_BONUS;
        }
        if self.full_compact {
            score += FULL_COMPACT_BONUS;
        }
        score += i64::from(self.spelling != Spelling::Other) * EXACT_CASE_BONUS
            - i64::from(self.comment_line && self.field == HitField::Body) * COMMENT_LINE_PENALTY;
        score
    }

    /// What the hit's place says of it. A field or an enum value belongs to
    /// the definition around it and is none of its own.
    pub fn signal(&self) -> Signal {
        let definition =
            self.field == HitField::Symbol && !self.symbol_kind.is_some_and(SymbolKind::is_member);
        Signal::of(&self.path, definition)
    }

    /// Where this ranks, best first, given the [`Signal`] of its place; ties
    /// break by path and line.
    pub fn order(&self, signal: Signal) -> Order {
        (
            self.length,
            Reverse(self.matched()),
            self.typos(),
            self.origin,
            self.spelling != Spelling::Capitals,
            signal,
            self.spelling,
            Reverse(self.score()),
        )
    }

    /// The weakest evidence among matched terms names the match.
    fn match_kind(&self) -> MatchKind {
        self.terms
            .iter()
            .flatten()
            .min_by_key(|hit| (hit.evidence, Reverse(hit.kind.distance())))
            .map_or(MatchKind::Exact, |hit| hit.kind)
    }

    /// Fold another candidate for the same place into this one, keeping the
    /// richer field (a symbol over a plain line) and each term's best hit.
    fn absorb(&mut self, other: Self) {
        if other.field.penalty() < self.field.penalty() {
            self.field = other.field;
            self.symbol_kind = other.symbol_kind;
            if !other.text.is_empty() {
                self.text = other.text;
            }
        } else if self.text.is_empty() {
            self.text = other.text;
        }
        for (term, hit) in other.terms.into_iter().enumerate() {
            if let Some(hit) = hit {
                self.record(term, hit);
            }
        }
        self.full_compact |= other.full_compact;
        self.spelling = self.spelling.min(other.spelling);
        self.comment_line &= self.field == HitField::Body;
        self.length = self.length.min(other.length);
        self.at = self.at.or(other.at);
    }
}

/// Lines of a readable length, then more terms matched, then fewer typos,
/// then the project's own files, then the capitals asked for, then signal,
/// then the word spelled just as asked, then score. A line of minified code
/// or data holds every word there is.
pub(crate) type Order = (
    Length,
    Reverse<usize>,
    usize,
    Origin,
    bool,
    Signal,
    Spelling,
    Reverse<i64>,
);

/// Candidates keyed by `(file, line)`; adding one twice merges them.
#[derive(Default)]
pub(crate) struct Candidates {
    by_place: HashMap<(i64, u32), Candidate>,
}

impl Candidates {
    pub fn add(&mut self, candidate: Candidate) {
        if candidate.matched() == 0 {
            return;
        }
        match self.by_place.entry((candidate.file, candidate.line)) {
            std::collections::hash_map::Entry::Occupied(mut known) => {
                known.get_mut().absorb(candidate);
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(candidate);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.by_place.len()
    }

    /// Whether a candidate at this place is known, so that another found
    /// there is the same hit.
    pub fn holds(&self, file: i64, line: u32) -> bool {
        self.by_place.contains_key(&(file, line))
    }

    pub fn values(&self) -> impl Iterator<Item = &Candidate> {
        self.by_place.values()
    }

    pub fn into_values(self) -> impl Iterator<Item = Candidate> {
        self.by_place.into_values()
    }

    pub fn retain(&mut self, keep: impl Fn(&Candidate) -> bool) {
        self.by_place.retain(|_, candidate| keep(candidate));
    }

    pub fn into_ranked(self) -> Vec<Candidate> {
        let mut ranked: Vec<_> = self
            .by_place
            .into_values()
            .map(|candidate| {
                let signal = candidate.signal();
                (candidate.order(signal), candidate)
            })
            .collect();
        ranked.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.path.cmp(&b.1.path))
                .then(a.1.line.cmp(&b.1.line))
        });
        ranked.into_iter().map(|(_, candidate)| candidate).collect()
    }
}

/// The hits of `slice`, and how the page ended.
pub(crate) fn page(ranked: impl IntoIterator<Item = Hit>, slice: Slice) -> (Vec<Hit>, PageEnd) {
    let mut hits: Vec<Hit> = Vec::new();
    let mut bytes = 0usize;
    let mut end = PageEnd::Complete;
    for hit in ranked.into_iter().skip(slice.offset) {
        if hits.len() == slice.limit {
            end = PageEnd::Limit;
            break;
        }
        let cost = hit.path.len() + hit.text.len() + HIT_OVERHEAD;
        if bytes + cost > slice.max_bytes && !hits.is_empty() {
            end = PageEnd::Bytes;
            break;
        }
        bytes += cost;
        hits.push(hit);
    }
    (hits, end)
}

pub(crate) fn to_hit(candidate: Candidate, source: HitSource) -> Hit {
    Hit {
        score: candidate.score(),
        match_kind: candidate.match_kind(),
        terms_matched: candidate.matched(),
        terms: candidate.terms.len(),
        words: Vec::new(),
        path: candidate.path,
        line: candidate.line,
        column: u32::try_from(candidate.at.unwrap_or(0)).unwrap_or(u32::MAX),
        field: candidate.field,
        symbol_kind: candidate.symbol_kind,
        text: candidate.text,
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(kind: MatchKind) -> TermHit {
        TermHit {
            kind,
            evidence: kind.evidence(),
            idf: 40,
        }
    }

    fn candidate(path: &str, line: u32, field: HitField, terms: &[Option<MatchKind>]) -> Candidate {
        let mut out = Candidate::new(i64::from(line), path, line, field, terms.len());
        for (term, kind) in terms.iter().enumerate() {
            if let Some(kind) = kind {
                out.record(term, hit(*kind));
            }
        }
        out
    }

    fn order(list: Vec<Candidate>) -> Vec<(String, u32)> {
        let mut all = Candidates::default();
        for item in list {
            all.add(item);
        }
        all.into_ranked()
            .into_iter()
            .map(|c| (c.path, c.line))
            .collect()
    }

    #[test]
    fn exact_beats_typo_even_in_a_better_field() {
        let typo = MatchKind::Fuzzy { distance: 1 };
        let ranked = order(vec![
            candidate("a.rs", 1, HitField::Symbol, &[Some(typo)]),
            candidate("z.rs", 9, HitField::Body, &[Some(MatchKind::Exact)]),
        ]);
        assert_eq!(ranked[0], ("z.rs".into(), 9));
    }

    #[test]
    fn coverage_then_field_then_path_and_line_break_ties() {
        let exact = Some(MatchKind::Exact);
        let typo = Some(MatchKind::Fuzzy { distance: 2 });
        let ranked = order(vec![
            candidate("b.rs", 4, HitField::Body, &[exact, None]),
            candidate("c.rs", 2, HitField::Body, &[typo, exact]),
            candidate("a.rs", 7, HitField::Body, &[exact, None]),
            candidate("a.rs", 3, HitField::Body, &[exact, None]),
            candidate("d.rs", 5, HitField::Symbol, &[exact, None]),
        ]);
        let paths: Vec<_> = ranked.iter().map(|(p, l)| format!("{p}:{l}")).collect();
        assert_eq!(paths, ["c.rs:2", "d.rs:5", "a.rs:3", "a.rs:7", "b.rs:4"]);
    }

    #[test]
    fn a_line_and_its_symbol_merge_into_the_symbol_hit() {
        let mut line = candidate(
            "a.rs",
            3,
            HitField::Signature,
            &[None, Some(MatchKind::Exact)],
        );
        line.text = "pub fn open(path: &Path)".into();
        let mut symbol = candidate("a.rs", 3, HitField::Symbol, &[Some(MatchKind::Exact), None]);
        symbol.symbol_kind = Some(SymbolKind::Function);
        symbol.text = "pub fn open(path: &Path)".into();
        let mut all = Candidates::default();
        all.add(line);
        all.add(symbol);
        let ranked = all.into_ranked();
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].field, HitField::Symbol);
        assert_eq!(ranked[0].matched(), 2);
        let slice = Slice {
            offset: 0,
            limit: 20,
            max_bytes: 16_384,
        };
        let hits = ranked.into_iter().map(|hit| to_hit(hit, HitSource::Index));
        let (hits, end) = page(hits, slice);
        assert_eq!((hits.len(), end), (1, PageEnd::Complete));
        assert_eq!(hits[0].symbol_kind, Some(SymbolKind::Function));
    }

    #[test]
    fn idf_rewards_rare_tokens() {
        assert!(idf(2_000, 1) > idf(2_000, 1_000));
        assert_eq!(idf(0, 0), idf(1, 1));
    }
}
