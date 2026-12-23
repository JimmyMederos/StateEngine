//! Typo-tolerant code search over the Atlas v5 index, confirmed against the
//! files.
//!
//! The index names every file a query may match in: each query word resolves
//! to vocabulary tokens (exact, separator-stripped, then typo matches; see
//! [`fuzzy`]), and [`narrow`] finds the files of every token holding one of
//! those spellings. Punctuated words, quoted phrases and the literals of a
//! regex narrow the files the same way. All of those files are then read
//! through [`IndexSourceRoot`] custody, several at a time, and only lines
//! that really contain a match become hits; symbol definitions come straight
//! from the index. Every SQLite read runs inside one [`Reader::snapshot`].
//!
//! When the index cannot narrow a query (a regex without a literal, or a
//! query of operators alone), every indexed file in scope is read; before the
//! index has seen the whole tree, the tree is walked instead. Either way
//! [`SearchOutcome::scan_reason`] says so.
//!
//! An answer counts every match, on its page or not. When something was left
//! unexamined it says what and why: files past the deadline, files that hold
//! only some of several words, and files that could not be read are separate
//! counts.
//!
//! No hit is invented: a literal that is not confirmed yields nothing, and
//! close spellings found when nothing matched come back separately as
//! [`MatchKind::Guess`].
#![forbid(unsafe_code)]

pub(crate) mod confirm;
mod fuzzy;
mod idea;
mod index;
mod live;
mod narrow;
mod query;
mod rank;
mod read;
pub(crate) mod ref_lines;
mod ref_listed;
pub(crate) mod ref_members;
mod ref_scope;
mod run;
mod scan;
pub mod stop;
mod symbols;

use crate::index::{
    IndexError, Result,
    custody::IndexSourceRoot,
    extract::{LanguageTag, SymbolKind},
    store::Reader,
    walk::WalkOptions,
};
pub use confirm::{FileRead, hit_text};
pub use fuzzy::spellings;
pub(crate) use fuzzy::{max_distance, osa_distance};
pub use idea::Ideas;
pub use rank::Signal;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 200;
pub const DEFAULT_MAX_BYTES: usize = 16_384;
pub const MAX_MAX_BYTES: usize = 262_144;
/// The most hits a page may skip: a search holds every hit up to the end of
/// its page while it ranks them.
pub const MAX_OFFSET: usize = 50_000;
/// The soft deadline of a query answered from the index alone.
pub const DEFAULT_DEADLINE: Duration = Duration::from_millis(250);
/// The soft deadline of a search, which reads every file that may match. It
/// is a ceiling for very large trees and busy machines, not a target.
pub const SEARCH_DEADLINE: Duration = Duration::from_millis(1_500);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QueryMode {
    /// Words, punctuated literals and `"quoted phrases"`.
    #[default]
    Text,
    /// A regular expression, matched case-sensitively unless it says `(?i)`.
    Regex,
}

/// Which hits a search returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KindFilter {
    #[default]
    All,
    /// Symbol definitions only.
    Symbol,
    /// Lines of text, including declaration lines.
    Text,
    /// File paths only.
    Path,
}

#[derive(Clone, Debug)]
pub struct SearchRequest {
    pub query: String,
    pub mode: QueryMode,
    pub kind: KindFilter,
    /// Whether definitions that fit a description may answer.
    pub ideas: Ideas,
    /// Root-relative path prefixes, matched on whole components; empty
    /// searches everywhere.
    pub in_paths: Vec<String>,
    /// Languages to keep; empty keeps all.
    pub languages: Vec<LanguageTag>,
    /// Files that changed since they were indexed, root-relative: their lines
    /// and declarations are read from the files, never from the index.
    pub changed: Vec<String>,
    /// More files may have changed than `changed` names, so the files to read
    /// are listed from the tree.
    pub unsettled: bool,
    /// Ranked hits before the page, at most [`MAX_OFFSET`].
    pub offset: usize,
    /// Hits per page, at most [`MAX_LIMIT`]; zero means the default.
    pub limit: usize,
    /// Bytes of paths and text per page, at most [`MAX_MAX_BYTES`]; zero
    /// means the default.
    pub max_bytes: usize,
    pub deadline: Duration,
    /// Discovery rules for a live scan; pass the ones the index was built with.
    pub walk: WalkOptions,
}

impl SearchRequest {
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            mode: QueryMode::Text,
            kind: KindFilter::All,
            ideas: Ideas::Auto,
            in_paths: Vec::new(),
            languages: Vec::new(),
            changed: Vec::new(),
            unsettled: false,
            offset: 0,
            limit: DEFAULT_LIMIT,
            max_bytes: DEFAULT_MAX_BYTES,
            deadline: SEARCH_DEADLINE,
            walk: WalkOptions::default(),
        }
    }

    fn limit(&self) -> usize {
        match self.limit {
            0 => DEFAULT_LIMIT,
            n => n.min(MAX_LIMIT),
        }
    }

    fn max_bytes(&self) -> usize {
        match self.max_bytes {
            0 => DEFAULT_MAX_BYTES,
            n => n.min(MAX_MAX_BYTES),
        }
    }

    fn slice(&self) -> Slice {
        Slice {
            offset: self.offset.min(MAX_OFFSET),
            limit: self.limit(),
            max_bytes: self.max_bytes(),
        }
    }
}

/// The part of the ranked hits one page holds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Slice {
    /// Hits before it.
    pub offset: usize,
    pub limit: usize,
    /// Of paths and text; the first hit is kept whatever its size.
    pub max_bytes: usize,
}

impl Slice {
    /// Hits up to its end.
    pub fn reach(&self) -> usize {
        self.offset.saturating_add(self.limit)
    }
}

/// Where a hit came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HitSource {
    /// Index candidates, confirmed in the file where a line is shown.
    #[default]
    Index,
    /// A scan of every file in scope.
    LiveScan,
}

/// The part of a file a hit matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HitField {
    Symbol,
    Path,
    Signature,
    Body,
}

impl HitField {
    pub fn penalty(self) -> u8 {
        match self {
            Self::Symbol => 0,
            Self::Path => 10,
            Self::Signature => 20,
            Self::Body => 30,
        }
    }
}

/// How the query matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchKind {
    Exact,
    /// The same token once `-`, `_`, `.` and `:` are removed.
    Compact,
    /// A typo match `distance` edits away.
    Fuzzy {
        distance: u8,
    },
    /// The word starts, or is a subsequence of, the matched token.
    Partial,
    /// A punctuated literal or phrase, confirmed in the line.
    Literal,
    Regex,
    /// A definition that fits the description: a ranked guess.
    Idea,
    /// A close spelling offered when nothing matched; never a real hit.
    Guess,
}

impl MatchKind {
    pub fn evidence(self) -> u8 {
        match self {
            Self::Exact | Self::Literal | Self::Regex => 100,
            Self::Compact => 95,
            Self::Fuzzy { distance } => 70u8.saturating_sub(distance.saturating_mul(5)),
            Self::Partial => 60,
            Self::Idea => 50,
            Self::Guess => 0,
        }
    }

    fn distance(self) -> u8 {
        match self {
            Self::Fuzzy { distance } => distance,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub path: String,
    /// 1-based; 0 when the hit is the file's path.
    pub line: u32,
    /// The byte of the line where the first match starts, from 0; also 0 for
    /// a hit that no line was read for.
    pub column: u32,
    pub field: HitField,
    pub symbol_kind: Option<SymbolKind>,
    /// The line, the declaration header, or the path. For a guess, the
    /// suggested spelling.
    pub text: String,
    pub match_kind: MatchKind,
    pub terms_matched: usize,
    pub terms: usize,
    /// For an idea, the query words it matched, each with the word that stood
    /// for it when that was another one; empty for every other match.
    pub words: Vec<String>,
    pub score: i64,
    pub source: HitSource,
}

/// Why the page stopped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PageEnd {
    /// Every ranked hit is on the page.
    #[default]
    Complete,
    Limit,
    Bytes,
}

/// One search answer. Counts of files not read are kept apart by reason.
#[derive(Clone, Debug, Default)]
pub struct SearchOutcome {
    pub hits: Vec<Hit>,
    /// Close spellings, only when nothing matched.
    pub guesses: Vec<Hit>,
    pub source: HitSource,
    pub page_end: PageEnd,
    /// Every match found, on the page or not.
    pub matches: usize,
    /// Files holding a match.
    pub matching_files: usize,
    /// Definitions offered because they fit the description, on the page or
    /// not. They are guesses and never among [`Self::matches`].
    pub ideas: Offered,
    /// Matches found, and guesses, that come after the page.
    pub omitted: usize,
    /// True when there may be matches beyond those counted, because something
    /// was left unexamined: see [`SearchOutcome::stopped_early`].
    pub omitted_at_least: bool,
    /// Files in scope that may hold a match.
    pub candidate_files: usize,
    /// Files read to confirm or scan.
    pub files_read: usize,
    /// Candidates the deadline left unread.
    pub files_unread: usize,
    /// Candidates left unread because the page was already full of matches
    /// for more of the query's terms than they hold. A later page reads them.
    pub files_passed_over: usize,
    /// Files that hold only some of the query's words and are not among the
    /// best of those. No page reads them.
    pub files_beyond_best: usize,
    /// Indexed files no longer present.
    pub files_absent: usize,
    /// Files the policy or custody refused to open.
    pub files_refused: usize,
    pub files_read_failed: usize,
    /// Candidates that are not text.
    pub files_binary: usize,
    /// Files read only in part, being too large to read whole.
    pub files_partly_read: usize,
    pub deadline_reached: bool,
    /// Part of the tree could not be listed.
    pub scan_incomplete: bool,
    /// Why every file was scanned, when the index did not name the files.
    pub scan_reason: Option<ScanReason>,
}

/// The guesses made for a description.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offered {
    pub count: usize,
    /// The deadline left files unread that are worth a guess. What is said of
    /// the matches does not depend on it.
    pub cut: bool,
    /// The page ends among the guesses, and the matches that come after them
    /// were not looked for yet: the page they are on does that. Those counted
    /// are only the ones that lead.
    pub matches_later: bool,
}

/// Why a search read every file in scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanReason {
    /// Nothing has been committed to the index yet.
    ColdIndex,
    /// A first build is still publishing, so the index does not know every
    /// file.
    BuildUnfinished,
    /// Changes were lost, so the index does not know which files to doubt.
    ChangesUnknown,
    /// The query holds no word or identifier that narrows the files.
    NoIndexableTerms,
    /// A regex none of whose required literals narrows the files.
    NoLiteralAnchor,
}

impl SearchOutcome {
    /// Whether the search left something unexamined that its caller asked
    /// for: files past the deadline, files that failed or were read in part,
    /// a tree listed only in part, or a symbol row cap.
    pub fn stopped_early(&self) -> bool {
        self.deadline_reached
            || self.files_unread > 0
            || self.files_read_failed > 0
            || self.files_partly_read > 0
            || self.scan_incomplete
            || (self.omitted_at_least && !self.ideas.matches_later)
    }

    /// Whether [`Self::matches`] may be short of the true count: the search
    /// stopped early, left out files that hold only some of the words, or has
    /// shown guesses alone so far.
    pub fn matches_at_least(&self) -> bool {
        self.stopped_early()
            || self.ideas.matches_later
            || self.files_passed_over > 0
            || self.files_beyond_best > 0
    }

    /// Whether a later page may hold more than this one.
    pub fn more_pages(&self) -> bool {
        self.omitted > 0 || self.files_passed_over > 0 || self.ideas.matches_later
    }
}

/// Search the index behind `reader`, reading candidate files through `root`.
pub fn search(
    reader: &Reader,
    root: &IndexSourceRoot,
    request: &SearchRequest,
) -> Result<SearchOutcome> {
    let budget = Budget::start(request.deadline);
    let parsed = query::parse(&request.query, request.mode)?;
    if request.mode == QueryMode::Regex
        && matches!(request.kind, KindFilter::Symbol | KindFilter::Path)
    {
        return Err(IndexError::Invalid(
            "a regex search matches lines of text; search with kind all or text",
        ));
    }
    run::run(&reader.snapshot()?, root, request, parsed, &budget)
}

/// The soft deadline shared by every phase of one search.
pub struct Budget {
    /// `None` when the deadline is too far away to represent.
    until: Option<Instant>,
    /// Set when nobody waits for the answer any more.
    stop: Option<Arc<AtomicBool>>,
}

impl Budget {
    pub fn start(deadline: Duration) -> Self {
        Self {
            until: Instant::now().checked_add(deadline),
            stop: stop::current(),
        }
    }

    pub fn expired(&self) -> bool {
        let left = |stop: &Arc<AtomicBool>| stop.load(Ordering::Acquire);
        self.stop.as_ref().is_some_and(left)
            || self.until.is_some_and(|until| Instant::now() >= until)
    }

    /// Whether a file of `size` bytes can be read before the deadline.
    pub fn covers(&self, size: u64) -> bool {
        const BYTES_PER_MICROSECOND: u64 = 40;
        let needed = Duration::from_micros(size / BYTES_PER_MICROSECOND);
        self.until
            .is_none_or(|until| until.saturating_duration_since(Instant::now()) >= needed)
    }

    /// The instant the deadline falls, for work that checks it itself.
    pub fn until(&self) -> Option<Instant> {
        self.until
    }
}

/// The path and language scope of one request.
pub(crate) struct Scope {
    prefixes: Vec<String>,
    languages: Vec<LanguageTag>,
}

impl Scope {
    pub fn new(request: &SearchRequest) -> Self {
        let prefixes = request
            .in_paths
            .iter()
            .map(|prefix| {
                prefix
                    .replace('\\', "/")
                    .trim_start_matches("./")
                    .trim_matches('/')
                    .to_owned()
            })
            .filter(|prefix| !prefix.is_empty() && prefix != ".")
            .collect();
        Self {
            prefixes,
            languages: request.languages.clone(),
        }
    }

    pub fn filters(&self) -> bool {
        !self.prefixes.is_empty() || !self.languages.is_empty()
    }

    pub fn admits(&self, path: &str, lang: &str) -> bool {
        self.within(path) && self.speaks(lang)
    }

    /// Whether `path` may be in scope, before its text says which language
    /// it holds.
    pub fn may_admit(&self, path: &str) -> bool {
        self.admits(path, LanguageTag::detect(path).as_str())
            || self.open(path) && self.within(path)
    }

    /// Whether only the text of `path` tells if its language is asked for.
    pub fn open(&self, path: &str) -> bool {
        !self.languages.is_empty() && LanguageTag::open(path)
    }

    /// Whether a file [`Self::may_admit`] let through is in scope.
    pub fn admits_text(&self, path: &str, text: &str) -> bool {
        !self.open(path) || self.speaks(LanguageTag::detect_in(path, text).as_str())
    }

    fn within(&self, path: &str) -> bool {
        self.prefixes.is_empty()
            || self.prefixes.iter().any(|prefix| {
                path.strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            })
    }

    fn speaks(&self, lang: &str) -> bool {
        self.languages.is_empty() || self.languages.iter().any(|tag| tag.as_str() == lang)
    }
}
