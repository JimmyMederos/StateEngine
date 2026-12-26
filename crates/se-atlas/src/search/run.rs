//! One search from start to finish: name the files that may match, look up
//! the symbols, read the files, and cut one page from everything found.
//!
//! Every file that may match is read, so an answer is complete unless it says
//! otherwise. Two things leave files unread, and they are counted apart. One
//! is the deadline. The other is a query of several plain words: every file
//! that may hold all of them is read, but a line holding only some of them is
//! looked for in the best files alone, and not at all once the page is full
//! of lines matching more words than the files left could.
use crate::index::{
    Result,
    custody::{GuardedOpen, GuardedRead, IndexSourceRoot},
    decode,
    extract::LanguageTag,
    store::ReadSnapshot,
};
use crate::search::{
    Budget, HitField, HitSource, KindFilter, PageEnd, QueryMode, ScanReason, Scope, SearchOutcome,
    SearchRequest, Slice,
    confirm::Covers,
    idea,
    index::Plan,
    live::{self, Progress},
    narrow::{self, Files, Tokens},
    query::{Literal, Need, Parsed, Word},
    rank::{self, Candidates, Origin, to_hit},
    read::{self, FileRows, tf_points},
    scan::{Best, Content, Scan, ScanFile},
    symbols,
};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Files put in path order together, so that siblings share directory
/// handles while the most promising files are still read first.
const BLOCK: usize = 256;
/// Files read for lines holding only some of a query's plain words. Common
/// words are in most files, and a line with two of them says little.
const PARTIAL_FILES: usize = 50;

pub(crate) fn run(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    request: &SearchRequest,
    parsed: Parsed,
    budget: &Budget,
) -> Result<SearchOutcome> {
    match parsed {
        Parsed::Regex(need) => regex(snapshot, root, request, need, budget, request.slice()),
        Parsed::Text { words, literals } => {
            idea::text(snapshot, root, request, &words, &literals, budget)
        }
    }
}

/// The lines of `slice` that the request's regex, which needs `need`, matches.
pub(crate) fn regex(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    request: &SearchRequest,
    need: Need,
    budget: &Budget,
    slice: Slice,
) -> Result<SearchOutcome> {
    let plan = Plan::regex(need);
    let mut search = Search::new(snapshot, root, request, budget, &plan, &[]);
    search.slice = slice;
    search.run(live::progress(snapshot.connection())?)
}

/// The lines holding one of `names` as a word of its own, spelled the same:
/// how many, and at most `limit` of them.
pub(crate) fn words(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    names: &BTreeSet<String>,
    limit: usize,
    budget: &Budget,
) -> Result<SearchOutcome> {
    let word = |name: &String| {
        let name_char = |c: char| c.is_alphanumeric() || c == '_';
        let edge = |stands: bool| if stands { r"\b" } else { "" };
        let (from, to) = (name.starts_with(name_char), name.ends_with(name_char));
        format!("{}{}{}", edge(from), regex_syntax::escape(name), edge(to))
    };
    let request = SearchRequest {
        mode: QueryMode::Regex,
        kind: KindFilter::Text,
        ..SearchRequest::new(names.iter().map(word).collect::<Vec<_>>().join("|"))
    };
    let need = Need::one_of(names.iter().map(|name| Need::name(name)).collect());
    let plan = Plan::regex(need);
    let mut search = Search::new(snapshot, root, &request, budget, &plan, &[]);
    search.lines_only = true;
    search.slice = Slice {
        offset: 0,
        limit,
        max_bytes: usize::MAX,
    };
    search.run(live::progress(snapshot.connection())?)
}

/// The hits for words and literals: as spelled first, then, for a
/// single one spelled so nowhere, by close spellings and inside longer words.
pub(crate) fn text(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    request: &SearchRequest,
    words: &[Word],
    literals: &[Literal],
    budget: &Budget,
) -> Result<SearchOutcome> {
    let progress = live::progress(snapshot.connection())?;
    let plan = if progress == Progress::Cold {
        Plan::unindexed(&request.query, words, literals)
    } else {
        Plan::text(snapshot, &request.query, words, literals)?
    };
    let search =
        |plan: &Plan| Search::new(snapshot, root, request, budget, plan, literals).run(progress);
    let spelled = plan.as_spelled();
    let outcome = search(spelled.as_ref().unwrap_or(&plan))?;
    // Without close spellings, a word no file may hold is nowhere at all.
    let settled = spelled.is_none() && (outcome.candidate_files == 0 || plan.terms != 1);
    if settled || outcome.matches > 0 || outcome.deadline_reached || progress == Progress::Cold {
        return Ok(outcome);
    }
    search(&plan.anywhere(words, literals))
}

/// The state one search builds up.
struct Search<'a, 's> {
    snapshot: &'a ReadSnapshot<'s>,
    root: &'a IndexSourceRoot,
    request: &'a SearchRequest,
    budget: &'a Budget,
    plan: &'a Plan,
    literals: &'a [Literal],
    scope: Scope,
    rows: FileRows<'a>,
    outcome: SearchOutcome,
    /// Hits that need no reading: symbols and paths.
    found: Candidates,
    slice: Slice,
    /// No hit is asked whether it declares something, which costs a lookup
    /// for every file.
    lines_only: bool,
}

/// Files that may hold at most `terms` of the query's terms, in the order to
/// read them.
struct Tier {
    terms: usize,
    files: Vec<ScanFile>,
}

impl<'a, 's> Search<'a, 's> {
    fn new(
        snapshot: &'a ReadSnapshot<'s>,
        root: &'a IndexSourceRoot,
        request: &'a SearchRequest,
        budget: &'a Budget,
        plan: &'a Plan,
        literals: &'a [Literal],
    ) -> Self {
        Self {
            snapshot,
            root,
            request,
            budget,
            plan,
            literals,
            scope: Scope::new(request),
            rows: FileRows::new(snapshot.connection()),
            outcome: SearchOutcome::default(),
            found: Candidates::default(),
            slice: request.slice(),
            lines_only: false,
        }
    }

    fn run(mut self, progress: Progress) -> Result<SearchOutcome> {
        let changed = self.changed()?;
        self.symbols(progress, &changed)?;
        let tiers = self.files(progress, &changed)?;
        let best = self.read(tiers)?;
        self.page(best)
    }

    /// Files in scope that changed since they were indexed. What the index
    /// says of them is not used.
    fn changed(&self) -> Result<Vec<ScanFile>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (path, fresh) in self.request.changed.iter().zip(1i64..) {
            if !crate::index::policy::file_denied(path)
                && self.scope.may_admit(path)
                && seen.insert(path)
            {
                let known = read::id_of(self.snapshot.connection(), path)?;
                out.push(ScanFile {
                    // Below any id a tree walk gives.
                    id: known.unwrap_or(i64::MIN + fresh),
                    path: path.clone(),
                    live: true,
                    size: 0,
                    origin: Origin::of(path, 0),
                    content: if self.root.is_link(path)? {
                        Content::Link
                    } else {
                        Content::Text
                    },
                });
            }
        }
        Ok(out)
    }

    fn symbols(&mut self, progress: Progress, changed: &[ScanFile]) -> Result<()> {
        if !matches!(self.request.kind, KindFilter::All | KindFilter::Symbol) || self.plan.regex {
            return Ok(());
        }
        if progress == Progress::Cold {
            return Ok(());
        }
        let conn = self.snapshot.connection();
        let (rows, found) = (&mut self.rows, &mut self.found);
        let (files, capped) = if self.plan.literal_terms.is_empty() {
            symbols::token_hits(conn, self.plan, &self.scope, rows, found)?
        } else {
            let (plan, literals) = (self.plan, self.literals);
            symbols::literal_hits(self.snapshot, plan, literals, &self.scope, rows, found)?
        };
        let stale: HashSet<i64> = changed.iter().map(|file| file.id).collect();
        found.retain(|hit| !stale.contains(&hit.file));
        if self.request.kind == KindFilter::Symbol {
            self.outcome.candidate_files = files.difference(&stale).count();
            // Any other search still finds a declaration past the cap as a
            // line of text.
            self.outcome.omitted_at_least |= capped;
        }
        Ok(())
    }

    /// The files to read, and the hits their paths make.
    fn files(&mut self, progress: Progress, changed: &[ScanFile]) -> Result<Vec<Tier>> {
        // Part of the tree could not be listed, now or when it was indexed.
        self.outcome.scan_incomplete |= progress == Progress::Partly;
        let symbols = self.request.kind == KindFilter::Symbol;
        let building = matches!(progress, Progress::Cold | Progress::Publishing);
        let mut tiers = if building || (self.request.unsettled && !symbols) {
            self.tree_files(progress)?
        } else if symbols {
            // The index has every declaration but those of changed files,
            // and it cannot say which files those are while it is unsettled.
            self.outcome.scan_incomplete |= self.request.unsettled;
            Vec::new()
        } else {
            self.indexed_files()?
        };
        for tier in &mut tiers {
            tier.files.retain(|file| file.live || !symbols);
        }
        if !changed.is_empty() {
            let stale: HashSet<&str> = changed.iter().map(|file| file.path.as_str()).collect();
            for tier in &mut tiers {
                tier.files
                    .retain(|file| !stale.contains(file.path.as_str()));
            }
            tiers.splice(0..0, self.one_tier(changed.to_vec()));
        }
        if matches!(self.request.kind, KindFilter::All | KindFilter::Path) && !self.plan.regex {
            for file in tiers.iter().flat_map(|tier| &tier.files) {
                if let Some(mut hit) = self.plan.path_hit(file.id, &file.path)
                    && self.stands(file)?
                {
                    hit.origin = file.origin;
                    self.found.add(hit);
                }
            }
        }
        if self.request.kind == KindFilter::Path {
            self.outcome.candidate_files = count(&tiers);
            return Ok(Vec::new());
        }
        for tier in &mut tiers {
            tier.files.retain(|file| {
                self.outcome.files_binary += usize::from(file.content == Content::Data);
                file.content == Content::Text
            });
        }
        self.outcome.candidate_files += count(&tiers);
        Ok(tiers)
    }

    /// Whether `file` is there and in a language asked for, looked at only
    /// when the index does not say.
    fn stands(&self, file: &ScanFile) -> Result<bool> {
        let path = file.path.as_str();
        if self.scope.open(path) {
            let named = || self.scope.admits(path, LanguageTag::detect(path).as_str());
            return Ok(match self.root.read_guarded_file(path)? {
                GuardedRead::Source(source) => decode::text(&source.bytes)
                    .map_or_else(named, |text| self.scope.admits_text(path, &text)),
                _ => file.content == Content::Link && named(),
            });
        }
        if !file.live || file.content == Content::Link {
            return Ok(true);
        }
        let open = self.root.open_guarded_file(path)?;
        Ok(matches!(open, GuardedOpen::File(_)))
    }

    fn tree_files(&mut self, progress: Progress) -> Result<Vec<Tier>> {
        let indexed = if progress == Progress::Cold {
            HashMap::new()
        } else {
            read::ids_by_path(self.snapshot.connection())?
        };
        let walk = &self.request.walk;
        let (files, whole) = live::tree(self.root, walk, &self.scope, &indexed, self.budget)?;
        self.outcome.scan_incomplete |= !whole;
        self.outcome.deadline_reached |= !whole && self.budget.expired();
        self.scanned(match progress {
            Progress::Cold => ScanReason::ColdIndex,
            Progress::Publishing => ScanReason::BuildUnfinished,
            Progress::Built | Progress::Partly => ScanReason::ChangesUnknown,
        });
        Ok(self.one_tier(files))
    }

    fn scanned(&mut self, reason: ScanReason) {
        self.outcome.source = HitSource::LiveScan;
        self.outcome.scan_reason = Some(reason);
    }

    fn one_tier(&self, files: Vec<ScanFile>) -> Vec<Tier> {
        vec![Tier {
            terms: self.plan.terms,
            files,
        }]
    }

    /// The indexed files that may match, grouped by how many terms each may
    /// hold and ordered by how much they hold.
    fn indexed_files(&mut self) -> Result<Vec<Tier>> {
        let conn = self.snapshot.connection();
        let needs = &self.plan.needs;
        let Some(tokens) = Tokens::find(self.snapshot, needs.iter(), self.budget)? else {
            self.outcome.deadline_reached = true;
            let mut files = read::all_files(conn, &self.scope)?;
            files.retain(|file| file.content == Content::Text);
            self.outcome.files_unread = files.len();
            return Ok(Vec::new());
        };
        let files = Files::new(self.snapshot, tokens);
        let Some(mut held) = self.held(&files)? else {
            self.scanned(if self.plan.regex {
                ScanReason::NoLiteralAnchor
            } else {
                ScanReason::NoIndexableTerms
            });
            return Ok(self.one_tier(read::all_files(conn, &self.scope)?));
        };
        for file in narrow::incomplete(conn)? {
            held.entry(file).or_default().terms = self.plan.terms;
        }
        let mut ranked: Vec<(Held, i64)> = held.into_iter().map(|(file, h)| (h, file)).collect();
        ranked.sort_unstable_by(|(a, x), (b, y)| b.cmp(a).then(x.cmp(y)));
        let mut tiers: Vec<Tier> = Vec::new();
        let mut partial = 0usize;
        for (held, id) in ranked {
            let Some(row) = self.rows.admitted(id, &self.scope)? else {
                continue;
            };
            // Data and links cost no reading, only a look at their names.
            let read = row.content == Content::Text;
            if read && self.several() && held.terms < self.plan.terms {
                partial += 1;
                if partial > PARTIAL_FILES {
                    self.outcome.files_beyond_best += 1;
                    continue;
                }
            }
            let file = ScanFile {
                id,
                path: row.path.clone(),
                live: false,
                content: row.content,
                size: row.size,
                origin: row.origin,
            };
            match tiers.last_mut() {
                Some(tier) if tier.terms == held.terms => tier.files.push(file),
                _ => tiers.push(Tier {
                    terms: held.terms,
                    files: vec![file],
                }),
            }
        }
        for tier in &mut tiers {
            for block in tier.files.chunks_mut(BLOCK) {
                block.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            }
        }
        Ok(tiers)
    }

    /// The files that may hold a hit: every literal, or any plain word when
    /// there is no literal. `None` when nothing narrows them.
    fn held(&self, files: &Files<'_, '_>) -> Result<Option<HashMap<i64, Held>>> {
        let mut held: HashMap<i64, Held> = HashMap::new();
        // Terms any file may hold, and whether a plain word is one of them.
        let (mut open, mut open_word) = (0usize, false);
        let mut literals = 0usize;
        for (term, need) in self.plan.needs.iter().enumerate() {
            let literal = self.plan.literal_terms.contains(&term);
            let Some(holders) = files.of(need)? else {
                open += 1;
                open_word |= !literal;
                continue;
            };
            literals += usize::from(literal);
            for (file, tf) in holders {
                let known = held.entry(file).or_default();
                known.terms += 1;
                known.literals += usize::from(literal);
                known.weight += tf_points(tf);
            }
        }
        if open == self.plan.needs.len() {
            return Ok(None);
        }
        if open_word && literals == 0 {
            let conn = self.snapshot.connection();
            for file in read::all_files(conn, &self.scope)? {
                held.entry(file.id).or_default();
            }
        }
        held.retain(|_, held| held.literals == literals);
        held.values_mut().for_each(|held| held.terms += open);
        if self.several() {
            self.weigh(&mut held)?;
        }
        Ok(Some(held))
    }

    /// The query is several plain words.
    fn several(&self) -> bool {
        self.plan.terms > 1 && self.plan.literal_terms.is_empty()
    }

    /// Weigh files for a query of several words by the words themselves,
    /// rare ones most, and not by longer words that happen to contain them.
    /// A file that cannot hold every word is only as good as its weight.
    fn weigh(&self, held: &mut HashMap<i64, Held>) -> Result<()> {
        let mut weights: Vec<HashMap<i64, u32>> = vec![HashMap::new(); self.plan.terms];
        for token in &self.plan.symbol_tokens {
            let weight = u32::from(token.hit.evidence) * 10 + u32::from(token.hit.idf);
            for (file, tf) in self.snapshot.files_of_any(&[token.id])? {
                for (term, weights) in weights.iter_mut().enumerate() {
                    if matches!(token.covers, Covers::Words) || token.covers == Covers::Term(term) {
                        let best = weights.entry(file).or_default();
                        *best = (*best).max(weight + tf_points(tf));
                    }
                }
            }
        }
        for (file, held) in held.iter_mut() {
            held.weight = weights.iter().filter_map(|files| files.get(file)).sum();
            if held.terms < self.plan.terms {
                held.terms = self.plan.terms - 1;
            }
        }
        Ok(())
    }

    /// Read the tiers in order until the page cannot change any more.
    fn read(&mut self, tiers: Vec<Tier>) -> Result<Best> {
        let keep = self.slice.reach().saturating_add(1);
        let mut best = Best::new(keep);
        if tiers.iter().all(|tier| tier.files.is_empty()) {
            return Ok(best);
        }
        let (plan, literals) = (self.plan, self.literals);
        let lines = plan.lines(&self.request.query)?;
        let judge = |file: &ScanFile, line: u32, field: HitField, text: &str| {
            plan.judge(file.id, line, field, text)
        };
        let declarations =
            |file: &ScanFile, source: &_| plan.declarations(literals, file.id, &file.path, source);
        let wanted = self.request.kind != KindFilter::Text && !plan.regex;
        for (at, tier) in tiers.iter().enumerate() {
            let left = || {
                tiers
                    .iter()
                    .skip(at)
                    .map(|tier| tier.files.len())
                    .sum::<usize>()
            };
            if self.budget.expired() {
                self.outcome.deadline_reached = true;
                self.outcome.files_unread += left();
                break;
            }
            if at > 0 && best.settled_above(tier.terms) {
                self.outcome.files_passed_over = left();
                break;
            }
            let declared = match self.lines_only {
                true => HashMap::new(),
                false => read::declared_lines(self.snapshot.connection(), &tier.files)?,
            };
            let scan = Scan {
                root: self.root,
                scope: &self.scope,
                lines: &lines,
                budget: self.budget,
                judge: &judge,
                declarations: wanted.then_some(&declarations),
                text: self.request.kind != KindFilter::Symbol,
                declared: &declared,
                known: &self.found,
                keep,
            };
            best.merge(scan.run(&tier.files, &mut self.outcome));
        }
        Ok(best)
    }

    /// Cut the page, and offer close spellings when there is nothing to show.
    fn page(mut self, best: Best) -> Result<SearchOutcome> {
        let mut files: HashSet<i64> = self.found.values().map(|hit| hit.file).collect();
        files.extend(&best.files);
        self.outcome.matches = self.found.len() + best.hits;
        self.outcome.matching_files = files.len();
        for hit in best.into_hits() {
            self.found.add(hit);
        }
        let source = self.outcome.source;
        let ranked = self.found.into_ranked().into_iter();
        let (hits, end) = rank::page(ranked.map(|hit| to_hit(hit, source)), self.slice);
        let shown = self.slice.offset.saturating_add(hits.len());
        self.outcome.omitted = self.outcome.matches.saturating_sub(shown);
        self.outcome.page_end = match end {
            PageEnd::Complete if self.outcome.omitted > 0 => PageEnd::Limit,
            end => end,
        };
        self.outcome.omitted_at_least |= self.outcome.stopped_early();
        self.outcome.hits = hits;
        if self.outcome.matches == 0 && !self.plan.regex {
            self.outcome.guesses =
                symbols::guesses(self.snapshot, self.plan, &self.scope, &mut self.rows)?;
        }
        Ok(self.outcome)
    }
}

fn count(tiers: &[Tier]) -> usize {
    tiers.iter().map(|tier| tier.files.len()).sum()
}

/// What one file may hold of the query, compared best first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Held {
    terms: usize,
    literals: usize,
    weight: u32,
}
