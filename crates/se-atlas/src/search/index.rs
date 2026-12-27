//! What a query asks for, in terms of the index: the spellings each term may
//! take, the symbols those spellings name, and what a file must hold for each
//! term to be in it.
use crate::index::{
    Result,
    custody::SourceFile,
    extract::{
        self,
        declared::{parse_qualified, qualifiers_match},
        display_name, tokens,
    },
    store::ReadSnapshot,
};
use crate::search::{
    HitField, MatchKind, confirm,
    confirm::{Covers, LineText, Lines, Pattern},
    fuzzy::{self, TokenMatch},
    query::{Literal, Need, Word},
    rank::{Candidate, Length, Spelling, TermHit, idf},
};
use rusqlite::Connection;

/// Separator-stripped spellings tried for words written as one identifier.
const JOINED_LIMIT: i64 = 8;
/// Enclosing declarations named when a changed file is read.
const MAX_ANCESTORS: usize = 8;
/// Bytes past which a line is taken for generated or minified text.
const LONG_LINE: usize = 1_000;

/// A vocab token whose symbol definitions are hits for the query.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SymbolToken {
    pub id: i64,
    pub covers: Covers,
    pub hit: TermHit,
    /// The token equals the whole query once separators are removed.
    pub full: bool,
}

/// Everything the index said about the query's terms.
#[derive(Clone, Default)]
pub(crate) struct Plan {
    /// Plain words, then literals.
    pub terms: usize,
    pub words: usize,
    pub patterns: Vec<Pattern>,
    /// The query is a regular expression: one term, tested by the matcher.
    pub regex: bool,
    /// Per term, what a file must hold to match it.
    pub needs: Vec<Need>,
    /// Term indexes every hit must satisfy.
    pub literal_terms: Vec<usize>,
    pub symbol_tokens: Vec<SymbolToken>,
    pub near: Vec<TokenMatch>,
    query_compact: String,
    /// The one word of the query, as typed.
    query_word: Option<String>,
    /// That word when it has a capital, which then tells declarations apart.
    query_exact_word: Option<String>,
}

impl Plan {
    fn of(query: &str, words: &[Word], literals: &[Literal]) -> Self {
        let word = (words.len() == 1 && literals.is_empty()).then(|| query.trim().to_owned());
        Self {
            terms: words.len() + literals.len(),
            words: words.len(),
            query_compact: tokens::compact(&query.split_whitespace().collect::<String>())
                .to_lowercase(),
            query_exact_word: word
                .clone()
                .filter(|word| word.bytes().any(|b| b.is_ascii_uppercase())),
            query_word: word,
            ..Self::default()
        }
    }

    /// A regex, which matches as one term.
    pub fn regex(need: Need) -> Self {
        Self {
            terms: 1,
            regex: true,
            needs: vec![need],
            literal_terms: vec![0],
            ..Self::default()
        }
    }

    /// A text query against a tree no index describes yet: its own spelling
    /// is all there is.
    pub fn unindexed(query: &str, words: &[Word], literals: &[Literal]) -> Self {
        let mut plan = Self::of(query, words, literals);
        for (term, word) in words.iter().enumerate() {
            plan.pattern(&word.text, Covers::Term(term), plain(MatchKind::Exact));
        }
        plan.finish(literals, |_| 0);
        plan
    }

    /// A text query, with each term's spellings from the vocabulary.
    pub fn text(
        snapshot: &ReadSnapshot<'_>,
        query: &str,
        words: &[Word],
        literals: &[Literal],
    ) -> Result<Self> {
        let files = file_count(snapshot.connection())?;
        let mut plan = Self::of(query, words, literals);
        for (term, word) in words.iter().enumerate() {
            plan.word(snapshot, files, term, word)?;
        }
        if words.len() >= 2 {
            plan.joined(snapshot, files, words)?;
        }
        let mut holders = Vec::new();
        for literal in literals {
            holders.push(plan.rarest(snapshot, literal)?);
        }
        plan.finish(literals, |at| {
            let known = holders.get(at).copied().flatten();
            known.map_or(0, |df| idf(files, df))
        });
        Ok(plan)
    }

    /// The same single word without its typo matches, when it has any. The
    /// vocabulary offers those when it lacks the word itself, but the word may
    /// still be inside longer names or in a file not indexed yet, and then it
    /// is no typo.
    pub fn as_spelled(&self) -> Option<Self> {
        let typo = |hit: &TermHit| hit.evidence < MatchKind::Compact.evidence();
        if self.terms != 1 || !self.patterns.iter().any(|pattern| typo(&pattern.hit)) {
            return None;
        }
        let mut plan = self.clone();
        plan.patterns.retain(|pattern| !typo(&pattern.hit));
        plan.symbol_tokens.retain(|token| !typo(&token.hit));
        plan.needs = vec![plan.spellings(0)];
        Some(plan)
    }

    /// The same single term, found in the middle of longer words too, for when
    /// it stands nowhere as a word of its own.
    pub fn anywhere(&self, words: &[Word], literals: &[Literal]) -> Self {
        let mut plan = self.clone();
        let literal = literals.iter().map(|literal| literal.text.as_str());
        for text in words.iter().map(|word| word.text.as_str()).chain(literal) {
            plan.patterns.retain(|pattern| pattern.text != text);
            plan.pattern(text, Covers::Term(0), plain(MatchKind::Partial));
        }
        for pattern in &mut plan.patterns {
            pattern.inside = pattern.hit.kind == MatchKind::Partial;
        }
        if literals.is_empty() {
            plan.needs = vec![plan.spellings(0)];
        }
        plan
    }

    /// Add the literals after the words, then what every term needs.
    fn finish(&mut self, literals: &[Literal], idf: impl Fn(usize) -> u16) {
        for term in 0..self.words {
            let need = self.spellings(term);
            self.needs.push(need);
        }
        for (offset, literal) in literals.iter().enumerate() {
            let term = self.words + offset;
            let hit = TermHit {
                idf: idf(offset),
                ..plain(MatchKind::Literal)
            };
            self.pattern(&literal.text, Covers::Term(term), hit);
            self.literal_terms.push(term);
            self.needs.push(literal.need.clone());
        }
    }

    /// What a file must hold for any spelling of plain word `term`.
    fn spellings(&self, term: usize) -> Need {
        let covering = self.patterns.iter().filter(|p| match p.covers {
            Covers::Term(covered) => covered == term,
            Covers::Words => true,
        });
        Need::one_of(covering.map(|p| Need::piece(&p.text)).collect())
    }

    fn word(
        &mut self,
        snapshot: &ReadSnapshot<'_>,
        files: u64,
        term: usize,
        word: &Word,
    ) -> Result<()> {
        let resolution = fuzzy::resolve(snapshot, &word.text)?;
        let covers = Covers::Term(term);
        for found in &resolution.matches {
            let hit = TermHit {
                kind: found.kind,
                evidence: found.evidence,
                idf: idf(files, effective_df(snapshot, found.id)?),
            };
            self.token(found.id, &found.text, covers, hit);
        }
        // `QueryReader::new` indexes `query` and `reader`, and
        // `my_query_reader` only itself and its parts: the word as written is
        // an exact match wherever a line holds it.
        if !resolution.has_exact() {
            let hit = TermHit {
                idf: idf(files, 0),
                ..plain(MatchKind::Exact)
            };
            self.pattern(&word.text, covers, hit);
        }
        self.near.extend(resolution.near);
        Ok(())
    }

    /// Plain words that together spell one identifier (`worktree remove door`
    /// for `worktreeRemoveDoor` or `worktree-remove-door`).
    fn joined(&mut self, snapshot: &ReadSnapshot<'_>, files: u64, words: &[Word]) -> Result<()> {
        let joined: String = words.iter().map(|word| word.text.as_str()).collect();
        let mut select = snapshot
            .connection()
            .prepare_cached("SELECT id, tok FROM vocab WHERE compact=?1 ORDER BY id LIMIT ?2")?;
        let rows = select.query_map(
            rusqlite::params![tokens::compact(&joined), JOINED_LIMIT],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
        )?;
        for row in rows {
            let (id, text) = row?;
            let df = effective_df(snapshot, id)?;
            if df == 0 && !fuzzy::is_live(snapshot, id)? {
                continue;
            }
            let kind = if text == joined {
                MatchKind::Exact
            } else {
                MatchKind::Compact
            };
            let hit = TermHit {
                idf: idf(files, df),
                ..plain(kind)
            };
            self.token(id, &text, Covers::Words, hit);
        }
        Ok(())
    }

    /// How many files index the rarest word of `literal`, for weighing it;
    /// `None` when it has no word. A word no file indexes offers its close
    /// spellings.
    fn rarest(&mut self, snapshot: &ReadSnapshot<'_>, literal: &Literal) -> Result<Option<usize>> {
        let mut pieces = Vec::new();
        literal.need.pieces(&mut pieces);
        let mut rarest: Option<usize> = None;
        for piece in pieces {
            let df = match snapshot.token_id(piece)? {
                Some(id) => usize::try_from(snapshot.effective_df(id)?).unwrap_or(usize::MAX),
                None => 0,
            };
            if df == 0 {
                let close = fuzzy::resolve(snapshot, piece)?.matches;
                self.near.extend(close.into_iter().take(3));
            }
            rarest = Some(rarest.map_or(df, |known| known.min(df)));
        }
        Ok(rarest)
    }

    /// A vocabulary token as one more spelling and as a name to look up.
    fn token(&mut self, id: i64, text: &str, covers: Covers, hit: TermHit) {
        let full = self.pattern(text, covers, hit);
        self.symbol_tokens.push(SymbolToken {
            id,
            covers,
            hit,
            full,
        });
    }

    fn pattern(&mut self, text: &str, covers: Covers, hit: TermHit) -> bool {
        let full = tokens::compact(text) == self.query_compact;
        self.patterns.push(Pattern::new(text, covers, hit, full));
        full
    }

    /// The matcher for lines that may be hits; `query` is the expression of
    /// a regex.
    pub fn lines(&self, query: &str) -> Result<Lines> {
        if self.regex {
            confirm::regex(query)
        } else {
            confirm::prefilter(&self.patterns)
        }
    }

    pub fn apply(&self, candidate: &mut Candidate, covers: Covers, hit: TermHit) {
        match covers {
            Covers::Term(term) => candidate.record(term, hit),
            Covers::Words => (0..self.words).for_each(|term| candidate.record(term, hit)),
        }
    }

    /// Whether `candidate` matches something, and every literal.
    pub fn satisfied(&self, candidate: &Candidate) -> bool {
        candidate.matched() > 0
            && self
                .literal_terms
                .iter()
                .all(|&term| candidate.terms.get(term).is_some_and(Option::is_some))
    }

    /// Record every pattern found in `text` on `candidate`.
    pub fn match_text(&self, text: &str, candidate: &mut Candidate) {
        let text = LineText::new(text);
        for pattern in &self.patterns {
            if let Some(at) = text.find(pattern) {
                candidate.at = Some(candidate.at.map_or(at, |first| first.min(at)));
                self.apply(candidate, pattern.covers, pattern.hit);
                candidate.full_compact |= pattern.full;
            }
        }
    }

    /// The hit a line the matcher found makes, without its path and text.
    pub fn judge(&self, file: i64, line: u32, field: HitField, text: &str) -> Option<Candidate> {
        let mut candidate = Candidate::new(file, "", line, field, self.terms);
        if text.len() > LONG_LINE {
            candidate.length = Length::Data;
        }
        if self.regex {
            candidate.record(0, plain(MatchKind::Regex));
        } else {
            self.match_text(text, &mut candidate);
            candidate.comment_line = field == HitField::Body && comment(text);
            candidate.spelling = self.spelling(text);
        }
        self.satisfied(&candidate).then_some(candidate)
    }

    /// How `text` spells the query, when that is one word.
    fn spelling(&self, text: &str) -> Spelling {
        match self.query_word.as_deref() {
            Some(word) if !holds_word(text, word) => Spelling::Other,
            Some(_) if self.query_exact_word.is_some() => Spelling::Capitals,
            Some(_) => Spelling::Same,
            None => Spelling::Other,
        }
    }

    /// How the declaration `header` spells the query. One that differs in
    /// capitals alone from a query without any is as good as any other.
    pub fn declared(&self, header: &str) -> Spelling {
        let spelled = |word: &str| display_name(Some(header), &word.to_ascii_lowercase()) == word;
        match self.query_exact_word.as_deref() {
            Some(word) if spelled(word) => Spelling::Capitals,
            _ => Spelling::Other,
        }
    }

    /// The hit a file's own path makes.
    pub fn path_hit(&self, file: i64, path: &str) -> Option<Candidate> {
        let mut candidate = Candidate::new(file, path, 0, HitField::Path, self.terms);
        self.match_text(path, &mut candidate);
        candidate.text = path.to_owned();
        candidate.spelling = self.spelling(path);
        candidate.at = None;
        self.satisfied(&candidate).then_some(candidate)
    }

    /// The declarations a term names in the text of a file the index has not
    /// caught up with.
    pub fn declarations(
        &self,
        literals: &[Literal],
        file: i64,
        path: &str,
        source: &SourceFile,
    ) -> Vec<Candidate> {
        let symbols = extract::extract(path, &source.bytes, source.prefix_only).symbols;
        let enclosing = |symbol: &extract::Symbol| {
            let outward = std::iter::successors(symbol.parent, |&at| symbols.get(at)?.parent);
            let mut names: Vec<String> = outward
                .take(MAX_ANCESTORS)
                .filter_map(|at| Some(symbols.get(at)?.name.clone()))
                .collect();
            names.reverse();
            names
        };
        let mut out = Vec::new();
        for symbol in &symbols {
            let name = symbol.name.to_lowercase();
            let mut hit = Candidate::new(file, path, symbol.line, HitField::Symbol, self.terms);
            for pattern in self.patterns.iter().filter(|pattern| pattern.text == name) {
                self.apply(&mut hit, pattern.covers, pattern.hit);
                hit.full_compact |= pattern.full;
            }
            for (offset, literal) in literals.iter().enumerate() {
                let (qualifiers, last) = parse_qualified(&literal.text);
                if last == name && qualifiers_match(&qualifiers, path, &enclosing(symbol)).is_some()
                {
                    hit.record(self.words + offset, plain(MatchKind::Literal));
                }
            }
            if hit.matched() == 0 {
                continue;
            }
            self.match_text(&symbol.sig, &mut hit);
            hit.at = None;
            if self.satisfied(&hit) {
                hit.symbol_kind = Some(symbol.kind);
                hit.spelling = self.declared(&symbol.sig);
                hit.text.clone_from(&symbol.sig);
                out.push(hit);
            }
        }
        out
    }
}

/// Evidence of a match that no index statistic weighs.
fn effective_df(snapshot: &ReadSnapshot<'_>, id: i64) -> Result<usize> {
    Ok(usize::try_from(snapshot.effective_df(id)?).unwrap_or(usize::MAX))
}

fn plain(kind: MatchKind) -> TermHit {
    TermHit {
        kind,
        evidence: kind.evidence(),
        idf: 0,
    }
}

/// Whether `text` holds `word` spelled just so, and not inside a longer name.
fn holds_word(text: &str, word: &str) -> bool {
    let outside = |c: Option<char>| c.is_none_or(|c| c != '_' && !tokens::in_part(c));
    text.match_indices(word).any(|(at, found)| {
        let (before, rest) = text.split_at(at);
        outside(before.chars().next_back()) && outside(rest.chars().nth(found.chars().count()))
    })
}

fn comment(text: &str) -> bool {
    let text = text.trim_start();
    text == "*"
        || ["//", "/*", "* ", "# ", "-- "]
            .iter()
            .any(|mark| text.starts_with(mark))
}

fn file_count(conn: &Connection) -> Result<u64> {
    let count: i64 = conn
        .prepare_cached("SELECT count(*) FROM files")?
        .query_row([], |row| row.get(0))?;
    Ok(count.max(0) as u64)
}
