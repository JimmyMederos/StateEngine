//! Query parsing: plain words, punctuated literals, quoted phrases, and what
//! a file must hold for each of them, or for a regex, to match in it.
//!
//! A plain word (letters, digits and `_`) is looked up as a term, with typo
//! tolerance. Anything punctuated (`self.conn.run`, `0x1f-ab`, `a::b`) or
//! quoted is a literal: the index narrows the files by the literal's word
//! runs, then each candidate line must contain it. A literal is never split
//! into OR'd fragments.
use crate::index::{
    IndexError, Result,
    extract::{
        char_prefix,
        tokens::{self, MAX_TOKEN_BYTES},
    },
};
use crate::search::QueryMode;
use regex_syntax::hir::{Class, Hir, HirKind};

/// One plain word.
#[derive(Debug)]
pub(crate) struct Word {
    /// Lowercase spelling.
    pub text: String,
}

/// A punctuated word or quoted phrase, matched as a case-insensitive
/// substring that starts and ends where the tokenizer would split.
#[derive(Debug)]
pub(crate) struct Literal {
    /// Lowercase, whitespace runs collapsed to one space.
    pub text: String,
    /// What a file must hold for the literal to be in it.
    pub need: Need,
}

/// What a file must hold for a query to match one of its lines, in terms the
/// index can look up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Need {
    /// Nothing the index records: any file may match.
    Any,
    /// Lowercase text that lies inside one indexed token.
    Piece(String),
    /// Lowercase text that is an indexed token of its own.
    Token(String),
    All(Vec<Need>),
    OneOf(Vec<Need>),
}

impl Need {
    /// Every part at once; a part any file meets adds nothing.
    fn all(parts: Vec<Self>) -> Self {
        let mut kept: Vec<Self> = Vec::new();
        for part in parts {
            match part {
                Self::Any => {}
                Self::All(inner) => inner.into_iter().for_each(|part| {
                    if !kept.contains(&part) {
                        kept.push(part);
                    }
                }),
                part if kept.contains(&part) => {}
                part => kept.push(part),
            }
        }
        match kept.len() {
            0 => Self::Any,
            1 => kept.remove(0),
            _ => Self::All(kept),
        }
    }

    /// At least one part; one that any file meets makes the choice useless.
    pub fn one_of(parts: Vec<Self>) -> Self {
        if parts.is_empty() || parts.contains(&Self::Any) {
            return Self::Any;
        }
        let mut kept: Vec<Self> = Vec::new();
        for part in parts {
            if !kept.contains(&part) {
                kept.push(part);
            }
        }
        if kept.len() == 1 {
            return kept.remove(0);
        }
        Self::OneOf(kept)
    }

    /// A lowercase run of one token. The vocabulary lists a longer word in overlapping
    /// pieces, so only so much of it is sure to lie inside one.
    pub fn piece(run: &str) -> Self {
        Self::Piece(char_prefix(run, MAX_TOKEN_BYTES).to_owned())
    }

    /// The word runs of `text`, each of which lies inside one indexed token.
    pub fn runs(text: &str) -> Self {
        Self::all(
            text.split(|c: char| !tokens::is_name_char(c))
                .filter(|run| !run.is_empty())
                .map(|run| Self::piece(&run.to_lowercase()))
                .collect(),
        )
    }

    /// The name `text` itself, found much faster than inside longer words.
    pub fn name(text: &str) -> Self {
        match Self::runs(text) {
            Self::Piece(run) if run.len() < MAX_TOKEN_BYTES => Self::Token(run),
            other => other,
        }
    }

    pub fn pieces<'n>(&'n self, out: &mut Vec<&'n str>) {
        match self {
            Self::Any | Self::Token(_) => {}
            Self::Piece(piece) => {
                if !out.contains(&piece.as_str()) {
                    out.push(piece);
                }
            }
            Self::All(parts) | Self::OneOf(parts) => {
                parts.iter().for_each(|part| part.pieces(out));
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum Parsed {
    Text {
        words: Vec<Word>,
        literals: Vec<Literal>,
    },
    Regex(Need),
}

pub(crate) fn parse(query: &str, mode: QueryMode) -> Result<Parsed> {
    if query.trim().is_empty() {
        return Err(IndexError::Invalid("search query is empty"));
    }
    match mode {
        // Only quotes, such as `""`: there is nothing to match, and an empty
        // pattern would scan every file for every line.
        QueryMode::Text => match parse_text(query) {
            Parsed::Text { words, literals } if words.is_empty() && literals.is_empty() => {
                Err(IndexError::Invalid(
                    "search query has no words; an empty quoted phrase matches nothing",
                ))
            }
            parsed => Ok(parsed),
        },
        QueryMode::Regex => Ok(Parsed::Regex(regex_need(query)?)),
    }
}

fn parse_text(query: &str) -> Parsed {
    let mut words: Vec<Word> = Vec::new();
    let mut literals: Vec<Literal> = Vec::new();
    // Odd segments between double quotes are phrases.
    for (index, segment) in query.split('"').enumerate() {
        if index % 2 == 1 {
            if !segment.trim().is_empty() {
                literals.push(Literal::new(segment));
            }
            continue;
        }
        for raw in segment.split_whitespace() {
            if raw.chars().all(|c| c == '_' || tokens::in_part(c)) {
                let text = raw.to_lowercase();
                if !words.iter().any(|word| word.text == text) {
                    words.push(Word { text });
                }
            } else {
                literals.push(Literal::new(raw));
            }
        }
    }
    Parsed::Text { words, literals }
}

impl Literal {
    fn new(raw: &str) -> Self {
        let text = raw
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let need = Need::runs(&text);
        Self { text, need }
    }
}

/// What a file must hold for `pattern` to match in it: the literals every
/// match contains, with a choice wherever the pattern branches.
///
/// A literal is cut into runs of ASCII letters, digits, `_` and `$`; each run
/// lies inside one token, which the index stores in lowercase. A
/// case-insensitive letter (`(?i)r`) counts as its lowercase spelling. Runs
/// under [`MIN_PIECE`] bytes narrow too little to look up.
pub(crate) fn regex_need(pattern: &str) -> Result<Need> {
    let hir = regex_syntax::ParserBuilder::new()
        .build()
        .parse(pattern)
        .map_err(|_| IndexError::Invalid("regex query does not parse"))?;
    Ok(need_of(&hir))
}

/// The shortest literal run looked up for a regex.
const MIN_PIECE: usize = 3;
/// The one letter whose case folding leaves ASCII without lowercasing back:
/// `(?i)s` also matches it.
const LONG_S: &str = "\u{17f}";

fn need_of(hir: &Hir) -> Need {
    let mut run = Run::default();
    run.walk(hir);
    run.flush();
    Need::all(run.needs)
}

/// The literal text being read, and what the text before it needs.
#[derive(Default)]
struct Run {
    text: Vec<u8>,
    /// The text holds an `s` that may be written as [`LONG_S`].
    long_s: bool,
    needs: Vec<Need>,
}

impl Run {
    fn walk(&mut self, hir: &Hir) {
        match hir.kind() {
            HirKind::Literal(literal) => self.text.extend_from_slice(&literal.0),
            HirKind::Class(class) => match folded_letter(class) {
                Some((letter, long_s)) => {
                    self.text.push(letter);
                    self.long_s |= long_s;
                }
                None => self.flush(),
            },
            HirKind::Concat(children) => children.iter().for_each(|child| self.walk(child)),
            HirKind::Capture(capture) => self.walk(&capture.sub),
            // Zero-width assertions keep their neighbours adjacent.
            HirKind::Look(_) | HirKind::Empty => {}
            HirKind::Repetition(repetition) => {
                self.flush();
                if repetition.min >= 1 {
                    self.needs.push(need_of(&repetition.sub));
                }
            }
            HirKind::Alternation(branches) => {
                self.flush();
                self.needs
                    .push(Need::one_of(branches.iter().map(need_of).collect()));
            }
        }
    }

    fn flush(&mut self) {
        let text = String::from_utf8_lossy(&self.text).to_ascii_lowercase();
        self.text.clear();
        let long_s = std::mem::take(&mut self.long_s);
        for run in text.split(|c: char| !(c.is_ascii() && tokens::is_name_char(c))) {
            if run.len() < MIN_PIECE {
                continue;
            }
            let piece = Need::piece(run);
            self.needs.push(if long_s && run.contains('s') {
                Need::one_of(vec![piece, Need::Piece(LONG_S.to_owned())])
            } else {
                piece
            });
        }
    }
}

/// The one lowercase ASCII letter every member of `class` stands for, as
/// `(?i)` makes of a letter (`[Kk]` plus the Kelvin sign gives `k`), and
/// whether [`LONG_S`] is among them.
fn folded_letter(class: &Class) -> Option<(u8, bool)> {
    const MAX_MEMBERS: usize = 4;
    let Class::Unicode(class) = class else {
        return None;
    };
    let (mut letter, mut long_s) = (None, false);
    let mut members = 0usize;
    for range in class.ranges() {
        for member in range.start()..=range.end() {
            members += 1;
            let folded = if LONG_S.contains(member) {
                long_s = true;
                's'
            } else {
                let mut lower = member.to_lowercase();
                let (Some(folded), None) = (lower.next(), lower.next()) else {
                    return None;
                };
                folded
            };
            let same = letter.is_none_or(|known| known == folded);
            if members > MAX_MEMBERS || !folded.is_ascii_lowercase() || !same {
                return None;
            }
            letter = Some(folded);
        }
    }
    let letter = letter.and_then(|folded| u8::try_from(folded).ok())?;
    Some((letter, long_s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(text: &str) -> Need {
        Need::Piece(text.into())
    }

    #[test]
    fn a_regex_needs_the_literals_of_every_match_and_one_per_branch() -> Result<()> {
        let all = |parts: &[&str]| Need::All(parts.iter().map(|text| piece(text)).collect());
        let one = |parts: &[&str]| Need::OneOf(parts.iter().map(|text| piece(text)).collect());
        for (pattern, need) in [
            (r"fn\s+scan_worktree\(", piece("scan_worktree")),
            (r"QueryRead(er)?::new", all(&["queryread", "new"])),
            (r"TODO|FIXME", one(&["todo", "fixme"])),
            (r"fs\.(delete|move)", one(&["delete", "move"])),
            (r"\b[A-Z]{3,}_BYTES\b", piece("_bytes")),
            // One branch without a literal lets any file match.
            (r"TODO|\d+", Need::Any),
            (
                r"(foo_x|bar_x)+baz",
                Need::All(vec![one(&["foo_x", "bar_x"]), piece("baz")]),
            ),
            (r"(foo_x)?baz", piece("baz")),
            (r"\$state\.id", piece("$state")),
            // Case-insensitive letters fold; `s` may also be the long s.
            (r"(?i)reader", piece("reader")),
            (r"(?i)session", one(&["session", "\u{17f}"])),
            // A hash too long for one token is listed in pieces.
            (r"cafe1234[0-9a-f]{4}", piece("cafe1234")),
            (r"\w+->\w+", Need::Any),
        ] {
            assert_eq!(regex_need(pattern)?, need, "{pattern}");
        }
        assert!(regex_need("(unclosed").is_err());
        Ok(())
    }

    #[test]
    fn punctuation_makes_a_literal_and_quotes_make_a_phrase() -> Result<()> {
        let Parsed::Text { words, literals } = parse(
            "QueryReader self.conn.run \"open  the Door\" ->",
            QueryMode::Text,
        )?
        else {
            return Err(IndexError::Invalid("text query parsed as regex"));
        };
        assert_eq!(words.len(), 1);
        assert_eq!(words[0].text, "queryreader");
        let texts: Vec<&str> = literals.iter().map(|lit| lit.text.as_str()).collect();
        assert_eq!(texts, ["self.conn.run", "open the door", "->"]);
        assert_eq!(
            literals[0].need,
            Need::All(vec![piece("self"), piece("conn"), piece("run")])
        );
        assert_eq!(literals[2].need, Need::Any);
        assert!(parse("  ", QueryMode::Text).is_err());
        Ok(())
    }
}
