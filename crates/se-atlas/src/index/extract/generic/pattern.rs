//! The pattern notation of [`Form`](super::Form)s and imports.
//!
//! A pattern is a list of tokens parted by spaces, matched in order from the
//! start of a statement; blanks between them are free.
//!
//! | token | matches |
//! |---|---|
//! | `word`, `:=` | itself, as a whole word where it is one |
//! | `a\|b` | either |
//! | `@` | a name, captured; past the scopes the language writes before one |
//! | `@1` | a name up to its first scope mark |
//! | `@_` | a name or a number, not captured |
//! | `@A` | a name with a leading capital |
//! | `@~` | a name or an operator |
//! | `@.` | a qualified name (`A.B::c`): the last part is the name |
//! | `@"` | a quoted name |
//! | `@*` | a name or a quoted name |
//! | `@=init` | `init`, as the name; alternatives as above |
//! | `@/` | a path or any other run of text without blanks |
//! | `@<` | a path in angle brackets |
//! | `\@` | the character `@` |
//! | `()` `[]` `{}` `<>` | a balanced group |
//! | `^` | reader metadata, such as `^:private` |
//! | `...` | anything on the line up to the next token |
//! | `<eol>` | the end of the line |
//! | `~token` | the token, or nothing |
//!
//! A pattern that captures nothing marks a line that declares nothing,
//! whatever the patterns after it would say.
use super::{Spec, source::Source, trait_of};

/// What a pattern captured, as offsets into the text.
#[derive(Clone, Copy, Debug)]
pub(super) struct Match {
    pub name: (usize, usize),
    /// What qualifies the name, without the separator.
    pub owner: Option<(usize, usize)>,
    /// Just past the last token.
    pub end: usize,
}

const MAX_GAP: usize = 512;

/// Match `pattern` at `at`, on text that ends at `limit`.
pub(super) fn find(
    pattern: &str,
    spec: &Spec,
    source: &Source<'_>,
    at: usize,
    limit: usize,
) -> Option<Match> {
    let run = Run {
        spec,
        source,
        limit,
    };
    let none = Match {
        name: (0, 0),
        owner: None,
        end: at,
    };
    run.tokens(pattern, none)
}

struct Run<'a, 't> {
    spec: &'a Spec,
    source: &'a Source<'t>,
    limit: usize,
}

impl Run<'_, '_> {
    fn tokens(&self, pattern: &str, mut state: Match) -> Option<Match> {
        let mut rest = pattern;
        while !rest.is_empty() {
            let (token, after) = rest.split_once(' ').unwrap_or((rest, ""));
            state.end = self.source.skip_blank(state.end);
            if token == "..." {
                return self.gap(after, state);
            }
            state = match token.strip_prefix('~') {
                Some(token) => self.token(token, state).unwrap_or(state),
                None => self.token(token, state)?,
            };
            rest = after;
        }
        Some(state)
    }

    /// `rest` at the first place it fits outside brackets.
    fn gap(&self, rest: &str, mut state: Match) -> Option<Match> {
        let stop = self.limit.min(state.end + MAX_GAP);
        let mut fresh = true;
        while state.end < stop {
            if fresh && let Some(found) = self.tokens(rest, state) {
                return Some(found);
            }
            let byte = self.source.byte(state.end);
            let lisp = self.spec.shape == super::Shape::Parens;
            if matches!(byte, b'(' | b'[' | b'{') && !lisp {
                state.end = self.source.close_of(state.end)?;
            }
            fresh = !word_byte(byte);
            state.end += char_len(byte);
            fresh |= !word_byte(self.source.byte(state.end));
        }
        None
    }

    fn token(&self, token: &str, state: Match) -> Option<Match> {
        match token {
            "@" => self.scoped(state),
            "@1" => self.name(state),
            "@_" => {
                let text = self.source.slice(state.end, self.limit);
                let len = text.find(|c| !self.spec.name_char(c)).unwrap_or(text.len());
                (len > 0).then_some(Match {
                    end: state.end + len,
                    ..state
                })
            }
            "@A" => self.name(state).filter(|found| {
                let name = self.source.slice(found.name.0, found.name.1);
                name.starts_with(char::is_uppercase)
            }),
            "@~" => self.qualified(state).or_else(|| self.operator(state)),
            "@." => self.qualified(state),
            "@\"" => self.quoted(state),
            "@*" => self.quoted(state).or_else(|| self.scoped(state)),
            "@/" => self.path(state),
            "@<" => self.angle_path(state),
            "\\@" => (self.source.byte(state.end) == b'@').then_some(Match {
                end: state.end + 1,
                ..state
            }),
            "<eol>" => (state.end >= self.limit).then_some(state),
            "()" => self.group(b'(', state),
            "[]" => self.group(b'[', state),
            "{}" => self.group(b'{', state),
            "<>" => self.angles(state),
            "^" => self.metadata(state),
            _ if token.starts_with("@=") => {
                let words = token[2..].split('|');
                let end = words
                    .into_iter()
                    .find_map(|word| self.literal(word, state.end))?;
                Some(Match {
                    name: (state.end, end),
                    owner: None,
                    end,
                })
            }
            _ => token
                .split('|')
                .find_map(|word| self.literal(word, state.end))
                .map(|end| Match { end, ..state }),
        }
    }

    fn literal(&self, word: &str, at: usize) -> Option<usize> {
        if word == "<eol>" {
            return (at >= self.limit).then_some(at);
        }
        let end = at + word.len();
        if end > self.limit {
            return None;
        }
        let text = self.source.masked.get(at..end)?;
        let same = if self.spec.is(trait_of::FOLDS_CASE) {
            text.eq_ignore_ascii_case(word)
        } else {
            text == word
        };
        let runs_on = word.as_bytes().last().is_some_and(|b| word_byte(*b))
            && self
                .source
                .masked
                .get(end..)
                .and_then(|rest| rest.chars().next())
                .is_some_and(|c| {
                    let lisp = self.spec.shape == super::Shape::Parens && self.spec.name_char(c);
                    c.is_alphanumeric()
                        || c == '_'
                        || lisp
                        || c == '-' && self.spec.name_chars.contains('-')
                });
        // `=` is not the start of `==` or `=>`, nor `:` of `::` or `:=`.
        let next = self.source.byte(end);
        let longer = match word {
            "=" => b"=>~".contains(&next),
            ":" => b":=".contains(&next),
            _ => false,
        };
        (same && !runs_on && !longer).then_some(end)
    }

    fn operator(&self, state: Match) -> Option<Match> {
        let text = self.source.slice(state.end, self.limit);
        let sign = |c: char| "+-*/<>=!~%&|^?[]:$.".contains(c);
        let len = text.find(|c| !sign(c)).unwrap_or(text.len());
        (len > 0).then_some(Match {
            name: (state.end, state.end + len),
            owner: None,
            end: state.end + len,
        })
    }

    fn path(&self, state: Match) -> Option<Match> {
        if matches!(self.source.byte(state.end), b'"' | b'\'' | b'`') {
            return self.quoted(state);
        }
        let text = self.source.slice(state.end, self.limit);
        let stop = |c: char| c.is_whitespace() || ",;()[]{}\"'<>|".contains(c);
        let len = text.find(stop).unwrap_or(text.len());
        (len > 0).then_some(Match {
            name: (state.end, state.end + len),
            owner: None,
            end: state.end + len,
        })
    }

    fn angle_path(&self, state: Match) -> Option<Match> {
        let text = self.source.slice(state.end, self.limit).strip_prefix('<')?;
        let len = text.find('>').filter(|len| *len > 0)?;
        Some(Match {
            name: (state.end + 1, state.end + 1 + len),
            owner: None,
            end: state.end + len + 2,
        })
    }

    /// `^:private`, `^{:doc ".."}` and `^String`, any number of them.
    fn metadata(&self, mut state: Match) -> Option<Match> {
        while self.source.byte(state.end) == b'^' {
            let at = state.end + 1;
            state.end = if self.source.byte(at) == b'{' {
                self.source.close_of(at)? + 1
            } else {
                let text = self.source.slice(at, self.limit);
                at + text.find(char::is_whitespace).unwrap_or(text.len())
            };
            state.end = self.source.skip_blank(state.end);
        }
        Some(state)
    }

    fn name(&self, state: Match) -> Option<Match> {
        let end = name_end(self.spec, self.source, state.end, self.limit)?;
        Some(Match {
            name: (state.end, end),
            owner: None,
            end,
        })
    }

    /// `s:save`, `shop::pay` and `/ACME/pay`, by the marks the spec names.
    fn scoped(&self, mut state: Match) -> Option<Match> {
        state.end += self.separator(self.spec.scopes, state.end).unwrap_or(0);
        self.parts(self.spec.scopes, state)
    }

    fn qualified(&self, state: Match) -> Option<Match> {
        self.parts(&["::", ".", "\\", ":", "#", "/"], state)
    }

    /// The length of the separator at `at`.
    fn separator(&self, separators: &[&str], at: usize) -> Option<usize> {
        let rest = self.source.slice(at, self.limit);
        let found = separators.iter().find(|mark| rest.starts_with(**mark))?;
        Some(found.len())
    }

    /// A name whose parts `separators` hold together; the last one counts.
    fn parts(&self, separators: &[&str], state: Match) -> Option<Match> {
        let start = state.end;
        let mut state = self.name(state)?;
        loop {
            let from = match self.separator(separators, state.end) {
                Some(len) => state.end + len,
                // `TBox<T>.Size` is a member of `TBox`.
                None => match self.angles(state) {
                    Some(group) if self.source.byte(group.end) == b'.' => group.end + 1,
                    _ => break,
                },
            };
            let Some(end) = name_end(self.spec, self.source, from, self.limit) else {
                break;
            };
            state = Match {
                name: (from, end),
                owner: Some((start, state.end)),
                end,
            };
        }
        Some(state)
    }

    fn quoted(&self, state: Match) -> Option<Match> {
        let quote = self.source.byte(state.end);
        if !matches!(quote, b'"' | b'\'' | b'`') {
            return None;
        }
        let from = state.end + 1;
        let len = self
            .source
            .raw
            .get(from..self.limit)?
            .find(char::from(quote))?;
        // `"git clean"` is `clean` of `git` where names are quoted whole.
        let text = self.source.raw_slice(from, from + len);
        let cut = self.spec.scopes.iter().filter_map(|mark| {
            let at = text.rfind(mark).filter(|at| *at > 0)?;
            (at + mark.len() < len).then_some((at + mark.len(), at))
        });
        let cut = cut.max();
        (len > 0).then_some(Match {
            name: (from + cut.map_or(0, |(name, _)| name), from + len),
            owner: cut.map(|(_, owner)| (from, from + owner)),
            end: from + len + 1,
        })
    }

    fn group(&self, open: u8, state: Match) -> Option<Match> {
        if self.source.byte(state.end) != open {
            return None;
        }
        let close = self.source.close_of(state.end)?;
        (close < self.source.masked.len()).then_some(Match {
            end: close + 1,
            ..state
        })
    }

    fn angles(&self, state: Match) -> Option<Match> {
        let text = self.source.slice(state.end, self.limit);
        let mut depth = 0usize;
        for (at, byte) in text.bytes().enumerate().take(MAX_GAP) {
            match byte {
                b'<' => depth += 1,
                b'>' if depth == 1 => {
                    return Some(Match {
                        end: state.end + at + 1,
                        ..state
                    });
                }
                b'>' => depth = depth.saturating_sub(1),
                _ if depth == 0 => return None,
                _ => {}
            }
        }
        None
    }
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// The length of the character whose first byte is `lead`.
fn char_len(lead: u8) -> usize {
    match lead {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xff => 4,
        _ => 1,
    }
}

/// Where the name starting at `at` ends. A name starts with a letter, `_` or
/// one of the language's own characters, never with a digit unless the
/// language says so; operators count where they can be defined.
pub(super) fn name_end(spec: &Spec, source: &Source<'_>, at: usize, limit: usize) -> Option<usize> {
    let text = source.masked.get(at..limit)?;
    let first = text.chars().next()?;
    let digit = first.is_ascii_digit() && !spec.is(trait_of::DIGIT_NAMES);
    if digit || !spec.name_char(first) {
        return None;
    }
    let len = text.find(|c| !spec.name_char(c)).unwrap_or(text.len());
    let mut name = &text[..len];
    // `valid?` keeps its mark; a sign that belongs to what follows does not:
    // `x:`, `a.`, `f=`.
    while name.len() > 1 && name.ends_with([':', '.', '=', ',', '\'']) && !quote_mark(spec, name) {
        name = &name[..name.len() - 1];
    }
    name.chars()
        .any(|c| c.is_alphanumeric() || c == '_' || "*+<>".contains(c))
        .then_some(at + name.len())
}

/// `foldl'` is a whole name where a quote can end one.
fn quote_mark(spec: &Spec, name: &str) -> bool {
    name.ends_with('\'') && spec.name_chars.contains('\'')
}
