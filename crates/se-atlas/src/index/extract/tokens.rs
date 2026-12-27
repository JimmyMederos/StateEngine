//! Dual tokenization. Whole tokens keep internal name punctuation
//! (`app-server`, `crate::cache::connection`, `0xc0000142`, `1.2.3`) so
//! punctuated searches hit the index; the names a joiner stands between and
//! their identifier parts (split on `_`, camelCase and digit transitions) are
//! indexed beside them. `-` stands between names only where the language says
//! so: `n-headerLen()` calls `headerLen` in Go, `app-server` is one name in
//! CSS.
use std::collections::HashMap;

/// Longer words (joined hashes, base64) are stored as overlapping pieces, so
/// any run of up to this many bytes inside one still lies whole in a stored
/// token.
pub const MAX_TOKEN_BYTES: usize = 128;
/// Pieces of long words one file may add: half a megabyte of them.
const MAX_LONG_PIECES: usize = 4_096;
/// Identifier tokens up to this length enter the trigram index.
pub const MAX_GRAM_TOKEN: usize = 48;
/// Tokens up to this length are listed in `short` instead of `gram`.
pub const MAX_SHORT_TOKEN: usize = 2;

/// Add every token of `text` with its count to `counts`.
pub fn tokenize(text: &str, counts: &mut HashMap<String, u32>) {
    let _ = tokenize_bounded(text, counts, usize::MAX, true);
}

/// What a word list had no room for. Neither set means every word is in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Missed {
    /// Distinct words past the cap; the text after the first is not listed.
    pub distinct: bool,
    /// Long words past [`MAX_LONG_PIECES`].
    pub long: bool,
}

/// Add tokens of `text` to `counts`, stopping once a new distinct token
/// would exceed `max_unique`. `dashed` says that `a-b` is one name.
pub(crate) fn tokenize_bounded(
    text: &str,
    counts: &mut HashMap<String, u32>,
    max_unique: usize,
    dashed: bool,
) -> Missed {
    let mut missed = Missed::default();
    let mut long_pieces = 0;
    let mut i = 0;
    let mut scratch = (String::new(), String::new());
    while i < text.len() {
        let Some(width) = word_width(text, i) else {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        };
        let end = token_end(text, i + width);
        let raw = &text[i..end];
        missed.distinct = add_token(raw, counts, max_unique, dashed, &mut scratch)
            || (raw.len() > MAX_TOKEN_BYTES
                && add_long(raw, counts, max_unique, &mut long_pieces, &mut missed.long));
        if missed.distinct {
            return missed;
        }
        i = end;
    }
    missed
}

/// Store a long word as pieces of twice [`MAX_TOKEN_BYTES`], each starting
/// half a piece after the last. True when a distinct-token cap stopped it.
fn add_long(
    raw: &str,
    counts: &mut HashMap<String, u32>,
    max_unique: usize,
    pieces: &mut usize,
    left_out: &mut bool,
) -> bool {
    let word = raw.to_lowercase();
    for start in (0..word.len()).step_by(MAX_TOKEN_BYTES) {
        if start > 0 && start + MAX_TOKEN_BYTES >= word.len() {
            // The piece before already reaches the end.
            break;
        }
        if *pieces >= MAX_LONG_PIECES {
            *left_out = true;
            break;
        }
        *pieces += 1;
        let from = word.floor_char_boundary(start);
        let to = word.ceil_char_boundary(start + 2 * MAX_TOKEN_BYTES);
        if bump(counts, &word[from..to], max_unique) {
            return true;
        }
    }
    false
}

/// Sorted `(token, tf)` pairs.
pub fn sorted(counts: HashMap<String, u32>) -> Vec<(String, u32)> {
    let mut tokens: Vec<_> = counts.into_iter().collect();
    tokens.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    tokens
}

/// The separator-stripped form used for near-miss lookup.
pub fn compact(token: &str) -> String {
    token
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '.' | ':'))
        .collect()
}

/// Whether a token belongs in the trigram index.
/// Digit-only tokens are left out: a typo match on a number is noise.
pub fn is_gram_token(token: &str) -> bool {
    (3..=MAX_GRAM_TOKEN).contains(&token.len())
        && token.bytes().any(|b| b.is_ascii_lowercase())
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The trigram ids of a gram token: three bytes packed big-endian.
pub fn trigrams(token: &str) -> impl Iterator<Item = u32> + '_ {
    token
        .as_bytes()
        .windows(3)
        .map(|w| (u32::from(w[0]) << 16) | (u32::from(w[1]) << 8) | u32::from(w[2]))
}

/// Identifier parts of a whole token, split on punctuation, camelCase and
/// letter/digit transitions. Slices of the original spelling.
pub fn split_parts(token: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    for_each_part(token, |part| {
        parts.push(part);
        false
    });
    parts
}

/// Visit each word part of `token` without allocating a scratch vector; stops early when `visit` returns true.
fn for_each_part<'a>(token: &'a str, mut visit: impl FnMut(&'a str) -> bool) -> bool {
    for piece in token.split(|c: char| !in_part(c)) {
        let mut chars = piece.char_indices().peekable();
        let Some((_, mut prev)) = chars.next() else {
            continue;
        };
        let mut start = 0;
        while let Some((idx, ch)) = chars.next() {
            if boundary(prev, ch, chars.peek().map(|&(_, c)| c)) {
                if visit(&piece[start..idx]) {
                    return true;
                }
                start = idx;
            }
            prev = ch;
        }
        if start < piece.len() && visit(&piece[start..]) {
            return true;
        }
    }
    false
}

/// Whether an identifier splits between `previous` and `current`.
pub fn boundary(previous: char, current: char, next: Option<char>) -> bool {
    let camel = previous.is_lowercase() && current.is_uppercase();
    let acronym_end =
        previous.is_uppercase() && current.is_uppercase() && next.is_some_and(char::is_lowercase);
    let digit = previous.is_ascii_digit() != current.is_ascii_digit();
    camel || acronym_end || digit
}

/// Count a token and its identifier parts. A whole token over the byte cap is
/// left to [`add_long`]; its parts that fit are counted here all the same.
/// Lowercase `text` into `buf` without allocating for ASCII strings; falls back to
/// Unicode `to_lowercase` when non-ASCII characters are present.
fn to_lower_into<'a>(text: &'a str, buf: &'a mut String) -> &'a str {
    if text.is_ascii() {
        if !text.bytes().any(|b| b.is_ascii_uppercase()) {
            return text;
        }
        buf.clear();
        buf.push_str(text);
        buf.make_ascii_lowercase();
        return buf.as_str();
    }
    buf.clear();
    for ch in text.chars() {
        for lower in ch.to_lowercase() {
            buf.push(lower);
        }
    }
    buf.as_str()
}

fn add_token(
    raw: &str,
    counts: &mut HashMap<String, u32>,
    max_unique: usize,
    dashed: bool,
    (whole_buf, part_buf): &mut (String, String),
) -> bool {
    let whole = (raw.len() <= MAX_TOKEN_BYTES).then(|| to_lower_into(raw, whole_buf));
    // A long hex run is a hash or id: its digit/letter splits are noise.
    let hex = raw.len() >= 16 && raw.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex
        && for_each_part(raw, |part| {
            part.len() <= MAX_TOKEN_BYTES && {
                let lowered = to_lower_into(part, part_buf);
                whole != Some(lowered) && bump(counts, lowered, max_unique)
            }
        })
    {
        return true;
    }
    if for_each_joined_name(raw, dashed, |name| {
        name.len() <= MAX_TOKEN_BYTES && bump(counts, to_lower_into(name, part_buf), max_unique)
    }) {
        return true;
    }
    whole.is_some_and(|whole| bump(counts, whole, max_unique))
}

/// The names inside a joined word that [`split_parts`] does not already give
/// whole: `bar_baz` in `foo::bar_baz`, `headerLen` in `n-headerLen`, `pair1`
/// in the Rust field `pair1.0` and `build_dir` in `$build_dir`.
fn for_each_joined_name<'a, F: FnMut(&'a str) -> bool>(
    raw: &'a str,
    dashed: bool,
    mut visit: F,
) -> bool {
    if !raw.bytes().any(|b| matches!(b, b'-' | b'$' | b':' | b'.')) {
        return false;
    }
    let apart = |name: &str, within: &str| {
        // `6423c9` in the outline of an icon is no name.
        name.starts_with(|c: char| !c.is_ascii_digit())
            && name.len() < within.len()
            && !for_each_part(name, |part| part.len() == name.len())
    };
    let visit_piece = |name: &'a str, path: &str, visit: &mut F| {
        apart(name, path) && visit(name)
            || name.split('$').any(|bare| apart(bare, name) && visit(bare))
    };
    raw.split("::").any(|path| {
        apart(path, raw) && visit(path)
            // A name does not go on into the next one's `$`.
            || if dashed {
                path.split("-$")
                    .any(|name| visit_piece(name, path, &mut visit))
            } else {
                path.split(['-', '.'])
                    .any(|name| visit_piece(name, path, &mut visit))
            }
    })
}

fn bump(counts: &mut HashMap<String, u32>, token: &str, max_unique: usize) -> bool {
    if let Some(tf) = counts.get_mut(token) {
        *tf = tf.saturating_add(1);
        return false;
    }
    if counts.len() >= max_unique {
        return true;
    }
    counts.insert(token.to_owned(), 1);
    false
}

fn word_width(text: &str, i: usize) -> Option<usize> {
    let b = text.as_bytes()[i];
    if b.is_ascii() {
        return (b.is_ascii_alphanumeric() || b == b'_' || b == b'$').then_some(1);
    }
    let c = text[i..].chars().next()?;
    is_name_char(c).then(|| c.len_utf8())
}

/// Whether `c` belongs to a word.
pub(crate) fn is_name_char(c: char) -> bool {
    matches!(c, '_' | '$') || in_part(c)
}

/// Whether `c` belongs to a part of a word: a letter, a digit or a mark that
/// rides on the letter before it, as in Hindi or a decomposed `e\u{301}`.
/// A query is cut by the same rule, or it would look for words no file has.
pub(crate) fn in_part(c: char) -> bool {
    c.is_alphanumeric() || !c.is_ascii() && regex_syntax::try_is_word_character(c).unwrap_or(false)
}

/// Extend a token over word characters and over the joiners that keep a
/// name whole: a single `-` (`app-server`), `::` (`crate::cache`), and `.`
/// between digits (`1.2.3`). Dotted member chains such as `self.conn.run`
/// stay separate tokens; phrase search confirms them from their parts.
fn token_end(text: &str, mut i: usize) -> usize {
    let bytes = text.as_bytes();
    loop {
        if let Some(width) = (i < text.len()).then(|| word_width(text, i)).flatten() {
            i += width;
            continue;
        }
        let rest = &bytes[i.min(bytes.len())..];
        let dash = rest.starts_with(b"-") && rest.get(1) != Some(&b'-');
        let decimal = rest.starts_with(b".")
            && i > 0
            && bytes[i - 1].is_ascii_digit()
            && rest.get(1).is_some_and(u8::is_ascii_digit);
        let joiner = if rest.starts_with(b"::") {
            2
        } else {
            usize::from(dash || decimal)
        };
        if joiner > 0 && i + joiner < text.len() && word_width(text, i + joiner).is_some() {
            i += joiner;
            continue;
        }
        return i;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(text: &str) -> HashMap<String, u32> {
        let mut counts = HashMap::new();
        tokenize(text, &mut counts);
        counts
    }

    #[test]
    fn whole_tokens_keep_internal_punctuation_and_parts_split() {
        let counts = tokens(
            "use crate::cache::connection; 0xC0000142 app-server QueryReader. self.conn v1.2.3",
        );
        for token in [
            "crate::cache::connection",
            "connection",
            "0xc0000142",
            "app-server",
            "server",
            "queryreader",
            "query",
            "reader",
        ] {
            assert!(counts.contains_key(token), "missing {token}");
        }
        assert!(!counts.contains_key("queryreader."));
        assert!(!counts.contains_key("self.conn") && counts.contains_key("conn"));
        assert!(counts.contains_key("v1.2.3"));
        let qualified = tokens("foo::bar_baz(); crate::QueryReader::new(); a::b");
        for token in [
            "foo::bar_baz",
            "bar_baz",
            "queryreader",
            "query",
            "new",
            "a",
            "b",
        ] {
            assert!(qualified.contains_key(token), "missing {token}");
        }
        assert_eq!(qualified.get("bar"), Some(&1));
        assert_eq!(qualified.get("a"), Some(&1));
        assert_eq!(split_parts("HTTPServer2go"), ["HTTP", "Server", "2", "go"]);
        assert_eq!(compact("app-server_x"), "appserverx");
        assert!(is_gram_token("query_reader") && !is_gram_token("app-server"));
    }
}
