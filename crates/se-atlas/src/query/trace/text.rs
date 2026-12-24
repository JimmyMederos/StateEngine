//! Reading masked source as bytes: identifiers, brackets, argument lists and
//! type spellings. Comments and strings are already blank, so a bracket met
//! here is code. Every scan is bounded and every range it returns starts and
//! ends beside an identifier, bracket or space, never inside a character.

/// Farthest a bracket match looks in either direction.
const BRACKET_REACH: usize = 64 * 1024;
/// Farthest a generic argument list reaches.
const GENERIC_REACH: usize = 512;

pub(super) fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// The end of the identifier starting at `at`.
pub(super) fn word_end(text: &str, at: usize) -> usize {
    let bytes = text.as_bytes();
    let rest = bytes.get(at..).unwrap_or_default();
    rest.iter()
        .position(|b| !ident_byte(*b))
        .map_or(bytes.len(), |n| at + n)
}

/// The end of the text before `end` once trailing whitespace is dropped.
pub(super) fn trim_back(text: &str, end: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = end.min(bytes.len());
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    end
}

/// The first byte at or after `at` that is not whitespace.
pub(super) fn skip_ws(text: &str, at: usize) -> usize {
    let bytes = text.as_bytes();
    let rest = bytes.get(at..).unwrap_or_default();
    rest.iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(bytes.len(), |n| at + n)
}

/// The identifier ending right before `end`, whitespace aside, and where it
/// starts; empty when something else stands there.
pub(super) fn word_before(text: &str, end: usize) -> (&str, usize) {
    let end = trim_back(text, end);
    let bytes = text.as_bytes();
    let mut start = end;
    while start > 0 && ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    (text.get(start..end).unwrap_or(""), start)
}

/// The byte before `at`, or zero at the start.
pub(super) fn byte_before(text: &str, at: usize) -> u8 {
    at.checked_sub(1)
        .and_then(|at| text.as_bytes().get(at))
        .copied()
        .unwrap_or(0)
}

/// The byte at `at`, or zero past the end.
pub(super) fn byte_at(text: &str, at: usize) -> u8 {
    text.as_bytes().get(at).copied().unwrap_or(0)
}

/// The bracket closing the one that opens at `open`.
pub(super) fn close_of(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (at, b) in bytes.iter().enumerate().skip(open).take(BRACKET_REACH) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// The bracket opening the one that closes at `close`.
pub(super) fn open_of(text: &str, close: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let from = close.saturating_sub(BRACKET_REACH);
    for at in (from..=close).rev() {
        match bytes.get(at)? {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// Past the `>` closing the generic list that opens at `open`, or `None` when
/// the `<` is a comparison.
pub(super) fn generic_end(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (at, b) in bytes.iter().enumerate().skip(open).take(GENERIC_REACH) {
        match b {
            b'<' => depth += 1,
            b'>' if matches!(byte_before(text, at), b'-' | b'=') => {}
            b'>' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            b'&' | b'|' if byte_before(text, at) == *b => return None,
            b';' | b'+' | b'/' | b'%' | b'^' | b'@' | b'#' | b'!' => return None,
            _ => {}
        }
    }
    None
}

/// The `<` opening the generic list that closes at `close`.
pub(super) fn generic_start(text: &str, close: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    // `Type<T> name => call(..)`.
    if matches!(byte_before(text, close), b'-' | b'=') {
        return None;
    }
    let mut depth = 0usize;
    let from = close.saturating_sub(GENERIC_REACH);
    for at in (from..=close).rev() {
        match bytes.get(at)? {
            b'>' if matches!(byte_before(text, at), b'-' | b'=') => {}
            b'>' => depth += 1,
            b'<' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            b';' | b'{' | b'}' => return None,
            _ => {}
        }
    }
    None
}

/// `text` split at its top-level commas, blank pieces dropped: arguments,
/// parameters or generic arguments. A closure's own `|a, b|` never splits.
pub(super) fn pieces(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let (mut depth, mut at, mut start) = (0usize, 0usize, 0usize);
    let mut out = Vec::new();
    while at < bytes.len() {
        match bytes[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'<' if depth == 0 => {
                if let Some(end) = generic_end(text, at) {
                    at = end;
                    continue;
                }
            }
            b'|' if depth == 0 && closure_opens(text, at) => {
                let rest = bytes.get(at + 1..).unwrap_or_default();
                at += 1 + rest.iter().position(|b| *b == b'|').unwrap_or(0);
            }
            b',' if depth == 0 => {
                out.push(text.get(start..at).unwrap_or(""));
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    out.push(text.get(start..).unwrap_or(""));
    out.retain(|piece| !piece.trim().is_empty());
    out
}

fn closure_opens(text: &str, at: usize) -> bool {
    let (word, _) = word_before(text, at);
    let before = byte_before(text, trim_back(text, at));
    word == "move" || matches!(before, 0 | b',' | b'(' | b'=' | b'{')
}

/// The first position of `needle` in `text` outside every bracket and
/// generic list.
pub(super) fn top_level(text: &str, needle: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let (mut depth, mut at) = (0usize, 0usize);
    while at < bytes.len() {
        if depth == 0 && bytes[at..].starts_with(needle.as_bytes()) {
            return Some(at);
        }
        match bytes[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'<' if depth == 0 => {
                if let Some(end) = generic_end(text, at) {
                    at = end;
                    continue;
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_split_at_their_own_commas_only() {
        for (text, count) in [
            ("", 0),
            ("a", 1),
            ("a, b", 2),
            ("f(a, b), [c, d], {e}", 3),
            ("|a, b| a + b, c", 2),
            ("HashMap<K, V>, x", 2),
            ("a < b, c", 2),
            ("a,\n    b,\n", 2),
        ] {
            assert_eq!(pieces(text).len(), count, "{text:?}");
        }
    }

    #[test]
    fn brackets_match_both_ways_and_refuse_an_unclosed_one() {
        let text = "f(a[1], (b))";
        assert_eq!(close_of(text, 1), Some(text.len() - 1));
        assert_eq!(open_of(text, text.len() - 1), Some(1));
        assert_eq!(close_of("f(a", 1), None);
        assert_eq!(generic_end("Map<K, Vec<V>>()", 3), Some(14));
        assert_eq!(generic_end("a < b && c > d", 2), None);
        assert_eq!(generic_end("a < b; c > d", 2), None);
    }
}
