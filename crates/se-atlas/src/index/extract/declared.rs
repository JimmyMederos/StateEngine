//! The declared spelling of a symbol name. Names are indexed lowercase; the
//! signature still shows the name as written, so its spelling is read back
//! from the identifier at the declaration site.
use super::outline::find_word;

/// Lowercase words that may follow a declared name: `class A extends B`,
/// `type A struct`, `impl A for B`.
const FOLLOWERS: &[&str] = &[
    "extends",
    "implements",
    "for",
    "where",
    "with",
    "struct",
    "interface",
    "as",
];

/// The spelling of `lower` as declared in `sig`: the first identifier equal
/// to it, ignoring ASCII case, that stands outside brackets and does not
/// lead another identifier. Keywords, modifiers, Go receivers and return
/// types are skipped that way: `type` in `pub type Type`, `Store` in
/// `func (s *Store) store()`, `Widget` in `Widget widget()`. Otherwise the
/// first whole-word occurrence anywhere, then `lower` itself.
pub fn display_name(sig: Option<&str>, lower: &str) -> String {
    let Some(sig) = sig else {
        return lower.to_owned();
    };
    let folded = fold(sig);
    let simple = !lower.is_empty() && lower.bytes().all(ident_byte);
    let at = simple
        .then(|| declared_at(sig, &folded, lower))
        .flatten()
        .or_else(|| find_word(&folded, lower));
    at.and_then(|at| sig.get(at..at + lower.len()))
        .map_or_else(|| lower.to_owned(), str::to_owned)
}

/// `text` in lower case with every byte where it was: the rare letter whose
/// small form is longer or shorter stays as it is.
pub(crate) fn fold(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let small = |c: char| {
        let mut lower = c.to_lowercase();
        let first = lower
            .next()
            .filter(|first| first.len_utf8() == c.len_utf8());
        first.filter(|_| lower.next().is_none()).unwrap_or(c)
    };
    text.chars().map(small).collect()
}

/// Whether `b` belongs to a name; a letter outside ASCII is all such bytes.
pub(super) fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

fn declared_at(sig: &str, folded: &str, lower: &str) -> Option<usize> {
    let bytes = folded.as_bytes();
    let (mut depth, mut angle, mut at) = (0u32, 0u32, 0usize);
    while at < bytes.len() {
        let b = bytes[at];
        if ident_byte(b) {
            let end = word_end(bytes, at);
            if depth + angle == 0 && &folded[at..end] == lower && !leads(sig, end) {
                return Some(at);
            }
            at = end;
            continue;
        }
        let after_ident = at > 0 && ident_byte(bytes[at - 1]);
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'<' if after_ident => angle += 1,
            b'>' if angle > 0 && !matches!(bytes[at - 1], b'-' | b'=') => angle -= 1,
            _ => {}
        }
        at += 1;
    }
    None
}

fn word_end(bytes: &[u8], from: usize) -> usize {
    bytes[from..]
        .iter()
        .position(|b| !ident_byte(*b))
        .map_or(bytes.len(), |n| from + n)
}

/// Whether the identifier ending at `end` leads another one, past pointer
/// marks, generic or array brackets, or an adjacent `::`/`.` qualifier.
fn leads(sig: &str, end: usize) -> bool {
    let bytes = sig.as_bytes();
    if matches!(sig.get(end..end + 2), Some("::")) || bytes.get(end) == Some(&b'.') {
        return bytes
            .get(end + 1 + usize::from(bytes[end] == b':'))
            .is_some_and(|b| ident_byte(*b));
    }
    let mut at = end;
    loop {
        match bytes.get(at) {
            Some(b' ' | b'\t' | b'*' | b'&' | b'?' | b'!') => at += 1,
            Some(b'<') => at = close_of(bytes, at, b'<', b'>'),
            Some(b'[') => at = close_of(bytes, at, b'[', b']'),
            Some(b) if ident_byte(*b) => {
                let word = &sig[at..word_end(bytes, at)];
                return !FOLLOWERS.contains(&word);
            }
            _ => return false,
        }
    }
}

/// The index past the bracket that closes the one opening at `open`.
fn close_of(bytes: &[u8], open: usize, left: u8, right: u8) -> usize {
    let mut depth = 0u32;
    for (at, b) in bytes.iter().enumerate().skip(open) {
        if *b == left {
            depth += 1;
        } else if *b == right {
            depth -= 1;
            if depth == 0 {
                return at + 1;
            }
        }
    }
    bytes.len()
}

/// Parse `A::b`, `a::b::C::d`, `module.symbol`, or `Type#method` into
/// `(qualifiers, symbol_name)`. Paths containing `/` or `\` are never split.
pub(crate) fn parse_qualified(text: &str) -> (Vec<&str>, &str) {
    if text.contains(['/', '\\']) {
        return (Vec::new(), text);
    }
    let mut parts: Vec<&str> = text
        .split("::")
        .flat_map(|seg| seg.split(['.', '#']))
        .collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return (Vec::new(), text);
    }
    let name = parts.pop().unwrap_or(text);
    while parts.len() > 1 && matches!(parts[0], "crate" | "self" | "super") {
        parts.remove(0);
    }
    (parts, name)
}

pub(crate) fn norm_segment(segment: &str) -> String {
    segment.to_lowercase().replace('-', "_")
}

pub(crate) fn split_symbol_segments(name: &str) -> Vec<&str> {
    name.split("::")
        .flat_map(|p| p.split('.'))
        .filter(|p| !p.is_empty())
        .collect()
}

/// Module-meaningful path segments for `path` (drops `"src"` wrappers and index stems).
pub(crate) fn file_module_segments(path: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let Some(file) = parts.pop() else {
        return Vec::new();
    };
    let stem = file.split('.').next().unwrap_or(file);
    let mut segs: Vec<&str> = parts.into_iter().filter(|dir| *dir != "src").collect();
    if !matches!(stem, "mod" | "lib" | "index" | "__init__" | "main") || segs.is_empty() {
        segs.push(stem);
    }
    segs
}

/// Whether the language of `path` names a declaration by its folder and not
/// by its file: `com.shop.Invoice` in Java, `App\Services\User` in PHP.
fn folder_is_scope(path: &str) -> bool {
    let extension = path.rsplit_once('.').map_or("", |(_, extension)| extension);
    matches!(
        extension,
        "go" | "java" | "kt" | "scala" | "groovy" | "php" | "cs"
    )
}

/// Match `qualifiers` (outermost to innermost) against a symbol's path and
/// ancestor symbols. Returns `Some(exact_case)` on match, `None` otherwise.
pub(crate) fn qualifiers_match(
    qualifiers: &[&str],
    path: &str,
    ancestors: &[String],
) -> Option<bool> {
    let (&last_q, outer_q) = qualifiers.split_last()?;
    let file_segs = file_module_segments(path);
    let sym_segs: Vec<&str> = ancestors
        .iter()
        .flat_map(|n| split_symbol_segments(n))
        .collect();
    let (last_norm, mut exact) = (norm_segment(last_q), true);
    let mut full = file_segs.clone();
    full.extend_from_slice(&sym_segs);

    let same_case = |a: &str, b: &str| a.replace('-', "_") == b.replace('-', "_");
    let stem = path
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .split('.')
        .next()
        .unwrap_or("");
    let prefix_end = if let Some(&imm) = sym_segs.last() {
        (norm_segment(imm) == last_norm).then(|| {
            exact &= imm == last_q;
            full.len() - 1
        })?
    } else if last_q.eq_ignore_ascii_case("crate") && matches!(stem, "lib" | "main") {
        0
    } else {
        let i = file_segs.len().checked_sub(1)?;
        if norm_segment(file_segs[i]) == last_norm {
            exact &= same_case(file_segs[i], last_q);
            i
        } else if folder_is_scope(path) && i > 0 && norm_segment(file_segs[i - 1]) == last_norm {
            exact &= file_segs[i - 1] == last_q;
            i - 1
        } else {
            return None;
        }
    };
    let mut cursor = prefix_end;
    for &want in outer_q.iter().rev() {
        let w = norm_segment(want);
        let at = full[..cursor]
            .iter()
            .rposition(|seg| norm_segment(seg) == w)?;
        exact &= same_case(full[at], want);
        cursor = at;
    }
    Some(exact)
}
