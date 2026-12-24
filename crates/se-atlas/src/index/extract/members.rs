//! Members: the values of an enum and the fields of a type, and the other
//! declarations one header can make beside its first.
use super::{Grammar, kind::SymbolKind};

/// A declaration made by part of another one's header: `b` in `int a, b`, or
/// the property a constructor parameter declares.
pub(crate) struct Part {
    pub name: String,
    pub kind: SymbolKind,
    pub place: Place,
    /// Byte range of its own text in the header.
    pub span: (usize, usize),
    /// Bytes of the header its signature shows instead, when its own text
    /// leaves out its type: `B` in `A, B int`.
    pub shown: Option<usize>,
}

/// Where a [`Part`] belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// In whatever holds the header's own declaration.
    Beside,
    /// In the header's own declaration.
    Inside,
}

impl Part {
    pub fn new(name: &str, kind: SymbolKind, place: Place, span: (usize, usize)) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            place,
            span,
            shown: None,
        }
    }

    /// Show the whole of `header`, which the part was cut from.
    pub fn within(mut self, header: &str) -> Self {
        self.shown = Some(header.len());
        self
    }
}

/// Byte offset of `part` inside `text`, which it was sliced from.
pub(crate) fn offset_in(text: &str, part: &str) -> usize {
    let at = (part.as_ptr() as usize).saturating_sub(text.as_ptr() as usize);
    at.min(text.len())
}

/// `text` cut at every `separator` outside brackets and `<...>` lists.
pub(crate) fn split_top(text: &str, separator: u8) -> Vec<&str> {
    let parts = split_after(text, |byte| byte == separator).into_iter();
    parts.map(|(_, part)| part).collect()
}

/// `text` cut at every byte that `separates` outside brackets and `<...>`
/// lists, each part with the separator before it.
pub(crate) fn split_after(text: &str, separates: impl Fn(u8) -> bool) -> Vec<(Option<u8>, &str)> {
    let bytes = text.as_bytes();
    let (mut depth, mut angle, mut from) = (0u32, 0u32, 0usize);
    let (mut before, mut out) = (None, Vec::new());
    for (at, byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'<' | b'>' => angle = angle_after(bytes, at, angle),
            _ if separates(*byte) && depth == 0 && angle == 0 => {
                out.push((before, &text[from..at]));
                (before, from) = (Some(*byte), at + 1);
            }
            _ => {}
        }
    }
    out.push((before, &text[from..]));
    out
}

/// The `<...>` depth past the `<` or `>` at `at`. A `<` opens a list only
/// right after a name or `::`, and never as half of `<<`; the `>` of an arrow
/// closes nothing.
pub(crate) fn angle_after(bytes: &[u8], at: usize, angle: u32) -> u32 {
    let before = at.checked_sub(1).and_then(|p| bytes.get(p)).copied();
    if bytes.get(at) == Some(&b'<') {
        let named = before.is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'));
        let opens = named && bytes.get(at + 1) != Some(&b'<');
        return angle + u32::from(opens);
    }
    match before {
        Some(b'-' | b'=') => angle,
        _ => angle.saturating_sub(1),
    }
}

/// What the comma-separated entries of a block of `kind` declare, or `None`
/// when a comma ends nothing in it.
pub(crate) fn entries_of(grammar: Grammar, kind: SymbolKind) -> Option<SymbolKind> {
    use SymbolKind as K;
    match grammar {
        Grammar::Rust => match kind {
            K::Enum => Some(K::Variant),
            K::Struct | K::Variant => Some(K::Field),
            _ => None,
        },
        Grammar::TypeScript | Grammar::JavaScript => match kind {
            K::Enum => Some(K::Variant),
            K::Interface | K::Type | K::Const | K::Variable | K::Field => Some(K::Field),
            _ => None,
        },
        Grammar::Zig => match kind {
            K::Enum => Some(K::Variant),
            K::Struct => Some(K::Field),
            _ => None,
        },
        Grammar::C | Grammar::Cpp | Grammar::Java | Grammar::CSharp | Grammar::Kotlin => {
            (kind == K::Enum).then_some(K::Variant)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_comma_in_brackets_or_a_type_list_separates_nothing() {
        let entries = split_top(
            "a: Map<K, Vec<V>>, b: (u8, u8), c: 1 << 2, d: fn(A) -> B, e",
            b',',
        );
        let entries: Vec<&str> = entries.into_iter().map(str::trim).collect();
        assert_eq!(
            entries,
            [
                "a: Map<K, Vec<V>>",
                "b: (u8, u8)",
                "c: 1 << 2",
                "d: fn(A) -> B",
                "e"
            ]
        );
    }

    #[test]
    fn a_slice_knows_its_place_in_its_text() {
        let text = "int alpha, beta";
        assert_eq!(offset_in(text, &text[11..]), 11);
    }
}
