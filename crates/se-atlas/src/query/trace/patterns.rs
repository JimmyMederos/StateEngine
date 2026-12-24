//! What a Rust pattern gives a name: the payload of the enum variant or the
//! field of the struct it is taken from, read where that type is declared.
use super::{
    bindings::typed,
    defs::script,
    resolve::Code,
    site::qualifiers,
    source::Source,
    text::{
        byte_at, byte_before, close_of, ident_byte, pieces, skip_ws, trim_back, word_before,
        word_end,
    },
    written::Value,
};
use crate::index::{Result, extract::Grammar};
use std::rc::Rc;

/// Bytes a pattern, or the head of a `match`, is looked for in.
pub(super) const MAX_PATTERN: usize = 600;
pub(super) const MAX_ARMS: usize = 12_000;

/// Where the path of the pattern holding the name at `at` ends:
/// `Kind::Of(name)`, `Kind::Of { name, .. }` or `Type { field: name }`.
pub(super) fn pattern_of(text: &str, at: usize) -> Option<usize> {
    let open = opener(text, at, MAX_PATTERN).filter(|open| byte_at(text, *open) != b'[')?;
    let path = trim_back(text, open);
    let (name, _) = word_before(text, path);
    let named = name.starts_with(|c: char| c.is_uppercase()) && !matches!(name, "Some" | "Ok");
    (named && is_pattern(text, close_of(text, open)?)).then_some(path)
}

/// Whether what closes at `close` is matched against, not made.
fn is_pattern(text: &str, close: usize) -> bool {
    let mut after = skip_ws(text, close + 1);
    while matches!(byte_at(text, after), b')' | b'}') {
        after = skip_ws(text, after + 1);
    }
    let next = byte_at(text, after + 1);
    match byte_at(text, after) {
        b'=' => next != b'=',
        b'|' => next != b'|',
        _ => text.get(after..word_end(text, after)) == Some("if"),
    }
}

/// Where the value a `match` looks at ends, for the arm holding `at`.
pub(super) fn matched(text: &str, at: usize) -> Option<usize> {
    let open = opener(text, at, MAX_ARMS).filter(|open| byte_at(text, *open) == b'{')?;
    let mut from = open.saturating_sub(MAX_PATTERN);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let head = text.get(from..open)?;
    let head = head.get(head.rfind([';', '}']).map_or(0, |cut| cut + 1)..)?;
    let keyword = head.rfind("match ")?;
    (!ident_byte(byte_before(head, keyword))).then(|| trim_back(text, open))
}

/// The bytes of the type of the field `name` that an attribute uses at `at`,
/// as `#[error("{}", name.label())]` does, declared right below it.
pub(super) fn attributed(text: &str, at: usize, name: &str) -> Option<(usize, usize)> {
    let mut open = opener(text, at, MAX_PATTERN)?;
    while byte_at(text, open) == b'(' {
        open = opener(text, open, MAX_PATTERN)?;
    }
    if byte_at(text, open) != b'[' {
        return None;
    }
    while byte_before(text, open) == b'#' {
        let below = skip_ws(text, close_of(text, open)? + 1);
        if !text.get(below..)?.starts_with("#[") {
            let body = below + text.get(below..)?.find(['{', '(', ',', ';'])?;
            let fields = byte_at(text, body) == b'{';
            return fields.then(|| held(text, body, Some(name), 0)).flatten();
        }
        open = below + 1;
    }
    None
}

/// The bracket open around `at`.
pub(super) fn opener(text: &str, at: usize, most: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for place in (at.saturating_sub(most)..at).rev() {
        match bytes.get(place)? {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' | b'[' | b'{' => return Some(place),
            _ => {}
        }
    }
    None
}

/// Whether a script takes the name at `at` out of a value: `const { name } =`
/// or a parameter `{ name }`.
pub(super) fn taken_out(source: &Source, at: usize) -> bool {
    let text = source.masked();
    let first = matches!(byte_before(text, trim_back(text, at)), b'{' | b',' | b':');
    let open = opener(text, at, MAX_PATTERN).filter(|open| byte_at(text, *open) == b'{');
    let close = open.and_then(|open| close_of(text, open));
    let next = close.map(|close| byte_at(text, skip_ws(text, close + 1)));
    script(source.grammar) && first && matches!(next, Some(b'=' | b')' | b':' | b','))
}

/// What stands for the name at `at` in the brackets opening at `open`: its
/// field's name, or its place.
fn taken(text: &str, open: usize, at: usize) -> Option<(Option<&str>, usize)> {
    if byte_at(text, open) == b'(' {
        let before = text.get(open + 1..at)?;
        return Some((None, pieces(&format!("{before}_")).len().checked_sub(1)?));
    }
    let mut before = trim_back(text, at);
    loop {
        let (word, from) = word_before(text, before);
        if !matches!(word, "ref" | "mut") {
            break;
        }
        before = trim_back(text, from);
    }
    if byte_before(text, before) == b':' {
        return Some((Some(word_before(text, before - 1).0), 0));
    }
    Some((text.get(at..word_end(text, at)), 0))
}

/// The bytes of the declared type of what `variant` holds in `body`.
fn payload(body: &str, variant: &str, field: Option<&str>, place: usize) -> Option<(usize, usize)> {
    let inside = body.find('{')?;
    for (at, _) in body.match_indices(variant) {
        let end = at + variant.len();
        let open = skip_ws(body, end);
        let declared = at > inside
            && matches!(byte_at(body, open), b'(' | b'{')
            && !ident_byte(byte_at(body, end))
            && matches!(
                byte_before(body, trim_back(body, at)),
                b'{' | b'}' | b',' | b']'
            );
        if declared {
            return held(body, open, field, place);
        }
    }
    None
}

fn held(body: &str, open: usize, field: Option<&str>, place: usize) -> Option<(usize, usize)> {
    let close = close_of(body, open)?;
    let list = body.get(open + 1..close)?;
    let Some(field) = field else {
        let part = pieces(list).get(place)?.trim();
        let at = body.get(open..close)?.find(part)? + open;
        return Some((at, at + part.len()));
    };
    list.match_indices(field).find_map(|(found, _)| {
        let at = open + 1 + found;
        let end = at + field.len();
        let whole = !ident_byte(byte_before(body, at)) && !ident_byte(byte_at(body, end));
        whole.then(|| typed(Grammar::Rust, body, at, end)).flatten()
    })
}

impl Code<'_> {
    /// The value a pattern whose path ends at `path` gives the name at `at`.
    pub(super) fn taken_apart(
        &mut self,
        source: &Rc<Source>,
        path: usize,
        at: usize,
        fuel: u8,
    ) -> Result<Value> {
        let text = source.masked();
        let (last, start) = word_before(text, path);
        let open = skip_ws(text, path);
        let Some((field, place)) = taken(text, open, at) else {
            return Ok(Value::Unknown);
        };
        let above = qualifiers(text, start);
        let of_type = above
            .last()
            .copied()
            .filter(|name| name.starts_with(|c: char| c.is_uppercase()));
        let owner = match of_type {
            Some("Self") => self.owner_at(source, start)?.map(|def| def.name.clone()),
            named => Some(named.unwrap_or(last).to_owned()),
        };
        let Some(owner) = owner else {
            return Ok(Value::Unknown);
        };
        for def in self.types_named(&owner, source.id)? {
            if of_type.is_none() {
                let place = place.to_string();
                let found = self.declared_field(&def, field.unwrap_or(&place), fuel)?;
                if let Some(value) = found {
                    return Ok(value);
                }
                continue;
            }
            let Some(home) = self.sources.get(def.file)? else {
                continue;
            };
            let (from, to) = home.range(def.line, def.end_line);
            let body = home.masked().get(from..to).unwrap_or("");
            if let Some((from, to)) = payload(body, last, field, place) {
                return Ok(Value::of(body.get(from..to).unwrap_or(""), def.file));
            }
        }
        Ok(Value::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_is_told_from_a_value_and_its_payload_is_read() {
        let held_by = |text: &str| {
            let end = pattern_of(text, text.rfind("op")?)?;
            Some(word_before(text, end).0.to_owned())
        };
        assert_eq!(held_by("Some(Kind::Of(op)) = x").as_deref(), Some("Of"));
        assert_eq!(held_by("Kind::Of { op, .. } => x").as_deref(), Some("Of"));
        assert_eq!(held_by("let x = Kind::Of(op);"), None);
        assert_eq!(held_by("if x == Kind::Of(op) {"), None);

        let body = "enum K { Open(Of), Of(A, Vec<B, C>), In { a: D, #[x] b: E } }";
        let read = |variant, field, place| {
            payload(body, variant, field, place).and_then(|(from, to)| body.get(from..to))
        };
        assert_eq!(read("Of", None, 1), Some("Vec<B, C>"));
        assert_eq!(read("In", Some("b"), 0).map(str::trim), Some("E"));
        assert_eq!(read("K", None, 0), None);

        let arm = "let y = match self.find() { None => 1, Some(op) => op.run() };";
        let end = arm.find("Some").and_then(|at| matched(arm, at));
        assert_eq!(
            end.and_then(|end| arm.get(..end)),
            Some("let y = match self.find()")
        );
    }
}
