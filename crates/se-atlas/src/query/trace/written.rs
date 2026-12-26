//! Types as source text: the name whose methods a written type has, and what
//! the containers around it hold.
use super::{
    resolve::last_name,
    text::{pieces, top_level, word_end},
};
use crate::index::extract::Grammar;

/// A type as some file spells it.
#[derive(Clone, Debug)]
pub(super) struct Written {
    pub text: String,
    pub file: i64,
}

/// What an expression gives.
#[derive(Clone, Debug)]
pub(super) enum Value {
    Written(Written),
    Bases,
    Module(i64),
    Outside,
    Unknown,
}

impl Value {
    /// A value of the type `text` says, as `file` spells it.
    pub fn of(text: impl Into<String>, file: i64) -> Self {
        let text = text.into();
        Self::Written(Written { text, file })
    }
}

/// Wrappers whose methods are, for this purpose, their content's.
const SEE_THROUGH: &str = "Box Arc Rc Pin Ref RefMut MutexGuard RwLockReadGuard RwLockWriteGuard \
    ManuallyDrop Cow Weak State Readonly Partial Required NonNullable Awaited Optional Annotated \
    Final ClassVar unique_ptr shared_ptr Zeroizing";
/// Rust types whose `new` puts its argument inside.
pub(super) const WRAPS: &str = "Arc Rc Box Mutex RwLock RefCell Cell";
/// Types of Rust's own that hold nothing of ours.
pub(super) const PLAIN: &str = "String str char bool u8 u16 u32 u64 usize i8 i16 i32 i64 isize f32 \
    f64 PathBuf Path OsString OsStr";
/// Calls that give back what they were called on.
pub(super) const SAME: &str = "clone as_ref as_mut borrow borrow_mut to_owned by_ref iter iter_mut into_iter \
    as_deref as_deref_mut cloned copied rev skip take filter peekable await enter pin inspect \
    context with_context map_err or_else upgrade downgrade";
/// Calls that take the value out of its container.
pub(super) const OUT: &str = "unwrap expect unwrap_or unwrap_or_default unwrap_or_else ok ok_or ok_or_else \
    lock read write next first last pop get get_mut try_lock last_mut first_mut into_inner peek \
    get_or_insert_with take find nth";

pub(super) fn listed(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|known| known == word)
}

/// Deepest nested see-through wrapper unwrapped by [`content`].
const MAX_WRAPPED_DEPTH: usize = 16;
/// Longest written type spelling parsed by [`content`] or [`head_path`].
const MAX_WRITTEN_TEXT: usize = 4096;

/// What an `Option`, `Result`, collection or promise holds.
pub(super) fn content(value: Value) -> Value {
    let Value::Written(mut written) = value else {
        return value;
    };
    for _ in 0..MAX_WRAPPED_DEPTH {
        if written.text.len() > MAX_WRITTEN_TEXT {
            return Value::Unknown;
        }
        let text = plain(&written.text);
        let name_end = text
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | ':' | '$')))
            .unwrap_or(text.len());
        let name = last_name(&text[..name_end]);
        let inner = match text.as_bytes().get(name_end) {
            Some(b'<') if !listed(SEE_THROUGH, name) || name == "Optional" => {
                let list =
                    &text[name_end + 1..text.rfind('>').unwrap_or(text.len()).max(name_end + 1)];
                let list = pieces(list);
                // A map's `get` gives its value.
                let value = matches!(
                    name,
                    "HashMap" | "BTreeMap" | "Map" | "IndexMap" | "DashMap"
                );
                let picked = if value { list.get(1) } else { list.first() };
                picked.map(|piece| piece.trim().to_owned())
            }
            Some(b'<') => {
                let list =
                    &text[name_end + 1..text.rfind('>').unwrap_or(text.len()).max(name_end + 1)];
                match pieces(list).last().map(|piece| (*piece).to_owned()) {
                    Some(held) => {
                        written.text = held;
                        continue;
                    }
                    None => return Value::Unknown,
                }
            }
            Some(b'[') if name_end == 0 => {
                let list = text.trim_start_matches('[');
                Some(list.split([';', ']']).next().unwrap_or("").to_owned())
            }
            _ => None,
        };
        return match inner {
            Some(text) if !text.is_empty() => Value::of(text, written.file),
            // An alias that names what it holds elsewhere.
            _ if matches!(name, "Result" | "Option") => Value::Unknown,
            // Something that already is its content.
            _ => Value::Written(written),
        };
    }
    Value::Unknown
}

pub(super) fn mentions_self(text: &str) -> bool {
    crate::index::extract::find_word(text, "Self").is_some()
}

/// A type without references, pointers and `dyn`, `impl` or `mut`.
pub(super) fn plain(text: &str) -> &str {
    let mut text = text.trim();
    loop {
        let start = text.trim_start_matches(['&', '*', '(', ' ', '\n', '\t']);
        let start = match start.strip_prefix('\'') {
            Some(rest) => rest[word_end(rest, 0)..].trim_start(),
            None => start,
        };
        let start = [
            "mut ",
            "dyn ",
            "impl ",
            "const ",
            "readonly ",
            "ref ",
            "async ",
        ]
        .iter()
        .fold(start, |start, word| {
            start.strip_prefix(word).unwrap_or(start)
        });
        if start.len() == text.len() {
            return text;
        }
        text = start;
    }
}

/// The last word of [`head_path`].
pub(super) fn head(text: &str) -> Option<String> {
    head_path(text).map(|path| last_name(&path).to_owned())
}

/// The type whose methods a written type's values have, as spelled: without
/// references, smart pointers and absent alternatives.
pub(super) fn head_path(text: &str) -> Option<String> {
    if text.len() > MAX_WRITTEN_TEXT {
        return None;
    }
    let mut text = plain(text).to_owned();
    for _ in 0..6 {
        let union = present(&text);
        let present = plain(union.first()?);
        let end = present
            .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | ':' | '.' | '$')))
            .unwrap_or(present.len());
        let path = &present[..end];
        let name = last_name(path).to_owned();
        if name.is_empty() {
            return None;
        }
        let promise = name == "Promise";
        let wraps = matches!(present.as_bytes().get(end), Some(b'<' | b'['))
            && (listed(SEE_THROUGH, &name) || promise);
        if !wraps {
            return Some(path.to_owned());
        }
        let list = &present[end + 1..];
        let list = list.get(..list.rfind(['>', ']'])?)?;
        text = pieces(list).last().map(|piece| plain(piece).to_owned())?;
        // `Cow<'a, T>` and `Ref<'a, T>` hold their last argument.
    }
    None
}

/// The parts of a union that are a value: `A` and `B` in `A | B | null`.
pub(super) fn present(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(at) = top_level(rest, "|") {
        out.push(rest[..at].trim().to_owned());
        rest = &rest[at + 1..];
    }
    out.push(rest.trim().to_owned());
    out.retain(|part| !listed(NOTHING, part) && !part.is_empty());
    out
}

/// What stands for no value.
pub(super) const NOTHING: &str = "null undefined None void";

/// Whether an untyped `value` is one of two: `given or Default()`.
pub(super) fn either(grammar: Grammar, value: &str) -> bool {
    let marks: &[&str] = match grammar {
        Grammar::Python => &[" or ", " if "],
        Grammar::TypeScript | Grammar::JavaScript => &["||", "??", "? "],
        _ => &[],
    };
    marks.iter().any(|mark| top_level(value, mark).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_type_gives_the_name_its_methods_are_under() {
        for (text, want) in [
            ("&'a mut Store", Some("Store")),
            ("Arc<Mutex<Store>>", Some("Mutex")),
            ("Option<Arc<Store>>", Some("Option")),
            ("&dyn se_core::Port", Some("Port")),
            ("Box<dyn Port + Send>", Some("Port")),
            ("Cow<'a, Name>", Some("Name")),
            ("Row | undefined", Some("Row")),
            ("Promise<Row>", Some("Row")),
            ("None | models.Row", Some("Row")),
            ("Vec<Row>", Some("Vec")),
            ("", None),
        ] {
            assert_eq!(head(text).as_deref(), want, "{text}");
        }
        for (text, want) in [
            ("Result<Vec<Row>, E>", Some("Vec")),
            ("Option<Arc<Store>>", Some("Store")),
            ("Arc<Mutex<Store>>", Some("Store")),
            ("&[Row]", Some("Row")),
            ("HashMap<Key, Row>", Some("Row")),
            ("Store", Some("Store")),
        ] {
            let held = content(Value::Written(Written {
                text: text.to_owned(),
                file: 1,
            }));
            let Value::Written(held) = held else {
                continue;
            };
            assert_eq!(head(&held.text).as_deref(), want, "{text}");
        }
    }

    #[test]
    fn deeply_nested_see_through_wrappers_do_not_stack_overflow() {
        let mut nested = String::from("Widget");
        for _ in 0..5_000 {
            nested = format!("Box<{nested}>");
        }
        assert!(matches!(content(Value::of(nested, 1)), Value::Unknown));

        let mut deep_within_size = String::from("Widget");
        for _ in 0..32 {
            deep_within_size = format!("Box<{deep_within_size}>");
        }
        assert!(matches!(
            content(Value::of(deep_within_size, 1)),
            Value::Unknown
        ));

        let wrapped = Value::of("Box<Arc<Option<Widget>>>", 1);
        assert!(matches!(
            content(wrapped),
            Value::Written(Written { ref text, file: 1 }) if text == "Widget"
        ));
    }
}
