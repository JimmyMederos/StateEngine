//! Words that steer a program instead of naming something, and functions
//! declared by a type and a parameter list alone.
use super::{
    Spec, listed,
    outline::{Found, Lead, Statement},
    pattern,
    source::Source,
    trait_of,
};
use crate::index::extract::SymbolKind;

/// Statement words no language lets a declaration be named by.
const RESERVED: &str = "if else elif elsif elseif unless for foreach while until do switch case match when catch \
    except finally try return break continue goto throw raise yield await new delete typeof sizeof instanceof \
    in is as and or not null nil none true false self this super then end begin with where from import using \
    require include function def class struct enum public private protected static final const let var";

/// Words that cannot be a name even right after a declaring word, because
/// they declare in turn: `enum class Color`, `type trait Shape`.
const DECLARING: &str = "class struct enum union interface trait function func fun def is as extends implements for in \
    of begin do then if else while return end";

/// Whether `name`, found by a pattern, is a word of the language instead. A
/// pattern led by a word (`def @`) vouches for the name behind it: `new`,
/// `from` and `with` are common method names.
pub(super) fn is_word(spec: &Spec, pattern: &str, name: &str) -> bool {
    if pattern.starts_with(['@', '~', '.', '(']) && !pattern.starts_with("(def") {
        return is_reserved(spec, name);
    }
    if pattern.starts_with(':') {
        return false;
    }
    listed(DECLARING, name)
        || spec.is(trait_of::FOLDS_CASE) && listed(DECLARING, &name.to_ascii_lowercase())
}

/// Statement words that may lead a line holding `name(...)`.
const STATEMENTS: &str = "if else elif for foreach while until do switch case match when catch try return throw \
    raise yield await new delete goto assert defer with using lock package import export include require \
    echo print and or not in is as super this self emit revert typedef my our local set val var let use open source load";

/// Whether `name` is a word the language keeps for itself. Names that a few
/// languages reserve and most do not (`with`, `from`) stay usable where the
/// spec's own forms use them only for declarations.
pub(super) fn is_reserved(spec: &Spec, name: &str) -> bool {
    if spec.is(trait_of::FOLDS_CASE) {
        listed(RESERVED, &name.to_ascii_lowercase())
    } else {
        listed(RESERVED, name)
    }
}

/// Whether `word` leads a statement that runs rather than one that declares.
pub(super) fn is_statement(word: &str) -> bool {
    listed(STATEMENTS, word) || listed(RESERVED, word)
}

/// `Type name(args) {`, and inside a type also `Type name(args);` and, where
/// the language allows it, a bare `name(args) {`.
pub(super) fn typed_function(
    spec: &Spec,
    source: &Source<'_>,
    of: Statement,
    lead: &Lead,
) -> Option<Found> {
    let line = source.lines.get(of.line)?;
    let name = named_call(source, lead.at(), of.end)?;
    let first = source.word(lead.at());
    if listed(STATEMENTS, first) || is_reserved(spec, source.slice(name.start, name.end)) {
        return None;
    }
    let typed = name.start > lead.at();
    let before = source.slice(lead.at(), name.start).trim_end();
    let inside = line.inside == b'{' || of.start > line.body;
    if !typed && !(spec.is(trait_of::BARE_METHODS) && inside) {
        return None;
    }
    // `Foo.named(...)` and `a.b(...)` without a type are calls.
    if typed && !returns(before) {
        return None;
    }
    let tail = Tail::read(source, name.close + 1)?;
    let body = tail.body;
    if !typed && !body {
        return None;
    }
    if !body && inside && line.indent > 0 && !tail.closed {
        return None;
    }
    let text = source.slice(name.start, name.end);
    let mut found = Found::new(text, SymbolKind::Function, of.start, tail.header, tail.end);
    found.exported &= lead.public && !lead.private;
    found.member = !typed;
    Some(found)
}

/// `Type name;`, `Type name = value;` and `Type name { get; }` in a type.
pub(super) fn typed_field(
    spec: &Spec,
    source: &Source<'_>,
    of: Statement,
    lead: &Lead,
) -> Option<Found> {
    let line = source.lines.get(of.line)?;
    let at = lead.at();
    let inside = line.inside == b'{' || of.start > line.body;
    if !inside || is_statement(source.word(at)) {
        return None;
    }
    let form = "@. ~<> ~[] ~* ~& ~? @ ;|=|,|{|:|<eol>";
    let found = pattern::find(form, spec, source, at, of.end)?;
    let name = source.slice(found.name.0, found.name.1);
    if is_reserved(spec, name) {
        return None;
    }
    let mut one = Found::new(name, SymbolKind::Field, of.start, of.end, of.end);
    one.exported &= lead.public && !lead.private;
    one.member = true;
    Some(one)
}

struct Called {
    start: usize,
    end: usize,
    close: usize,
}

/// The last name before the first parenthesis at the left of a header.
fn named_call(source: &Source<'_>, at: usize, limit: usize) -> Option<Called> {
    let text = source.slice(at, limit);
    let mut angle = 0i32;
    let mut open = None;
    for (offset, byte) in text.bytes().enumerate() {
        match byte {
            b'<' => angle += 1,
            b'>' => angle -= 1,
            b'(' if angle <= 0 => {
                open = Some(offset);
                break;
            }
            b'=' | b';' | b'{' | b'}' | b'"' | b'\'' | b'!' | b'+' | b'|' => return None,
            _ => {}
        }
    }
    let open = open?;
    let head = text[..open].trim_end();
    // Skip type parameters: `T max<T>(`.
    let head = match head.strip_suffix('>') {
        Some(_) => head.rfind('<').map_or(head, |cut| head[..cut].trim_end()),
        None => head,
    };
    let start = head
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .map_or(0, |found| {
            found + head[found..].chars().next().map_or(1, char::len_utf8)
        });
    let name = head.get(start..)?;
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    // `implementation('org.x:y') {` configures; parameters are names.
    let first = source.byte(source.skip_blank(at + open + 1));
    if matches!(first, b'"' | b'\'') || first.is_ascii_digit() {
        return None;
    }
    let close = source.close_of(at + open)?;
    (close < source.masked.len()).then_some(Called {
        start: at + start,
        end: at + head.len(),
        close,
    })
}

/// Whether the text before a name reads as a type: words, pointers and
/// brackets, ending in none that calls a member.
fn returns(before: &str) -> bool {
    let plain = before
        .chars()
        .all(|c| c.is_alphanumeric() || "_$ \t*&<>[],.:?~()^".contains(c));
    let opens = before.starts_with(|c: char| c.is_alphabetic() || "_([$".contains(c));
    plain && opens && !before.contains(" ? ") && !before.ends_with(['.', ',', '(', ':', '?'])
}

struct Tail {
    header: usize,
    end: usize,
    /// It has a `{...}` or `=> value` body.
    body: bool,
    /// It ends with `;`.
    closed: bool,
}

impl Tail {
    /// What follows the parameter list, up to the body or the statement end.
    fn read(source: &Source<'_>, from: usize) -> Option<Self> {
        let (mut at, stop) = (from, (from + 1024).min(source.masked.len()));
        while at < stop {
            match source.byte(at) {
                b'{' => {
                    let end = source.close_of(at)? + 1;
                    return Some(Self {
                        header: at,
                        end: end.min(source.masked.len()),
                        body: true,
                        closed: false,
                    });
                }
                b';' => {
                    return Some(Self {
                        header: at,
                        end: at + 1,
                        body: false,
                        closed: true,
                    });
                }
                b'(' | b'[' => at = source.close_of(at)?,
                b'=' if source.byte(at + 1) == b'>' => {
                    let rest = source.masked.get(at..)?;
                    let end = at + rest.find(';').unwrap_or(rest.len());
                    return Some(Self {
                        header: at,
                        end: (end + 1).min(source.masked.len()),
                        body: true,
                        closed: true,
                    });
                }
                b'}' | b')' | b'=' | b'+' | b'?' | b'.' => return None,
                b'\n' => {
                    // The body may open on the next line; anything else there
                    // must read as part of the header.
                    let next = source.next_line(source.line_at(at))?;
                    let body = source.lines[next].body;
                    let word = source.word(body);
                    let part = b"{:@".contains(&source.byte(body))
                        || listed(
                            "const override noexcept throws async if in out do pure nothrow returns where",
                            word,
                        );
                    if !part {
                        return None;
                    }
                    at = body;
                    continue;
                }
                _ => {}
            }
            at += 1;
        }
        None
    }
}
