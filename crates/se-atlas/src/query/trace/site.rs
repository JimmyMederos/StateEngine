//! Places in one file's code where a name is called or handed on as a value.
use super::{
    defs::script,
    source::Source,
    text::{
        byte_at, byte_before, close_of, generic_end, generic_start, ident_byte, open_of, pieces,
        skip_ws, trim_back, word_before, word_end,
    },
};
use crate::index::extract::Grammar;

/// What stands before the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    Bare,
    /// `Type::name` or `module::name`.
    Path,
    /// `receiver.name`; the byte offset where the receiver ends.
    Member {
        receiver_end: usize,
    },
}

/// What the code does with the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum How {
    /// A call passing this many arguments, when they could be counted.
    Call { arguments: Option<usize> },
    /// `new Name(`.
    New,
    /// A `name!` macro.
    Macro,
    /// A `<Name` component.
    Render,
    /// The name itself, given to something that may call it.
    Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Site {
    /// Where the name starts and ends.
    pub at: usize,
    pub end: usize,
    pub form: Form,
    pub how: How,
}

/// Words that can stand before a bracket without naming anything called.
fn keywords(grammar: Grammar) -> &'static str {
    match grammar {
        Grammar::Rust => {
            "if else while for match return yield await in let mut const static move ref where as \
             use crate self Self super pub loop unsafe dyn extern async fn mod impl trait struct \
             enum type break continue box"
        }
        Grammar::Python => {
            "if elif else while for return yield await in not and or is raise assert del lambda \
             with print exec class def import from as except try finally global nonlocal pass match \
             case async"
        }
        Grammar::TypeScript | Grammar::JavaScript => {
            "if else while for switch case catch return yield await in of new throw typeof \
             instanceof void delete function class interface enum let const var import export \
             default super this do try finally async constructor as keyof extends implements"
        }
        Grammar::Go => {
            "if else for switch case return select defer go func type struct interface map chan var \
             const package import range make new len cap append panic recover"
        }
        _ => {
            "if elif else while for foreach match switch case catch return yield await in not and \
             or is new throw raise assert del lambda with sizeof typeof instanceof void delete \
             async function fn def func fun class struct enum trait impl interface type mod module \
             namespace let mut const var val static ref where as use import from export default \
             super self this pub loop unsafe extern select defer go chan using lock except try \
             finally do then fi done elsif unless when guard alignof decltype typename template \
             operator extends implements package"
        }
    }
}

/// Words that put a declaration right after them.
const DECLARES: &str = "fn def func fun function class struct enum trait interface type mod module \
    namespace macro_rules let mut const var val static constructor object record union";
/// Words an expression can follow.
const BEFORE_VALUE: &str = "return yield await in and or not else match case move ref default from \
    throw raise new print";

fn listed(list: &str, word: &str) -> bool {
    !word.is_empty() && list.split_ascii_whitespace().any(|known| known == word)
}

/// Every use of `name` in the file.
pub(super) fn uses_of(source: &Source, name: &str) -> Vec<Site> {
    let text = source.masked();
    let mut out = Vec::new();
    let mut last_line = 0;
    for (at, found) in text.match_indices(name) {
        let end = at + found.len();
        if ident_byte(byte_before(text, at)) || ident_byte(byte_at(text, end)) {
            continue;
        }
        // The first time a declaration's line spells its name declares it.
        let line = source.line_of(at);
        let first = line != last_line;
        last_line = line;
        if (first && source.declares(name, line)) || source.in_import(at) {
            continue;
        }
        out.extend(judge(source.grammar, text, at, end));
    }
    out
}

/// Whether the code uses `name` in a way `wanted` accepts, declarations and
/// imports not told apart.
pub(super) fn may_use(
    grammar: Grammar,
    text: &str,
    name: &str,
    wanted: impl Fn(&Site) -> bool,
) -> bool {
    text.match_indices(name).any(|(at, found)| {
        let end = at + found.len();
        !ident_byte(byte_before(text, at))
            && !ident_byte(byte_at(text, end))
            && judge(grammar, text, at, end).is_some_and(|site| wanted(&site))
    })
}

/// Every use of any name between `start` and `end`, in order.
pub(super) fn uses_in(source: &Source, (start, end): (usize, usize)) -> Vec<Site> {
    let text = source.masked();
    let bytes = text.as_bytes();
    let words = keywords(source.grammar);
    let mut out = Vec::new();
    let mut at = start;
    while at < end.min(bytes.len()) {
        if !ident_byte(bytes[at]) {
            at += 1;
            continue;
        }
        let stop = word_end(text, at);
        let name = text.get(at..stop).unwrap_or("");
        let word = !bytes[at].is_ascii_digit() && (after_dot(text, at) || !listed(words, name));
        if word && !source.in_import(at) {
            let declared = source.declares(name, source.line_of(at));
            if !declared || !first_on_line(source, name, at) {
                out.extend(judge(source.grammar, text, at, stop));
            }
        }
        at = stop;
    }
    out
}

/// After `.` or `::` even a keyword is a plain name.
fn after_dot(text: &str, at: usize) -> bool {
    let head = text.get(..trim_back(text, at)).unwrap_or("");
    head.ends_with("::") || (head.ends_with('.') && !head.ends_with(".."))
}

fn first_on_line(source: &Source, name: &str, at: usize) -> bool {
    let start = source.start_of(source.line_of(at));
    let before = source.masked().get(start..at).unwrap_or("");
    crate::index::extract::find_word(before, name).is_none()
}

/// What the name at `at..end` is used for, or `None` when it is declared,
/// a key, a type or a plain mention.
fn judge(grammar: Grammar, text: &str, at: usize, end: usize) -> Option<Site> {
    let form = form(grammar, text, at)?;
    let site = |how| Some(Site { at, end, form, how });
    let (word, word_at) = word_before(text, at);
    if form == Form::Bare && word_at < at && listed(DECLARES, word) {
        return None;
    }
    if script(grammar) && renders(text, at, end) {
        return site(How::Render);
    }
    if grammar == Grammar::Shell {
        return (form == Form::Bare && commands(text, at)).then_some(Site {
            at,
            end,
            form,
            how: How::Call { arguments: None },
        });
    }
    if grammar == Grammar::Rust && byte_at(text, end) == b'!' {
        let open = skip_ws(text, end + 1);
        let macro_call = matches!(byte_at(text, open), b'(' | b'[' | b'{');
        return macro_call.then_some(Site {
            at,
            end,
            form,
            how: How::Macro,
        });
    }
    if let Some(open) = call_opens(grammar, text, end) {
        if form == Form::Bare && word == "new" {
            return site(How::New);
        }
        if form == Form::Bare && declares_here(grammar, text, at, open) {
            return None;
        }
        let arguments = close_of(text, open)
            .and_then(|close| text.get(open + 1..close))
            .map(|list| pieces(list).len());
        return site(How::Call { arguments });
    }
    handed_on(grammar, text, at, end).then_some(Site {
        at,
        end,
        form,
        how: How::Value,
    })
}

fn form(grammar: Grammar, text: &str, at: usize) -> Option<Form> {
    let before = trim_back(text, at);
    let head = text.get(..before)?;
    if head.ends_with("::") {
        return Some(Form::Path);
    }
    if head.ends_with("->") && matches!(grammar, Grammar::C | Grammar::Cpp) {
        return Some(Form::Member {
            receiver_end: before - 2,
        });
    }
    // `..name` is a range or a spread, not a member.
    if head.ends_with('.') && !head.ends_with("..") {
        let receiver = match grammar {
            Grammar::Rust => &head[..before - 1],
            _ => head[..before - 1].trim_end_matches(['?', '!']),
        };
        return Some(Form::Member {
            receiver_end: receiver.len(),
        });
    }
    (!head.ends_with('@') || grammar == Grammar::Python).then_some(Form::Bare)
}

/// `<Name` opening a component.
fn renders(text: &str, at: usize, end: usize) -> bool {
    let capital = byte_at(text, at).is_ascii_uppercase();
    let opens = byte_before(text, at) == b'<'
        && !ident_byte(byte_before(text, at - 1))
        && byte_before(text, at - 1) != b'.';
    let next = byte_at(text, end);
    capital && opens && (next.is_ascii_whitespace() || matches!(next, b'/' | b'>'))
}

/// A shell word where a command is expected.
fn commands(text: &str, at: usize) -> bool {
    let line = text[..at].rfind('\n').map_or(0, |newline| newline + 1);
    let before = text[line..at].trim_end();
    let (word, _) = word_before(before, before.len());
    before.is_empty()
        || before.ends_with(['|', '&', ';', '(', '`', '{', '!'])
        || matches!(
            word,
            "then" | "do" | "else" | "if" | "while" | "until" | "elif"
        )
}

/// Where the argument list of a call to the name ending at `end` opens.
fn call_opens(grammar: Grammar, text: &str, end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let spaces = |mut at: usize| {
        while matches!(bytes.get(at), Some(b' ' | b'\t')) {
            at += 1;
        }
        at
    };
    let mut at = end;
    if grammar == Grammar::Rust {
        if text.get(at..)?.starts_with("::<") {
            at = generic_end(text, at + 2)?;
        }
    } else {
        if script(grammar) {
            at += usize::from(byte_at(text, at) == b'!');
            if text.get(at..)?.starts_with("?.") {
                at += 2;
            }
        }
        let generics = !matches!(grammar, Grammar::Python | Grammar::C);
        if generics && byte_at(text, at) == b'<' {
            at = generic_end(text, at)?;
        }
    }
    let at = spaces(at);
    (byte_at(text, at) == b'(').then_some(at)
}

/// Whether `name(..)` declares a function rather than calling one: a method
/// shorthand, or a C-style `Type name(..)`.
fn declares_here(grammar: Grammar, text: &str, at: usize, open: usize) -> bool {
    let before = trim_back(text, at);
    let (word, start) = word_before(text, at);
    match grammar {
        Grammar::TypeScript | Grammar::JavaScript => {
            let Some(close) = close_of(text, open) else {
                return false;
            };
            let after = skip_ws(text, close + 1);
            let led = matches!(byte_before(text, before), 0 | b'{' | b'}' | b';' | b',')
                || matches!(
                    word,
                    "async"
                        | "get"
                        | "set"
                        | "static"
                        | "public"
                        | "private"
                        | "protected"
                        | "override"
                        | "readonly"
                        | "abstract"
                        | "function"
                );
            led && (byte_at(text, after) == b'{' || typed_body(text, after))
        }
        Grammar::Go => {
            byte_before(text, before) == b')'
                && open_of(text, before - 1).is_some_and(|open| word_before(text, open).0 == "func")
        }
        Grammar::C | Grammar::Cpp | Grammar::Java | Grammar::CSharp => {
            let typed = start < before && !listed(keywords(grammar), word);
            let generic =
                byte_before(text, before) == b'>' && generic_start(text, before - 1).is_some();
            typed || generic
        }
        _ => false,
    }
}

/// `): Type {` after a method's parameters.
fn typed_body(text: &str, after: usize) -> bool {
    byte_at(text, after) == b':'
        && text
            .get(after..)
            .and_then(|rest| rest.split('\n').next())
            .is_some_and(|line| line.trim_end().ends_with('{'))
}

/// Whether the name stands alone as an argument, element or assigned value.
fn handed_on(grammar: Grammar, text: &str, at: usize, end: usize) -> bool {
    let mut start = at;
    // Judge `self.name` and `module::name` by what stands before all of it.
    loop {
        let before = trim_back(text, start);
        let head = text.get(..before).unwrap_or("");
        let cut = if head.ends_with("::") {
            before - 2
        } else if head.ends_with('.') && !head.ends_with("..") {
            before - 1
        } else {
            break;
        };
        let (word, word_at) = word_before(text, cut);
        if word.is_empty() {
            break;
        }
        start = word_at;
    }
    let before = trim_back(text, start);
    let (word, _) = word_before(text, start);
    if grammar == Grammar::Rust && (field(text, at) || shorthand(text, start)) {
        return false;
    }
    let led = match byte_before(text, before) {
        b'(' | b',' | b'[' | b'{' | b'&' | b'?' | b'|' | b':' => {
            !text.get(..before).unwrap_or("").ends_with("::")
        }
        b'=' => !matches!(byte_before(text, before - 1), b'=' | b'!' | b'<' | b'>'),
        b'>' => byte_before(text, before - 1) == b'=',
        b'@' => grammar == Grammar::Python,
        _ => listed(BEFORE_VALUE, word),
    };
    let mut after = end;
    while matches!(byte_at(text, after), b' ' | b'\t') {
        after += 1;
    }
    let ends = matches!(
        byte_at(text, after),
        0 | b')' | b',' | b']' | b'}' | b';' | b'\n' | b'\r'
    ) || text.get(after..).unwrap_or("").starts_with("||")
        || (byte_at(text, after) == b'.' && grammar == Grammar::Rust);
    led && ends
}

/// `value.name` in Rust reads a field: a method is only named by its path.
fn field(text: &str, at: usize) -> bool {
    let head = text.get(..trim_back(text, at)).unwrap_or("");
    head.ends_with('.') && !head.ends_with("..")
}

/// `Type { name, .. }`: a field given by the variable of its name.
fn shorthand(text: &str, at: usize) -> bool {
    const MAX_BACK: usize = 2_000;
    let before = trim_back(text, at);
    match byte_before(text, before) {
        b'{' => true,
        b',' => {
            let mut depth = 0usize;
            let bytes = text.as_bytes().get(..before).unwrap_or_default();
            for byte in bytes.iter().rev().take(MAX_BACK) {
                match byte {
                    b')' | b']' | b'}' => depth += 1,
                    b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
                    b'{' => return true,
                    b'(' | b'[' => return false,
                    _ => {}
                }
            }
            true
        }
        _ => false,
    }
}

/// The qualifiers before the name at `at`, outermost first, generics dropped:
/// `a::b::name` gives `[a, b]` and `<T as Trait>::name` gives `[Trait]`.
pub(super) fn qualifiers(text: &str, at: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut end = trim_back(text, at);
    while let Some(cut) = text.get(..end).and_then(|head| head.strip_suffix("::")) {
        let mut stop = trim_back(cut, cut.len());
        if byte_before(text, stop) == b'>' {
            let Some(open) = generic_start(text, stop - 1) else {
                break;
            };
            if ident_byte(byte_before(text, open)) {
                stop = open;
            } else if text.get(..open).is_some_and(|head| head.ends_with("::")) {
                stop = open - 2;
            } else {
                // `<Type as Trait>::name` or `<Type>::name`.
                let (word, _) =
                    word_before(text, generic_start(text, stop - 2).unwrap_or(stop - 1));
                out.push(word);
                break;
            }
        }
        let (word, start) = word_before(text, stop);
        if word.is_empty() {
            break;
        }
        out.push(word);
        end = trim_back(text, start);
        if start != end {
            break;
        }
    }
    out.retain(|word| !word.is_empty());
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn how(path: &str, text: &str, name: &str) -> Option<How> {
        let at = text.find(name)?;
        judge(Grammar::detect(path), text, at, at + name.len()).map(|site| site.how)
    }

    #[test]
    fn calls_values_and_declarations_are_told_apart() {
        let call = |count| {
            Some(How::Call {
                arguments: Some(count),
            })
        };
        for (path, text, want) in [
            ("a.rs", "run(a, b);", call(2)),
            ("a.rs", "x.run::<T>();", call(0)),
            ("a.rs", "run!(a);", Some(How::Macro)),
            ("a.rs", "items.map(run)", Some(How::Value)),
            ("a.rs", "items.map(Self::run)", Some(How::Value)),
            ("a.rs", "fn run(a: u8) {}", None),
            ("a.rs", "let run = 1;", None),
            ("a.rs", "a != run", None),
            ("a.ts", "run<T>(a)", call(1)),
            ("a.ts", "run?.(a)", call(1)),
            ("a.ts", "return <run />", None),
            ("a.ts", "x = { run(a) { return a } }", None),
            ("a.ts", "x = { onClick: run }", Some(How::Value)),
            ("a.ts", "new run(a)", Some(How::New)),
            ("a.py", "@run\ndef f(): pass", Some(How::Value)),
            ("a.py", "run(a, b=1)", call(2)),
            ("a.go", "func (s *S) run(a int) {}", None),
            ("a.c", "int run(int a);", None),
            ("a.c", "return run(a);", call(1)),
        ] {
            assert_eq!(how(path, text, "run"), want, "{path}: {text}");
        }
        assert_eq!(
            how("a.tsx", "return <Run a={1} />", "Run"),
            Some(How::Render)
        );
        assert_eq!(how("a.tsx", "useState<Run>(1)", "Run"), None);
    }

    #[test]
    fn qualifiers_drop_generics_and_read_trait_casts() {
        for (text, want) in [
            ("a::b::name", vec!["a", "b"]),
            ("Vec::<T>::name", vec!["Vec"]),
            ("Vec<T>::name", vec!["Vec"]),
            ("<T as Trait>::name", vec!["Trait"]),
            ("<T as Trait<U>>::name", vec!["Trait"]),
            ("(name", vec![]),
        ] {
            assert_eq!(qualifiers(text, text.len() - 4), want, "{text}");
        }
    }
}
