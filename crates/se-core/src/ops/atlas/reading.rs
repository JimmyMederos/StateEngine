//! How one free-form question about the code is read, from its text alone.
//! The index has the last word: a target it does not know is searched for.

/// What a question looks like.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reading {
    /// One name, path or `path:line`, tidied into the spelling the index uses.
    Target(String),
    /// Text to find as written.
    Text(String),
    /// A regular expression.
    Regex(String),
    /// Words that describe the code.
    Words(String),
}

/// Words that ask about code without describing it, beside the one name a
/// question is about: `who calls parse_config` means `parse_config`.
const ASKING: &str = "about affect affected affects all and any are be break breaks call called \
    caller callers calling calls change changed changes changing check class code constant cover \
    covering covers declaration declared define defined defines definition definitions depend \
    dependents depends describe do does each edit editing enum every explain field file files find \
    from function functions get give happen happens how i if impact implementation implemented \
    implements import importers imports in is it its line lines list look made me method methods \
    my name named need of on or our place places please ref reference referenced references refs \
    see show site sites struct symbol tell test tested tests that the them there these this those \
    to trait type up usage usages use used user users uses using variable was we what when where \
    which who why with work works would";

/// Questions about calls. `A` is where they start and `B` where they end.
const CALLS: &[&str] = &[
    "who calls B",
    "what calls B",
    "who is calling B",
    "what is calling B",
    "what functions call B",
    "which functions call B",
    "where is B called",
    "callers of B",
    "who calls B in FILE",
    "what calls B in FILE",
    "callers of B in FILE",
    "what does A call",
    "what functions does A call",
    "which functions does A call",
    "calls from A",
    "how does A reach B",
    "how does A call B",
    "how does A get to B",
    "from A to B",
    "calls from A to B",
    "path from A to B",
    "call path from A to B",
    "A -> B",
    "A → B",
    "A to B",
];
/// Words such a question may open with.
const OPENING: &str = "all every find give list me please show the trace";

/// Words that make several bare arguments one sentence.
const SENTENCE: &str = "a an and are at by can did do does for from how in is it its of on or \
    should that the this to was what when where which who why with";

/// Keywords that stand before the name they declare.
const DECLARES: &str = "fn func def struct enum trait impl";
/// The same, for words that also start ordinary descriptions.
const MAY_DECLARE: &str = "class const constant function interface macro method mod module static \
    type var let";

/// Read `question` for what it looks like.
pub fn read(question: &str) -> Reading {
    let text = question.trim();
    if let Some(inner) = enclosed(text, '"').or_else(|| enclosed(text, '\'')) {
        return Reading::Text(inner.to_owned());
    }
    let text = enclosed(text, '`').unwrap_or(text);
    if let Some(pattern) = pattern(text) {
        return Reading::Regex(pattern.to_owned());
    }
    match one_name(text) {
        Some(name) => single(name),
        None => several(text),
    }
}

/// Where the calls a question asks about start and end, as typed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CallQuestion {
    pub from: Option<String>,
    pub to: Option<String>,
}

/// `question` when it asks who calls a name, what one calls, or how one
/// reaches another. Only the index can tell whether these are names at all.
pub fn calls(question: &str) -> Option<CallQuestion> {
    let mut words: Vec<&str> = question
        .split_whitespace()
        .skip_while(|word| exact(OPENING, &word.to_lowercase()))
        .collect();
    // `from request to response` describes; `from main to load_config` or
    // `trace from main to run` asks about calls.
    let described = question.split_whitespace().next() == words.first().copied()
        && words
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("from"))
        && !words.iter().any(|word| code_like(word));
    if described {
        return None;
    }
    // So does `json to yaml`, and `HttpRequest to HttpResponse` names two types.
    if let [from, to, end] = words.as_slice()
        && to.eq_ignore_ascii_case("to")
        && !(code_like(from) && code_like(end) && !(titled(from) && titled(end)))
    {
        return None;
    }
    // `the function NAME`
    let last = words.len().saturating_sub(1);
    let mut at = 0;
    words.retain(|word| {
        at += 1;
        at > last || !exact("the function method", word)
    });
    CALLS.iter().find_map(|form| {
        let form: Vec<&str> = form.split(' ').collect();
        if form.len() != words.len() {
            return None;
        }
        let (mut found, mut file) = (CallQuestion::default(), None);
        for (part, word) in form.iter().zip(&words) {
            match *part {
                "A" => found.from = Some((*word).to_owned()),
                "B" => found.to = Some((*word).to_owned()),
                "FILE" => file = Some(tidy(word)),
                part if part.eq_ignore_ascii_case(word) => {}
                _ => return None,
            }
        }
        if let (Some(file), Some(name)) = (file, &mut found.to) {
            *name = format!("{file}::{}", tidy(name));
        }
        Some(found)
    })
}

/// Whether the last part of `name` starts with a capital, as types do.
fn titled(name: &str) -> bool {
    let name = tidy(name);
    let last = name.rsplit([':', '.']).next().unwrap_or(&name);
    last.starts_with(char::is_uppercase)
}

/// The one word of `question` that names something, exactly as typed. Some
/// languages hold marks in a name that [`read`] tidies away, as `empty?` in
/// Ruby and `list->string` in Scheme do, so the index is asked for it first.
pub fn typed(question: &str) -> Option<&str> {
    let text = question.trim();
    let quoted = enclosed(text, '"').or_else(|| enclosed(text, '\''));
    if quoted.is_some() {
        return None;
    }
    one_name(enclosed(text, '`').unwrap_or(text))
}

/// The last part of a name written with a scope: `pay` in `shop::pay`. A path
/// has none.
pub fn unscoped(name: &str) -> Option<&str> {
    let marks = [':', '/', '#', '~', '.'];
    let scoped = !path_like(name) && joined_by(name, ":/#~.");
    scoped.then(|| name.rsplit(marks).next()).flatten()
}

/// The name `text` consists of, or asks about in words that add nothing.
fn one_name(text: &str) -> Option<&str> {
    let mut words = text.split_whitespace();
    match (words.next(), words.next(), words.next()) {
        (Some(one), None, _) => return Some(one),
        (Some(first), Some(name), None) if declares(first, name) => return Some(name),
        _ => {}
    }
    match asked_about(text)?.as_slice() {
        [name] => Some(name),
        _ => None,
    }
}

/// The names in `text` when every other word only asks about them.
fn asked_about(text: &str) -> Option<Vec<&str>> {
    let names =
        |word: &&str| code_like(word) || (joined_by(word, ":/#~.-") && !listed(ASKING, word));
    let (names, others): (Vec<&str>, Vec<&str>) = text.split_whitespace().partition(names);
    let only = others.iter().all(|word| listed(ASKING, word));
    only.then_some(names)
}

/// Several bare command-line words as the questions they mean: one sentence
/// or description stays whole, while names and paths each stand alone.
pub fn questions(arguments: Vec<String>) -> Vec<String> {
    let bare = arguments
        .iter()
        .all(|word| !word.contains(char::is_whitespace));
    let sentence = arguments.iter().any(|word| listed(SENTENCE, word))
        || arguments.iter().all(|word| plain(word));
    if arguments.len() > 1 && bare && sentence {
        return vec![arguments.join(" ")];
    }
    arguments
}

/// The names in `question` when it is nothing but names, else the question.
pub(super) fn split_names(question: &str) -> Vec<String> {
    let words: Vec<&str> = question.split_whitespace().collect();
    let named = |word: &&str| code_like(word) || joined_by(word, ":/#~.");
    if words.len() > 1 && words.iter().all(named) {
        return words.into_iter().map(str::to_owned).collect();
    }
    vec![question.to_owned()]
}

fn single(word: &str) -> Reading {
    let target = tidy(word);
    let addressable = |c: char| c.is_alphanumeric() || "_-./\\:$~+@".contains(c);
    if target.chars().all(addressable) && target.chars().any(char::is_alphabetic) {
        Reading::Target(target)
    } else {
        Reading::Text(word.to_owned())
    }
}

fn several(text: &str) -> Reading {
    // `who calls NAME in FILE`: the name as that file declares it.
    if let Some([name, file]) = asked_about(text).as_deref()
        && !path_like(&tidy(name))
        && path_like(&tidy(file))
    {
        return Reading::Target(format!("{}::{}", tidy(file), tidy(name)));
    }
    // A code fragment is quoted as it stands; the caller's own quotes are
    // phrases the search already understands.
    if text.contains(['(', ')', '{', '}', '[', ']', ';', '=', '<', '>', '&']) && !text.contains('"')
    {
        return Reading::Text(text.to_owned());
    }
    Reading::Words(text.to_owned())
}

/// The text between one pair of `quote`s around the whole question.
fn enclosed(text: &str, quote: char) -> Option<&str> {
    let inner = text.strip_prefix(quote)?.strip_suffix(quote)?;
    (!inner.trim().is_empty() && !inner.contains(quote)).then_some(inner)
}

/// The regular expression `text` is written as, if it is one.
fn pattern(text: &str) -> Option<&str> {
    if let Some(inner) = enclosed(text, '/')
        && expression(inner)
    {
        return Some(inner);
    }
    expression(text).then_some(text)
}

fn expression(text: &str) -> bool {
    let word = !text.contains(char::is_whitespace);
    // `src\bin\main.rs` is a path; `\bmain\b` is not.
    let escapes = text
        .split('\\')
        .skip(1)
        .filter_map(|rest| rest.chars().next())
        .any(|c| "bBdDwWsS.()[]{}|$^*+?".contains(c));
    let windows_path = word && !text.starts_with('\\') && !text.ends_with("\\b") && {
        let mut parts = text.split('\\');
        parts.all(|part| {
            part.chars()
                .all(|c| c.is_alphanumeric() || "_-.:".contains(c))
        })
    };
    let alternatives = {
        let parts: Vec<&str> = text.split('|').collect();
        parts.len() > 1
            && parts
                .iter()
                .all(|part| !part.is_empty() && !part.starts_with(' ') && !part.ends_with(' '))
    };
    let class = text.split_once('[').is_some_and(|(_, rest)| {
        rest.split_once(']')
            .is_some_and(|(set, _)| set.starts_with('^') || set.get(1..2) == Some("-"))
    });
    (escapes && !windows_path)
        || alternatives
        || class
        || [".*", ".+", "(?"].iter().any(|sign| text.contains(sign))
        || (text.len() > 1 && (text.starts_with('^') || text.ends_with('$')))
}

fn declares(keyword: &str, name: &str) -> bool {
    let named = code_like(name) || name.starts_with(char::is_uppercase);
    let bare = tidy(name);
    let identifier = bare
        .chars()
        .all(|c| c.is_alphanumeric() || "_:.$".contains(c));
    identifier && (exact(DECLARES, keyword) || (exact(MAY_DECLARE, keyword) && named))
}

/// A word only code would spell this way: a joined identifier, a call, a
/// qualified name, or a file path.
fn code_like(word: &str) -> bool {
    let name = tidy(word);
    let mut before = None;
    let mut humps = 0;
    let mut joined = false;
    for c in name.chars() {
        if before.is_some_and(char::is_alphanumeric) && c == '_' {
            joined = true;
        }
        if before.is_some_and(|b: char| b.is_lowercase() || b.is_ascii_digit()) && c.is_uppercase()
        {
            humps += 1;
        }
        before = Some(c);
    }
    let call = word.split_once('(').is_some_and(|(head, _)| {
        !head.is_empty()
            && head
                .chars()
                .all(|c| c.is_alphanumeric() || "_:.".contains(c))
    });
    joined || humps > 0 || call || name.contains("::") || path_like(&name)
}

/// Parts of a name joined by one of `marks`: the scope in `s:save`,
/// `shop/pay` and `notes#open`, or the dash in `get-item`.
fn joined_by(word: &str, marks: &str) -> bool {
    let name = tidy(word).replace("::", ":");
    let mut parts = name.split(|c| marks.contains(c));
    name.contains(|c| marks.contains(c)) && parts.all(|part| part.starts_with(char::is_alphabetic))
}

/// Whether `name` is spelled like a file: `lib.rs`, `src/bin/main`.
pub fn path_like(name: &str) -> bool {
    let path = name.split_once(':').map_or(name, |(path, _)| path);
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let extension = file.rsplit_once('.').is_some_and(|(stem, extension)| {
        stem.len() > 1
            && (1..=5).contains(&extension.len())
            && extension.chars().all(|c| c.is_ascii_alphanumeric())
            && extension.starts_with(|c: char| c.is_ascii_alphabetic())
    });
    extension || (path.matches('/').count() > 1 && !path.contains("//"))
}

/// One word in the index's own spelling: no call parentheses, generics,
/// sentence punctuation or column, and `path#L12` as `path:12`.
fn tidy(word: &str) -> String {
    let word = word.trim_matches(['`', '"', '\'', ',', ';', '?', '!']);
    let word = word.strip_suffix('.').unwrap_or(word);
    let word = word.strip_prefix('@').unwrap_or(word);
    let end = word
        .char_indices()
        .skip(1)
        .find(|(_, c)| matches!(c, '(' | '<'))
        .map_or(word.len(), |(at, _)| at);
    // `Vec<T>` names `Vec`, but `Foo<T>::bar` is left as written.
    let closed = word.ends_with([')', '>', '(', '<']);
    let word = if closed { &word[..end] } else { word };
    let word = word.trim_end_matches('!');
    // `Shop.pay/2` in Elixir and Erlang counts the arguments.
    let word = match word.split_once('/') {
        Some((name, count)) if matches!(count.parse::<u8>(), Ok(0..100)) => name,
        _ => word,
    };
    if let Some((path, line)) = word.split_once("#L") {
        return located(path, line);
    }
    // `Class.#name` is a private member, `Class#name` any.
    let word = word.replace(".#", ".").replace('#', "::");
    match line_of(&word) {
        Some((path, line)) => located(path, line),
        None => word,
    }
}

/// The path and what follows its first `:` when that starts a line number.
fn line_of(word: &str) -> Option<(&str, &str)> {
    let (path, rest) = word.split_once(':')?;
    (!path.is_empty() && rest.starts_with(|c: char| c.is_ascii_digit())).then_some((path, rest))
}

fn located(path: &str, line: &str) -> String {
    let digits: String = line.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        path.to_owned()
    } else {
        format!("{path}:{digits}")
    }
}

/// An ordinary lowercase word.
fn plain(word: &str) -> bool {
    word.chars()
        .all(|c| c.is_lowercase() || c == '-' || c == '\'')
}

fn exact(list: &str, word: &str) -> bool {
    list.split_whitespace().any(|listed| listed == word)
}

fn listed(list: &str, word: &str) -> bool {
    let word = word
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_lowercase();
    exact(list, &word)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(text: &str) -> Reading {
        Reading::Target(text.into())
    }

    #[test]
    fn names_and_places_read_as_targets_in_the_index_spelling() {
        for (question, wanted) in [
            ("exact_host", "exact_host"),
            ("exact_host()", "exact_host"),
            ("`exact_host`", "exact_host"),
            ("Store::open", "Store::open"),
            ("Store.open(path)", "Store.open"),
            ("Store#open", "Store::open"),
            ("Store.#open", "Store.open"),
            ("Vec<T>", "Vec"),
            ("fn exact_host", "exact_host"),
            ("class HostRoute", "HostRoute"),
            ("src/lib.rs", "src/lib.rs"),
            ("src/lib.rs:12", "src/lib.rs:12"),
            ("src/lib.rs:12:5", "src/lib.rs:12"),
            ("src/lib.rs:12-40", "src/lib.rs:12"),
            ("src/lib.rs#L12-L40", "src/lib.rs:12"),
            ("src\\bin\\main.rs", "src\\bin\\main.rs"),
            ("who calls exact_host?", "exact_host"),
            ("where is Store::open defined", "Store::open"),
            ("what does src/lib.rs do", "src/lib.rs"),
            ("list every caller of exact_host()", "exact_host"),
            ("s:AlignText", "s:AlignText"),
            ("who calls s:save?", "s:save"),
            ("shop::pay", "shop::pay"),
            ("where is shop/pay used", "shop/pay"),
            ("who calls get-item", "get-item"),
            ("notes#open", "notes::open"),
            ("Shop.pay/2", "Shop.pay"),
            ("App\\Models\\User", "App\\Models\\User"),
            (
                "who calls s:save in plugin/notes.vim",
                "plugin/notes.vim::s:save",
            ),
            (
                "who calls exact_host in http/admission.rs?",
                "http/admission.rs::exact_host",
            ),
        ] {
            assert_eq!(read(question), target(wanted), "{question}");
        }
    }

    #[test]
    fn questions_about_calls_name_their_ends() {
        for (question, from, to) in [
            ("who calls exact_host?", None, Some("exact_host?")),
            ("list all callers of the function run", None, Some("run")),
            ("Where is run called", None, Some("run")),
            ("who calls run in src/a.rs?", None, Some("src/a.rs::run")),
            ("what does Store::open call", Some("Store::open"), None),
            ("how does main reach open", Some("main"), Some("open")),
            ("trace from main to open", Some("main"), Some("open")),
            ("main -> open", Some("main"), Some("open")),
            (
                "Store::open to read_header",
                Some("Store::open"),
                Some("read_header"),
            ),
            (
                "from main to load_config",
                Some("main"),
                Some("load_config"),
            ),
        ] {
            let ends = calls(question).map(|asked| (asked.from, asked.to));
            let wanted = (from.map(str::to_owned), to.map(str::to_owned));
            assert_eq!(ends, Some(wanted), "{question}");
        }
        for question in [
            "exact_host",
            "how does the login work",
            "who calls",
            "move a file from one folder to another",
            "from request to response",
            "json to yaml",
            "main to open",
            "HttpRequest to HttpResponse",
        ] {
            assert_eq!(calls(question), None, "{question}");
        }
    }

    #[test]
    fn a_name_is_known_as_it_was_typed() {
        for (question, name) in [
            ("empty?", Some("empty?")),
            ("who calls save_all! in there", Some("save_all!")),
            ("`list->string`", Some("list->string")),
            ("def empty?", Some("empty?")),
            ("\"empty?\"", None),
            ("is the cart empty?", None),
        ] {
            assert_eq!(typed(question), name, "{question}");
        }
    }

    #[test]
    fn a_scoped_name_has_a_last_part_and_a_path_has_none() {
        assert_eq!(unscoped("shop.core/pay!"), Some("pay!"));
        assert_eq!(unscoped("std::fs::rename"), Some("rename"));
        assert_eq!(unscoped("rename"), None);
        assert_eq!(unscoped("src/store.rs"), None);
    }

    #[test]
    fn quoted_code_and_symbols_read_as_text() {
        for (question, wanted) in [
            ("\"Host header required\"", "Host header required"),
            ("'retry later'", "retry later"),
            ("let host = single(headers)", "let host = single(headers)"),
            ("8192", "8192"),
            ("|value| value.ok()", "|value| value.ok()"),
        ] {
            assert_eq!(read(question), Reading::Text(wanted.into()), "{question}");
        }
    }

    #[test]
    fn patterns_read_as_regular_expressions() {
        for question in [
            "TODO|FIXME",
            r"\bexact_\w+",
            r"fs\.(delete|move)",
            "^pub enum",
            "fn .*_path",
            "0x[0-9a-f]+",
            "(?i)unsupported",
        ] {
            assert_eq!(
                read(question),
                Reading::Regex(question.into()),
                "{question}"
            );
        }
        assert_eq!(read("/fn .*_path/"), Reading::Regex("fn .*_path".into()));
    }

    #[test]
    fn descriptions_stay_whole() {
        for question in [
            "decide whether the Host header is acceptable",
            "type error",
            "retry after a timeout",
            "parse config like load_config",
            "why don't retries stop",
            "client/server handshake",
        ] {
            assert_eq!(
                read(question),
                Reading::Words(question.into()),
                "{question}"
            );
        }
    }

    #[test]
    fn bare_arguments_are_a_sentence_or_separate_names() {
        let ask = |words: &str| questions(words.split(' ').map(str::to_owned).collect());
        assert_eq!(
            ask("exact_host Store src/lib.rs"),
            ["exact_host", "Store", "src/lib.rs"]
        );
        assert_eq!(ask("render parse_config"), ["render", "parse_config"]);
        assert_eq!(
            ask("where is parse_config called"),
            ["where is parse_config called"]
        );
        assert_eq!(ask("host header check"), ["host header check"]);
        let quoted = vec!["retry after timeout".to_owned(), "exact_host".to_owned()];
        assert_eq!(questions(quoted.clone()), quoted);
        assert_eq!(
            split_names("exact_host Store::open"),
            ["exact_host", "Store::open"]
        );
        assert_eq!(split_names("s:save shop/pay"), ["s:save", "shop/pay"]);
        assert_eq!(split_names("read-only re-export"), ["read-only re-export"]);
        assert_eq!(
            split_names("open the Store::open file"),
            ["open the Store::open file"]
        );
    }
}
