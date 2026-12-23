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
    let mut words = text.split_whitespace();
    match (words.next(), words.next(), words.next()) {
        (Some(one), None, _) => single(one),
        (Some(first), Some(name), None) if declares(first, name) => single(name),
        _ => several(text),
    }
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
    if words.len() > 1 && words.iter().all(|word| code_like(word)) {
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
    let (named, others): (Vec<&str>, Vec<&str>) =
        text.split_whitespace().partition(|word| code_like(word));
    if others.iter().all(|word| listed(ASKING, word)) {
        match named.as_slice() {
            [name] => return single(name),
            // `who calls NAME in FILE`: the name as that file declares it.
            [name, file] if !path_like(&tidy(name)) && path_like(&tidy(file)) => {
                return Reading::Target(format!("{}::{}", tidy(file), tidy(name)));
            }
            _ => {}
        }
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

/// `dir/file`, `file.ext` or either with a line.
fn path_like(name: &str) -> bool {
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
    if let Some((path, line)) = word.split_once("#L") {
        return located(path, line);
    }
    let word = word.replace('#', "::");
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
            (
                "who calls exact_host in http/admission.rs?",
                "http/admission.rs::exact_host",
            ),
        ] {
            assert_eq!(read(question), target(wanted), "{question}");
        }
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
        assert_eq!(
            split_names("open the Store::open file"),
            ["open the Store::open file"]
        );
    }
}
