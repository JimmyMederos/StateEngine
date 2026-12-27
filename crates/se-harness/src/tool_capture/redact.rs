//! Secret redaction, terminal sanitization, and UTF-8-safe truncation for
//! approval prompts, tool summaries, and refusal / approval history records.
use super::workspace_targets::matches_any_norm;
use regex::{Regex, RegexSet};
use serde_json::{Map, Value};
use std::{borrow::Cow, sync::OnceLock};

mod user_flag;
pub(crate) use user_flag::Invocation;

const MARK: &str = "[REDACTED]";

pub(crate) fn sanitize_summary(raw: &str) -> String {
    sanitize_detail(raw)
}

pub(crate) const MAX_DETAIL_BYTES: usize = 1024;

pub(crate) fn sanitize_detail(raw: &str) -> String {
    // Redact before terminal escaping so tabs/newlines split tokens like `Bearer\tsecret`.
    let redacted = redact_inline_secrets(raw.trim());
    let escaped = se_types::terminal::line(&redacted);
    cap_utf8(&escaped, MAX_DETAIL_BYTES)
}

/// One displayed value, and whether the display holds all of it: nothing cut,
/// and no line break or run of spaces folded away.
pub(crate) fn sanitize_whole(raw: &str) -> (String, bool) {
    let clean = sanitize_detail(raw);
    let whole = clean == se_types::terminal::line(&scrub_text(raw.trim()));
    (clean, whole)
}

pub(crate) fn cap_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

pub(crate) fn is_sensitive_key(key: &str) -> bool {
    let clean = strip_token_punctuation(key);
    let upper = clean.to_ascii_uppercase();
    // Normalization also covers TOKEN, API_KEY, API-KEY and their variants.
    upper.ends_with("_KEY")
        || upper == "KEY"
        || upper.contains("AUTH")
        || names_secret_material(clean)
}

/// Whether the field `key` of `fields` holds a secret: by its own name, or by
/// the one beside it, as environment and header lists spell
/// `{"name": "API_TOKEN", "value": "..."}`.
pub(crate) fn is_secret_field(fields: &Map<String, Value>, key: &str, value: &Value) -> bool {
    is_secret_under(key, value)
        || matches_any_norm(key, &["value", "values"])
            && fields.iter().any(|(label, name)| {
                matches_any_norm(label, &["name", "key", "header", "variable"])
                    && name
                        .as_str()
                        .is_some_and(|name| is_secret_under(name, value))
            })
}

/// Whether `value` is a secret under `name`: a name that says so, or the flag
/// that takes `name:password` when the value has that form.
pub(crate) fn is_secret_under(name: &str, value: &Value) -> bool {
    let has_password = |value: &Value| value.as_str().is_some_and(|text| text.contains(':'));
    is_sensitive_key(name)
        || user_flag::is_flag(strip_token_punctuation(name))
            && match value {
                Value::Array(items) => items.iter().any(has_password),
                value => has_password(value),
            }
}

/// Secret names in any spelling: `privateKey`, `client-secret`, `Access_Key`.
fn names_secret_material(name: &str) -> bool {
    let norm: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "passphrase",
        "credential",
        "cookie",
        "apikey",
        "accesskey",
        "privatekey",
        "signingkey",
        "encryptionkey",
        "authkey",
    ]
    .iter()
    .any(|label| norm.contains(label))
}

fn strip_token_punctuation(word: &str) -> &str {
    word.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '`' | '{' | '}' | '(' | ')' | '[' | ']' | ',' | ';' | ':'
        )
    })
}

fn redact_url_userinfo(word: &str) -> Option<String> {
    let scheme_end = word.find("://")?;
    let rest = &word[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let at = authority.rfind('@')?;
    Some(format!(
        "{}://[REDACTED]{}",
        &word[..scheme_end],
        &rest[at..]
    ))
}

/// Whether `word` announces a secret that the next word or argument holds.
pub(crate) fn is_secret_flag(word: &str) -> bool {
    let clean = strip_token_punctuation(word);
    let lower = clean.to_ascii_lowercase();
    // `--auth` and `--proxy-authorization`, never `--author`.
    let names_auth = lower.ends_with("auth") || lower.ends_with("authorization");
    matches!(lower.as_str(), "bearer" | "basic")
        || clean.starts_with("--")
            && !clean.contains('=')
            && (names_auth || names_secret_material(clean))
}

/// A credential found inside one word.
struct Found<'a> {
    /// The word up to its value, shown as it is.
    shown: &'a str,
    /// What follows the value.
    rest: &'a str,
    /// Whether the word after this one belongs to the value.
    next: bool,
}

impl<'a> Found<'a> {
    /// The value starts at `at` and runs to `end` within it, or to the end of the word.
    fn value(word: &'a str, at: usize, end: Option<usize>) -> Self {
        let (shown, value) = word.split_at(at);
        if let Some(rest) = after_mark(value) {
            return Self {
                shown,
                rest,
                next: false,
            };
        }
        Self {
            shown,
            rest: end.and_then(|end| value.get(end..)).unwrap_or_default(),
            next: value.is_empty() || is_secret_flag(value),
        }
    }
}

/// The first secret `name=value` in `word`, past names that hold no secret:
/// `FOO=1,API_KEY=...` and `--env=API_KEY=...`.
fn find_assignment(word: &str, in_list: bool) -> Option<Found<'_>> {
    for (nth, (idx, _)) in word.match_indices('=').enumerate() {
        let lhs = &word[..idx];
        let key = lhs
            .rsplit([',', '=', '&', ';', '?', '{', '('])
            .next()
            .unwrap_or(lhs);
        let first = nth == 0 && !in_list;
        if is_sensitive_key(key) || (first && is_sensitive_key(lhs)) {
            // A lone value may hold commas of its own. In a list, the next
            // `,name=` starts another entry.
            let end = if first {
                None
            } else {
                next_entry(&word[idx + 1..])
            };
            return Some(Found::value(word, idx + 1, end));
        }
    }
    None
}

/// Where the next `,name=` starts.
fn next_entry(value: &str) -> Option<usize> {
    value.match_indices(',').map(|(at, _)| at).find(|&at| {
        let entry = &value[at + 1..];
        let after_name =
            entry.trim_start_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'));
        after_name.len() < entry.len() && after_name.starts_with('=')
    })
}

fn find_colon_assignment(word: &str) -> Option<Found<'_>> {
    // Do not split URLs (http://...).
    if word.contains("://") {
        return None;
    }
    // Scan left-to-right so `headers:{Authorization:"Bearer` matches `Authorization`
    // while `token:"part1:part2"` and `key:"user:pass"` redact the entire RHS.
    for (idx, _) in word.match_indices(':') {
        let lhs = &word[..idx];
        let rhs = &word[idx + 1..];
        if lhs.len() == 1 && rhs.starts_with(['\\', '/']) {
            continue;
        }
        let key_part = lhs
            .rsplit_once(['{', '(', ','])
            .map_or(lhs, |(_, tail)| tail);
        if is_sensitive_key(key_part) {
            return Some(Found::value(word, idx + 1, None));
        }
    }
    None
}

/// Replace every credential-shaped value and leave all other text, spacing and
/// line breaks as they are.
pub(crate) fn scrub_text(text: &str) -> String {
    scrub_text_within(text, &Invocation::default())
}

/// The same for text that continues the command in `run`, as an argument does.
pub(crate) fn scrub_text_within(text: &str, run: &Invocation) -> String {
    let text = scrub_shapes(user_flag::scrub(text, run));
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_ref();
    for (word, scrubbed) in words.iter().zip(scrub_words(&words)) {
        let start = rest.trim_start();
        out.push_str(rest.strip_suffix(start).unwrap_or_default());
        out.push_str(&scrubbed);
        rest = start.strip_prefix(word).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// An argument list as one line. Each item is one word whatever it holds, so
/// its credentials go before the joined line loses where a word ends.
pub(crate) fn join_arguments(words: &[&str]) -> String {
    let mut run = Invocation::default();
    let mut hide = false;
    let words = words.iter().map(|word| {
        let hidden = std::mem::take(&mut hide);
        hide = is_secret_flag(word);
        if hidden && !hide {
            return Cow::Borrowed(MARK);
        }
        match run.read(word) {
            Some(at) => Cow::Owned(format!("{}{MARK}", word.get(..at).unwrap_or_default())),
            None => user_flag::scrub(word, &run.quoted()),
        }
    });
    words.collect::<Vec<_>>().join(" ")
}

fn redact_inline_secrets(text: &str) -> String {
    let text = scrub_shapes(user_flag::scrub(text, &Invocation::default()));
    let words: Vec<&str> = text.split_whitespace().collect();
    scrub_words(&words).join(" ")
}

/// Secrets that span words, sit inside one, or are known by their shape. These
/// run first so the word pass never sees half of a quoted value.
fn shape_rules() -> Vec<String> {
    let label = format!(
        r"[\w-]*(?:{}|private[ _-]?key|signing[ _-]?key)[\w-]*",
        se_types::redact::SENSITIVE_LABEL
    );
    let quoted = r#"(?:\\+"(?:[^"\\]|\\+[^"\\])*\\+"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#;
    let begin = se_types::redact::PRIVATE_KEY_BEGIN;
    let end = se_types::redact::PRIVATE_KEY_END;
    // `--auth` and `authorization`, never `author`.
    let auth = r"[\w-]*auth(?:orization|[_-]?key)?";
    let header = r"[\w-]*authorization";
    // What an authorization scheme carries: quoted, `name=value` pairs, or one token.
    let pair = r#"[\w-]+=(?:\\*"[^"]*"|[^\s,"']+)"#;
    let plain = r#"(?:[^\s"'\\]|\\+[^\s"'\\])"#;
    let carried = format!(r"(?:{quoted}|{pair}(?:,\s*{pair})*{plain}*|{plain}+)");
    let scheme = r"(?:token|bearer|basic|[\w-]*key(?:lite)?|bot|oauth|ssws|digest|hawk|mac|negotiate|ntlm|signature|aws4-[\w-]+)";
    let sign = r"(?::=|[:=])";
    vec![
        format!(r"(?is)(){begin}.*?(?:{end}|\z)"),
        r"()\b(?:sk-[\w-]+|gh[pousr]_\w+|github_pat_\w+|glpat-[\w-]+|npm_\w{20,}|xox[a-z]-[\w-]+|A[KS]IA[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?)".into(),
        r#"(://)[^\s/?#"']*(?P<keep>@)"#.into(),
        format!(r#"(?i)([?&;#](?:[^=&\s"'?#]*(?:{label}|auth)[^=&\s"']*|key|sig|signature)=)[^&\s"'#;]+"#),
        format!(r#"(?is)((?:{label}|{auth})(?:\\*["'])?\s*[:=]\s*){quoted}"#),
        format!(r#"(?is)(--(?:{label}|{auth})\s+){quoted}"#),
        r#"(?i)(\bcookie["']?\s*:\s*)[^\s;"',]+(?:;\s*[^\s;"'=]+=[^\s;"']*)*"#.into(),
        // A header quoted whole hides everything up to its closing quote.
        format!(r"(?i)('{header}\s*[:=]\s*)[^'\r\n]+"),
        format!(r#"(?i)(\\+"{header}\s*[:=]\s*)(?:[^"\\\r\n]|\\+[^"\\\r\n])+"#),
        format!(r#"(?i)((?:\A|[^\\])"{header}\s*[:=]\s*)(?:\\.|[^"\\\r\n])+"#),
        // `headers["Authorization"] = "..."` and `.set("Authorization", "...")`.
        format!(r#"(?is)({header}\\*["']\]?\s*(?:,|=>|{sign})\s*){quoted}"#),
        // Unquoted, a sign without a space ends its value at the next space
        // unless a known scheme says that more follows.
        format!(r#"(?i)({header}(?:\\*["'])?(?:\s+{sign}\\*\s*|{sign}\\*\s+)`?)[\w.+-]+\\*\s+{carried}"#),
        format!(r#"(?i)({auth}(?:\\*["'])?\s*{sign}\\*\s*`?){scheme}\\*\s+{carried}"#),
    ]
}

struct ShapeRules {
    filter: Option<RegexSet>,
    rules: Vec<Regex>,
}

fn scrub_shapes(mut text: Cow<'_, str>) -> Cow<'_, str> {
    static RULES: OnceLock<Option<ShapeRules>> = OnceLock::new();
    let Some(ShapeRules { filter, rules }) = RULES.get_or_init(|| {
        let patterns = shape_rules();
        let rules = patterns
            .iter()
            .map(|p| Regex::new(p).ok())
            .collect::<Option<_>>()?;
        Some(ShapeRules {
            filter: RegexSet::new(patterns).ok(),
            rules,
        })
    }) else {
        // Without its rules this text cannot be shown safely.
        return Cow::Borrowed(MARK);
    };
    // A replacement can expose a later match. Only skip the entire pass on
    // a definite miss; if the set cannot compile, run every rule as before.
    if filter.as_ref().is_some_and(|set| !set.is_match(&text)) {
        return text;
    }
    for rule in rules {
        if let Cow::Owned(changed) = rule.replace_all(&text, "${1}[REDACTED]${keep}") {
            text = Cow::Owned(changed);
        }
    }
    text
}

/// What follows a value the shape rules already replaced. Text that touches
/// the mark without a separator still belongs to the secret.
fn after_mark(value: &str) -> Option<&str> {
    value.strip_prefix(MARK).filter(|rest| {
        rest.is_empty() || rest.starts_with([',', '}', ']', '&', ';', ')', '"', '\''])
    })
}

/// One word scrubbed on its own, and whether it hides the word after it.
fn scrub_word(word: &str) -> (String, bool) {
    if let Some(scrubbed) = redact_url_userinfo(word) {
        return (scrubbed, false);
    }
    let mut out = String::with_capacity(word.len());
    let mut rest = word;
    // The leftmost secret goes first, so nothing before a later one stays.
    while let Some(found) = [
        find_assignment(rest, !out.is_empty()),
        find_colon_assignment(rest),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|found| found.shown.len())
    {
        out.push_str(found.shown);
        // `key:` alone announces a value in the next word.
        if found.shown.len() < rest.len() || !found.shown.ends_with(':') {
            out.push_str(MARK);
        }
        if found.rest.is_empty() {
            return (out, found.next);
        }
        rest = found.rest;
    }
    out.push_str(rest);
    (out, false)
}

/// Each word with its credentials replaced, one output per input word.
fn scrub_words(words: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(words.len());
    let mut redact_next = false;
    let mut i = 0;
    while let Some(&word) = words.get(i) {
        i += 1;
        if is_secret_flag(word) {
            out.push(word.to_owned());
            redact_next = true;
            continue;
        }
        if redact_next {
            out.push(MARK.to_owned());
            redact_next = false;
            continue;
        }
        // Spaced assignment: `api_key = "sk-..."` or `token := "secret"`.
        if let (Some(&sign @ ("=" | ":=" | ":")), Some(value)) = (words.get(i), words.get(i + 1))
            && is_sensitive_key(word)
        {
            out.extend([word, sign, MARK].map(str::to_owned));
            redact_next = is_secret_flag(value);
            i += 2;
            continue;
        }
        let (scrubbed, next) = scrub_word(word);
        out.push(scrubbed);
        redact_next = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::scrub_text;

    #[test]
    fn text_without_credentials_keeps_every_byte() {
        for text in [
            "",
            "  \n",
            "a  b\n\tc \n",
            "*** Begin Patch\n+  let x = 1;\n",
        ] {
            assert_eq!(scrub_text(text), text);
        }
    }

    #[test]
    fn a_replaced_value_hides_nothing_after_its_separator() {
        assert_eq!(
            scrub_text(r#"{"password":"a b","command":"rm"}"#),
            r#"{"password":[REDACTED],"command":"rm"}"#
        );
        assert_eq!(
            scrub_text("curl https://h/?q=1&access_token=abc&b=c x"),
            "curl https://h/?q=1&access_token=[REDACTED]&b=c x"
        );
        assert_eq!(
            scrub_text("curl -H Cookie:a=b; rm x"),
            "curl -H Cookie:[REDACTED]; rm x"
        );
        assert_eq!(
            scrub_text(r#"PASSWORD="abc"def next"#),
            "PASSWORD=[REDACTED] next"
        );
    }
}
