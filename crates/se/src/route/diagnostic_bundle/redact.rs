//! A single pre-publication redaction pass for every exported string, including errors.
use crate::bootstrap::Bootstrap;
use regex::Regex;
use se_core::scope;
use se_types::{
    Result,
    redact::{PRIVATE_KEY_BEGIN, PRIVATE_KEY_END, SENSITIVE_LABEL, credential_rules},
};
use serde_json::Value;

// Includes both ordinary JSON nesting and JSON encoded inside string values.
const MAX_DEPTH: usize = 32;
const OMITTED: &str = "[redacted unparseable or deeply nested structured text]";
const OPAQUE_REPLACEMENT: &str = "[redacted opaque value]";
// Scans may revisit a line after a stray opener. This many scanned bytes per
// input byte keeps that linear; past it only one line is scanned at a time.
const SCAN_PER_BYTE: usize = 64;
// Authentication schemes that name how the credential after them is presented.
const AUTH_SCHEMES: [&str; 6] = ["bearer", "basic", "digest", "token", "negotiate", "apikey"];

pub(super) struct Redactor {
    sensitive_key: Regex,
    sensitive_prefix: Regex,
    key_begin: Regex,
    key_end: Regex,
    replacements: Vec<(Regex, &'static str)>,
    paths: Vec<Regex>,
    remotes: Vec<Regex>,
}
impl Redactor {
    pub(super) fn new(
        cx: &Bootstrap,
        project_roots: &[String],
        remotes: &[String],
    ) -> Result<Self> {
        // One vocabulary covers structured fields, assignments and CLI flags.
        let prefix = format!(
            r#"(?is)(?:["']?[a-z0-9_-]*(?:{SENSITIVE_LABEL})[a-z0-9_-]*["']?\s*[:=]>?\s*|--[a-z0-9_-]*(?:{SENSITIVE_LABEL})[a-z0-9_-]*\s+)"#
        );
        let mut rules = credential_rules();
        for (pattern, replacement) in [
            (r#"([?&][^=\s?&#"'<>]+=)[^\s&#"']+"#, "$1[redacted]"),
            (
                r"(?i)(\b(?:ssh|scp|sftp)\s+(?:-[A-Za-z0-9]+(?:\s+[^\s]+)?\s+)*)[A-Za-z0-9._-]+@[A-Za-z0-9.-]+",
                "$1[redacted ssh destination]",
            ),
            // Long opaque values are conservatively removed even without labels.
            (r"\b[A-Za-z0-9_+/=-]{32,}\b", OPAQUE_REPLACEMENT),
            (
                r#"(?i)(?:[A-Z]:[\\/]+(?:Users|Documents and Settings)[\\/]+|/(?:home|Users)/)[^\r\n"'<>]+"#,
                "[redacted home path]",
            ),
            (r#"/root\b(?:/[^\r\n"'<>]*)?"#, "[redacted home path]"),
        ] {
            rules.push((pattern.into(), replacement));
        }
        let replacements = rules
            .into_iter()
            .map(|(pattern, replacement)| Ok((compile_pattern(&pattern)?, replacement)))
            .collect::<Result<_>>()?;
        Ok(Self {
            sensitive_key: compile_pattern(&format!("(?i)({SENSITIVE_LABEL})"))?,
            sensitive_prefix: compile_pattern(&prefix)?,
            key_begin: compile_pattern(&format!("(?i){PRIVATE_KEY_BEGIN}"))?,
            key_end: compile_pattern(&format!("(?i){PRIVATE_KEY_END}"))?,
            replacements,
            paths: compile_paths(cx, project_roots)?,
            remotes: compile_remotes(remotes)?,
        })
    }
    fn text(&self, text: &str, depth: usize) -> String {
        if depth >= MAX_DEPTH {
            return OMITTED.into();
        }
        // Find complete JSON fragments before applying prose patterns. Decoding
        // first exposes escaped keys/paths and lets sensitive object-valued
        // fields be removed as a whole. String values may themselves encode JSON.
        let mut prefixes = self.sensitive_prefix.find_iter(text).peekable();
        let mut remaining = text;
        let mut decoded = String::new();
        let mut next_fragment: Option<Option<usize>> = None;
        let mut scan = text.len().saturating_mul(SCAN_PER_BYTE);
        let mut labelled_scan = scan;
        loop {
            let offset = text.len() - remaining.len();
            // JSON consumed on the previous iteration owns its internal labels;
            // its decoded value walk has already redacted those fields.
            while prefixes.peek().is_some_and(|prefix| prefix.end() < offset) {
                prefixes.next();
            }
            // Cache the next structured opener so dense credential assignments
            // never re-scan the remaining suffix.
            let fragment = match next_fragment {
                Some(Some(at)) if at >= offset => Some(at),
                Some(None) => None,
                _ => {
                    let found = remaining.find(['{', '[', '"']).map(|at| offset + at);
                    next_fragment = Some(found);
                    found
                }
            };
            let assigned = prefixes
                .peek()
                .filter(|prefix| fragment.is_none_or(|at| prefix.start() <= at))
                .map(|prefix| prefix.end());
            if let Some(start) = assigned {
                prefixes.next();
                // Lex the whole value, not just a JSON fragment in it. A prefix
                // and suffix can belong to the same unquoted credential value.
                let end = assigned_end(text, start, &mut labelled_scan);
                decoded.push_str(&text[offset..start]);
                decoded.push_str("[redacted]");
                remaining = &text[end..];
                continue;
            }
            let Some(start) = fragment else { break };
            decoded.push_str(&text[offset..start]);
            let fragment = &text[start..];
            if let Some(tag_end) = benign_bracket_tag_end(fragment) {
                // Ordinary flat log tags like `[INFO]` or `[2026-11-26T00:00:00Z]`
                // contain no nested structured delimiters or escapes; keep them
                // verbatim in O(tag_len) without withholding the line.
                decoded.push_str(&fragment[..tag_end]);
                remaining = &fragment[tag_end..];
                continue;
            }
            // Never re-scan the suffix quadratically once the budget is spent:
            // one line at a time still withholds every undecodable fragment.
            let line = fragment.split('\n').next().unwrap_or(fragment);
            let region = if scan == 0 { line } else { fragment };
            let mut line_scan = region.len() * 2;
            let budget = if scan == 0 { &mut line_scan } else { &mut scan };
            let end = structured_end(region, budget, Lexing::Json);
            match end.map(|end| (end, serde_json::from_str::<Value>(&fragment[..end]))) {
                Some((end, Ok(mut value))) => {
                    self.value_at(&mut value, depth + 1);
                    decoded.push_str(
                        &serde_json::to_string(&value).unwrap_or_else(|_| OMITTED.into()),
                    );
                    remaining = &fragment[end..];
                }
                // An undecodable fragment is withheld, never copied, so mixed prose
                // and escaped JSON cannot leak past prose patterns.
                _ => {
                    let dump = structured_end(region, budget, Lexing::Dump);
                    let until = self.withheld_end(fragment, end.max(dump), &mut labelled_scan);
                    decoded.push_str(OMITTED);
                    remaining = &fragment[until..];
                }
            }
        }
        decoded.push_str(remaining);
        let mut text = decoded;
        // Exact known paths precede generic patterns so even a space-bearing
        // selected home is completely removed from diagnosis prose.
        for path in &self.paths {
            text = path.replace_all(&text, "[redacted path]").into_owned();
        }
        for remote in &self.remotes {
            text = remote
                .replace_all(&text, "[redacted remote destination]")
                .into_owned();
        }
        for (pattern, replacement) in &self.replacements {
            if *replacement == OPAQUE_REPLACEMENT {
                // Named commit SHAs and digests, UUIDs and typed IDs keep their
                // correlation value; other long opaque tokens stay removed.
                text = pattern
                    .replace_all(&text, |caps: &regex::Captures<'_>| {
                        let token = &caps[0];
                        let before = caps.get(0).map_or("", |m| &text[..m.start()]);
                        if se_types::redact::names_identifier(token, before) {
                            token.to_owned()
                        } else {
                            OPAQUE_REPLACEMENT.to_owned()
                        }
                    })
                    .into_owned();
            } else {
                text = pattern.replace_all(&text, *replacement).into_owned();
            }
        }
        text
    }
    /// Where a withheld undecodable fragment ends. A balanced container that
    /// is not JSON (a Ruby or Perl hash dump) is withheld through its close.
    /// An unclosed one ends at its first line end, so the next lines are
    /// scanned again on their own and one stray quote or brace cannot erase
    /// the rest. A private key begun on that line is withheld through its end
    /// line, and a labelled value there through its own end, on the next line
    /// when the label ends this one; either one that never ends takes the
    /// whole suffix, so no continuation line of a credential is exported.
    fn withheld_end(&self, fragment: &str, end: Option<usize>, scan: &mut usize) -> usize {
        let line = fragment.find('\n').unwrap_or(fragment.len());
        let first = &fragment[..line];
        let mut until = end.unwrap_or(line);
        if let Some(begin) = self.key_begin.find(first) {
            let key = self.key_end.find_at(fragment, begin.end());
            until = until.max(key.map_or(fragment.len(), |key| key.end()));
        }
        // A separator ending the line spans any blank lines into the next one.
        let gap = |ch: char| !(ch.is_whitespace() || matches!(ch, ':' | '='));
        let next = line + fragment[line..].find(gap).unwrap_or(0);
        let end = fragment[next..].find('\n').map(|at| next + at);
        let window = &fragment[..end.unwrap_or(fragment.len())];
        let labels = self.sensitive_prefix.find_iter(window);
        for prefix in labels.take_while(|prefix| prefix.start() < line) {
            until = until.max(assigned_end(fragment, prefix.end(), scan));
        }
        until
    }
    pub(super) fn value(&self, value: &mut Value) {
        self.value_at(value, 0);
    }
    fn value_at(&self, value: &mut Value, depth: usize) {
        if depth >= MAX_DEPTH {
            *value = Value::String(OMITTED.into());
            return;
        }
        match value {
            Value::String(text) => *text = self.text(text, depth),
            Value::Array(values) => values
                .iter_mut()
                .for_each(|value| self.value_at(value, depth + 1)),
            Value::Object(values) => {
                let original = std::mem::take(values);
                for (key, mut value) in original {
                    if self.sensitive_key.is_match(&key) && !value.is_null() {
                        value = Value::String("[redacted]".into());
                    } else if !(key == "name"
                        && value
                            .as_str()
                            .is_some_and(|name| super::logs::log_name(name.as_ref())))
                    {
                        // Validated runtime log filenames are generated metadata,
                        // not opaque credential values; retain their correlation.
                        self.value_at(&mut value, depth + 1);
                    }
                    values.insert(self.text(&key, depth + 1), value);
                }
            }
            _ => (),
        }
    }
}

/// Matches a short flat log tag like `[INFO]` or `[2026-11-26T00:00:00Z]`
/// containing no nested structured delimiters, quotes, escapes, or assignments.
fn benign_bracket_tag_end(text: &str) -> Option<usize> {
    if !text.starts_with('[') {
        return None;
    }
    let limit = text.floor_char_boundary(64);
    for (index, ch) in text[1..limit].char_indices() {
        match ch {
            ']' => return Some(index + 2),
            '[' | '{' | '}' | '"' | '\'' | '\\' | '=' | '\r' | '\n' => return None,
            _ => {}
        }
    }
    None
}

/// What a candidate's quotes mean to [`structured_end`].
#[derive(Clone, Copy, Eq, PartialEq)]
enum Lexing {
    /// JSON: only double quotes.
    Json,
    /// Another language's container, whose strings may be single-quoted.
    Dump,
    /// A labelled value, whose strings may also span any line end.
    Labelled,
}

// A single linear scan isolates each candidate, including quoted scalar strings.
// Do not repeatedly parse overlapping suffixes of malformed text. The JSON
// parser validates delimiter types and has its own finite parsing depth bound.
// An unlabelled quote still open where the first line ends was stray: the
// candidate ends there rather than pair with an unrelated quote lines later.
fn structured_end(text: &str, scan: &mut usize, lexing: Lexing) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote = None;
    let mut first_line = lexing != Lexing::Labelled;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        *scan = scan.checked_sub(1)?;
        if ch == '\n' && std::mem::take(&mut first_line) && quote.is_some() {
            return None;
        }
        if quote.is_some() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if quote == Some(ch) {
                quote = None;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            continue;
        }
        match ch {
            '"' => quote = Some(ch),
            '\'' if lexing != Lexing::Json && !in_word(&text[..index]) => quote = Some(ch),
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => (),
        }
    }
    None
}

// Where the assigned value at `start` ends: at top-level whitespace or a prose
// separator, never one inside a balanced container or quotes. An unclosed
// segment consumes the whole suffix rather than publish a credential's tail.
fn assigned_end(text: &str, start: usize, scan: &mut usize) -> usize {
    if let Some(end) = block_scalar_end(text, start) {
        return end;
    }
    let mut at = start;
    loop {
        let from = at;
        while let Some(ch) = text[at..].chars().next() {
            if ch.is_whitespace() || matches!(ch, ',' | ';' | ']' | '}') {
                break;
            }
            at += match ch {
                '"' | '\'' if at > from && literal_quote(text, start, at) => 1,
                '{' | '[' | '"' | '\'' => {
                    match structured_end(&text[at..], scan, Lexing::Labelled) {
                        Some(end) => end,
                        None => return text.len(),
                    }
                }
                _ => ch.len_utf8(),
            };
        }
        // A bare scheme such as `Bearer` is not the credential: that follows it.
        let word = &text[from..at];
        if !AUTH_SCHEMES.iter().any(|s| word.eq_ignore_ascii_case(s)) {
            return at;
        }
        at = text.len() - text[at..].trim_start().len();
    }
}

// Whether `'` after `before` is inside a word (not a string prefix or `-H`).
fn in_word(before: &str) -> bool {
    let head = before.trim_end_matches(char::is_alphanumeric);
    let prefixes = ["", "b", "f", "r", "u", "br", "rb", "fr", "rf"];
    let flag = head.ends_with('-') && !head[..head.len() - 1].ends_with(char::is_alphanumeric);
    !flag
        && !prefixes
            .iter()
            .any(|p| before[head.len()..].eq_ignore_ascii_case(p))
}

// Quote at `at` opens no string: word apostrophe or closing `-H 'Token: x'`.
fn literal_quote(text: &str, start: usize, at: usize) -> bool {
    let (quote, rest) = text[at..].split_at(1);
    if rest.starts_with(char::is_alphanumeric) {
        let line = rest.split('\n').next().unwrap_or(rest);
        return quote == "'" && in_word(&text[..at]) && !line.contains(quote);
    }
    let ends =
        rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || ",;)]}".contains(c));
    ends && text[..start]
        .rfind(['\n', '"', '\''])
        .filter(|&o| quote != "'" || !in_word(&text[..o]))
        .and_then(|o| text[o..].strip_prefix(quote))
        .is_some_and(|s| s.starts_with(char::is_alphanumeric))
}

// Where a YAML block scalar (`password: |`) ends: after its first text line and
// every later one blank or indented past the line its value starts on.
fn block_scalar_end(text: &str, start: usize) -> Option<usize> {
    let header = text[start..].split('\n').next()?;
    let marker = header
        .split('#')
        .next()?
        .trim_end()
        .strip_prefix(['|', '>'])?;
    if !marker.chars().all(|ch| matches!(ch, '+' | '-' | '0'..='9')) {
        return None;
    }
    let indent = |line: &str| line.len() - line.trim_start().len();
    let key = text[..start].rfind('\n').map_or(0, |at| at + 1);
    let key = indent(&text[key..start]);
    let mut end = start + header.len();
    let mut begun = false;
    for line in text[end..].split_inclusive('\n') {
        let blank = line.trim().is_empty();
        if begun && !blank && indent(line) <= key {
            break;
        }
        begun |= !blank;
        end += line.len();
    }
    Some(start + text[start..end].trim_end().len())
}

fn compile_pattern(pattern: &str) -> Result<Regex> {
    Regex::new(pattern).map_err(|_| {
        scope::unreadable(
            "diagnostic redaction",
            "built-in redaction pattern is invalid; no export was written",
        )
    })
}

fn compile_paths(cx: &Bootstrap, project_roots: &[String]) -> Result<Vec<Regex>> {
    let mut roots = vec![cx.home.clone(), cx.cwd.clone()];
    roots.extend(project_roots.iter().map(Into::into));
    for key in ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
        if let Some(value) = std::env::var_os(key).filter(|value| !value.is_empty()) {
            roots.push(value.into());
        }
    }
    let mut roots: Vec<String> = roots
        .into_iter()
        // Compare only the displayed diagnostic text, never a native path.
        // This also removes replacement-character renderings of non-UTF-8 homes.
        .map(|path| path.to_string_lossy().into_owned())
        .filter(|path| path.len() > 1)
        .collect();
    roots.sort_by_key(|path| std::cmp::Reverse(path.len()));
    roots.dedup();
    let mut paths = Vec::new();
    for root in roots {
        for variant in [
            root.clone(),
            root.replace('\\', "/"),
            root.replace('\\', "\\\\"),
        ] {
            paths.push(compile_pattern(&format!(
                r#"(?i){}(?:[\\/]+[^\r\n"'<>]*)?"#,
                regex::escape(&variant)
            ))?);
        }
    }
    Ok(paths)
}

fn compile_remotes(remotes: &[String]) -> Result<Vec<Regex>> {
    let mut remote_values = Vec::new();
    for remote in remotes {
        if !remote.is_empty() {
            remote_values.push(remote.clone());
            if let Some((_, host)) = remote.split_once('@')
                && !host.is_empty()
                && !matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
            {
                remote_values.push(host.to_owned());
            }
        }
    }
    remote_values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    remote_values.dedup();
    remote_values
        .iter()
        .map(|remote| compile_pattern(&format!("(?i){}", regex::escape(remote))))
        .collect()
}
