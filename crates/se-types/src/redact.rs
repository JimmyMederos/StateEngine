//! Credential-shaped text removal shared by every copy of untrusted text that
//! StateEngine exports or keeps. It removes labelled values and known token
//! shapes only; arbitrary text can never be certified secret-free.
use crate::{Result, SeError};
use regex::Regex;
use std::{borrow::Cow, sync::OnceLock};

/// Field, assignment and flag names whose values are credentials.
pub const SENSITIVE_LABEL: &str = r"token|secret|password|passwd|passphrase|credential|api[ _-]?key|access[ _-]?key|private[ _-]?key|authorization|cookie";

/// Private key armor lines; a key's body runs from its begin line to its end line.
pub const PRIVATE_KEY_BEGIN: &str = r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE|SECRET) KEY(?: BLOCK)?-----";
pub const PRIVATE_KEY_END: &str = r"-----END [A-Z0-9 ]*(?:PRIVATE|SECRET) KEY(?: BLOCK)?-----";

// Line text that names the hex value after it as a commit or content digest:
// `commit <sha>`, `sha256:<hex>`, `"head": "<sha>"`.
const DIGEST_CONTEXT: &str = r#"(?i)\b(?:commit|sha|sha1|sha256|digest|head|revision|rev|oid|tree|parent)\b["']?\s*[:=]?\s*["']?$"#;
// A digest context is far shorter, so the text scanned before a token stays constant.
const DIGEST_LOOKBEHIND: usize = 64;

/// The shared rules in the order they apply: a pattern and its replacement.
pub fn credential_rules() -> Vec<(String, &'static str)> {
    let label = SENSITIVE_LABEL;
    vec![
        (
            format!(r"(?is){PRIVATE_KEY_BEGIN}.*?(?:{PRIVATE_KEY_END}|\z)"),
            "[redacted private key]",
        ),
        (
            r#"(?im)(\b(?:authorization|(?:set-)?cookie)["']?\s*:\s*)[^\r\n]+"#.into(),
            "$1[redacted authorization]",
        ),
        (
            r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+".into(),
            "[redacted authorization]",
        ),
        (
            r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/@]+@".into(),
            "[redacted URL credentials]@",
        ),
        (
            format!(
                r#"(?is)(["']?[a-z0-9_-]*(?:{label})[a-z0-9_-]*["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;\]}}]+)"#
            ),
            "$1[redacted]",
        ),
        (
            format!(
                r#"(?i)(--[a-z0-9_-]*(?:{label})[a-z0-9_-]*\s+)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s]+)"#
            ),
            "$1[redacted]",
        ),
        (
            r"\b(?:sk-[A-Za-z0-9_-]+|gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|AKIA[A-Z0-9]{16})\b".into(),
            "[redacted token]",
        ),
    ]
}

/// `text` with every shared credential rule applied; borrowed when unchanged.
pub fn redact_credentials(text: &str) -> Result<Cow<'_, str>> {
    redact(text, false)
}

/// Preserve a provider's explicit credential placeholder while applying every
/// redaction rule to actual values elsewhere in a captured command.
pub fn redact_command_credentials(text: &str) -> Result<Cow<'_, str>> {
    redact(text, true)
}

fn redact(text: &str, preserve_placeholder: bool) -> Result<Cow<'_, str>> {
    static RULES: OnceLock<Option<Vec<(Regex, &'static str)>>> = OnceLock::new();
    let rules = RULES
        .get_or_init(|| {
            credential_rules()
                .into_iter()
                .map(|(pattern, replacement)| Regex::new(&pattern).ok().map(|r| (r, replacement)))
                .collect()
        })
        .as_ref()
        .ok_or_else(|| SeError::invalid("credential redaction", "valid built-in patterns"))?;
    let mut text = Cow::Borrowed(text);
    for (pattern, replacement) in rules {
        let changed = if preserve_placeholder && text.contains("[REDACTED_SECRET]") {
            pattern.replace_all(&text, |captures: &regex::Captures<'_>| {
                let mut out = String::new();
                if let Some(matched) = captures.get(0)
                    && let Some(prefix) = captures.get(1)
                    && let Some(value) = matched.as_str().strip_prefix(prefix.as_str())
                    && is_placeholder(value, text.get(matched.end()..).unwrap_or_default())
                {
                    out.push_str(matched.as_str());
                } else {
                    captures.expand(replacement, &mut out);
                }
                out
            })
        } else {
            pattern.replace_all(&text, *replacement)
        };
        if let Cow::Owned(changed) = changed {
            text = Cow::Owned(changed);
        }
    }
    Ok(text)
}

fn is_placeholder(value: &str, tail: &str) -> bool {
    matches!(value, "[REDACTED_SECRET]" | "'[REDACTED_SECRET]'" | "\"[REDACTED_SECRET]\"")
        // The unquoted assignment pattern stops at the closing bracket.
        || value == "[REDACTED_SECRET"
            && tail.strip_prefix(']').is_some_and(|rest| {
                rest.chars().next().is_none_or(|ch| ch.is_whitespace() || matches!(ch, ',' | ';' | '}'))
            })
}

/// Whether a long opaque `token`, after the text `before` it, keeps its value
/// as a known identifier shape: a 40- or 64-char hex commit SHA or digest its
/// line names as one (an unnamed one may be a bearer or capability secret), a
/// hyphenated UUID, or a StateEngine typed ID (`<prefix>_<uuid>`). Anything
/// else, or any doubt, is no identifier.
pub fn names_identifier(token: &str, before: &str) -> bool {
    static DIGEST: OnceLock<Option<Regex>> = OnceLock::new();
    let bytes = token.as_bytes();
    if matches!(bytes.len(), 40 | 64) && bytes.iter().all(u8::is_ascii_hexdigit) {
        let mut start = before.len().saturating_sub(DIGEST_LOOKBEHIND);
        while !before.is_char_boundary(start) {
            start += 1;
        }
        let tail = before.get(start..).unwrap_or_default();
        let line = tail.rsplit(['\n', '\r']).next().unwrap_or(tail);
        let digest = DIGEST.get_or_init(|| Regex::new(DIGEST_CONTEXT).ok());
        return digest.as_ref().is_some_and(|digest| digest.is_match(line));
    }
    // Only the hyphenated 36-character form; the parser alone also accepts others.
    let is_uuid = |bytes: &[u8]| bytes.len() == 36 && uuid::Uuid::try_parse_ascii(bytes).is_ok();
    is_uuid(bytes)
        || token.split_once('_').is_some_and(|(prefix, rest)| {
            (2..=6).contains(&prefix.len())
                && prefix.bytes().all(|byte| byte.is_ascii_lowercase())
                && is_uuid(rest.as_bytes())
        })
}

#[cfg(test)]
mod tests {
    use super::{names_identifier, redact_credentials};

    #[test]
    fn labelled_values_and_token_shapes_go_while_ordinary_text_stays() -> crate::Result<()> {
        let text = "run deploy --token synthetic-flag-value\napi_key=\"synthetic quoted\"\n\
                    Authorization: Bearer synthetic-bearer\nghp_syntheticFakeTokenNotReal0000\n\
                    commit 0123456789abcdef0123456789abcdef01234567 in crates/se/src/main.rs";
        let redacted = redact_credentials(text)?;
        for secret in [
            "synthetic-flag-value",
            "synthetic quoted",
            "synthetic-bearer",
            "ghp_",
        ] {
            assert!(!redacted.contains(secret), "{secret} survived: {redacted}");
        }
        assert!(redacted.contains("0123456789abcdef0123456789abcdef01234567"));
        assert!(redacted.contains("crates/se/src/main.rs"));
        assert!(matches!(
            redact_credentials("plain words")?,
            std::borrow::Cow::Borrowed(_)
        ));
        Ok(())
    }

    #[test]
    fn only_named_digests_and_typed_ids_are_identifiers() {
        let sha = "ab".repeat(20);
        let far = format!("commit {}", "x".repeat(80));
        assert!(names_identifier(&sha, "commit "));
        // The lookbehind starts inside a two-byte character and still reads the line.
        let wide = format!("{}  sha256:", "\u{e9}".repeat(40));
        assert!(names_identifier(&sha, &wide));
        assert!(!names_identifier(&sha, "capability "));
        assert!(!names_identifier(&sha, &far));
        assert!(names_identifier(
            "ag_00000000-0000-7000-8000-000000000001",
            ""
        ));
        assert!(!names_identifier("x".repeat(40).as_str(), "commit "));
    }
}
