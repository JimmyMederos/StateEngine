//! Secret redaction, terminal sanitization, and UTF-8-safe truncation for
//! approval prompts, tool summaries, and refusal / approval history records.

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
    upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("API_KEY")
        || upper.contains("API-KEY")
        || upper.contains("APIKEY")
        || upper.ends_with("_KEY")
        || upper == "KEY"
        || upper.contains("AUTH")
        || upper.contains("COOKIE")
        || upper.contains("CREDENTIAL")
        || upper == "--USER"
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

fn is_secret_flag(word: &str) -> bool {
    let clean = strip_token_punctuation(word);
    matches!(
        clean.to_ascii_lowercase().as_str(),
        "bearer" | "basic" | "--password" | "--token" | "--api-key" | "--secret" | "--user" | "-u"
    )
}

fn redact_colon_assignment(word: &str) -> Option<(String, bool)> {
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
        if !is_sensitive_key(key_part) {
            continue;
        }
        if rhs.is_empty() {
            return Some((word.to_owned(), true));
        }
        return Some((format!("{lhs}:[REDACTED]"), is_secret_flag(rhs)));
    }
    None
}

fn redact_inline_secrets(text: &str) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut out = Vec::with_capacity(words.len());
    let mut redact_next = false;
    let mut i = 0;
    while i < words.len() {
        let word = words[i];
        if redact_next {
            if is_secret_flag(word) {
                out.push(word.to_owned());
                i += 1;
                continue;
            }
            out.push("[REDACTED]".to_owned());
            redact_next = false;
            i += 1;
            continue;
        }
        if is_secret_flag(word) {
            out.push(word.to_owned());
            redact_next = true;
            i += 1;
            continue;
        }
        if let Some(scrubbed) = redact_url_userinfo(word) {
            out.push(scrubbed);
            i += 1;
            continue;
        }
        // Spaced assignment: `api_key = "sk-..."` or `token := "secret"`.
        if i + 2 < words.len() && matches!(words[i + 1], "=" | ":=" | ":") && is_sensitive_key(word)
        {
            out.push(word.to_owned());
            out.push(words[i + 1].to_owned());
            out.push("[REDACTED]".to_owned());
            redact_next = is_secret_flag(words[i + 2]);
            i += 3;
            continue;
        }
        if let Some((key, rhs)) = word.split_once('=')
            && is_sensitive_key(key)
        {
            out.push(format!("{key}=[REDACTED]"));
            if rhs.is_empty() || is_secret_flag(rhs) {
                redact_next = true;
            }
            i += 1;
            continue;
        }
        if let Some((replaced, next)) = redact_colon_assignment(word) {
            out.push(replaced);
            redact_next = next;
            i += 1;
            continue;
        }
        out.push(word.to_owned());
        i += 1;
    }
    out.join(" ")
}
