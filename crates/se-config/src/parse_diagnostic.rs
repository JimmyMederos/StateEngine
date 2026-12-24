//! Structured, value-safe parse diagnostics for user `config.toml` files.
use se_types::{Detail, SeError, details};

/// Format a TOML deserialization error with file location, detected key/section,
/// sanitized structural reason, and a concrete example for common sections.
pub fn format_config_parse_error(
    path_display: &str,
    text: &str,
    byte_offset: Option<usize>,
    raw_message: &str,
) -> SeError {
    let line = byte_offset.map(|offset| {
        1 + text.as_bytes()[..offset.min(text.len())]
            .iter()
            .filter(|byte| **byte == b'\n')
            .count()
    });
    let location = match line {
        Some(line) => format!("{path_display} line {line}"),
        None => path_display.to_owned(),
    };
    if let Some(field) = raw_message
        .strip_prefix("unknown field `")
        .and_then(|message| message.split_once('`').map(|(field, _)| field))
    {
        return SeError::new(Detail::InputUnknownField(details::InputUnknownField {
            op: format!("config.toml ({location})"),
            field: field.into(),
            next_step: "Remove the unknown key from the selected user config file".into(),
        }));
    }
    let key_path = line.and_then(|ln| key_path_at_line(text, ln));
    let sanitized = sanitize_message(raw_message);
    let reason = match &key_path {
        Some(key) if !sanitized.is_empty() => format!("invalid `{key}`: {sanitized}"),
        Some(key) => format!("invalid value for `{key}` in config.toml"),
        None if !sanitized.is_empty() => sanitized,
        None => "invalid TOML or a configuration value with an unsupported type or value".into(),
    };
    let next_step = match key_path.as_deref() {
        Some("delegation.allow" | "delegation.remote_allow") => {
            "Fix [delegation] allowlist in config.toml. Example: allow = [\"claude\", \"antigravity\"] or allow = [{ provider = \"acp\", harness = \"opencode\", profile = \"default\" }]."
                .into()
        }
        Some(key) if key.starts_with("delegation.") => {
            format!(
                "Fix `{key}` in config.toml. Example: [delegation] allow = [\"claude\", \"antigravity\"] or allow = [{{ provider = \"acp\", profile = \"protocol\" }}]."
            )
        }
        Some(key) => format!(
            "Fix `{key}` in the selected config.toml; version must be 1 and keys must match the supported schema."
        ),
        None => {
            "Correct the selected config.toml; version must be 1 and keys must be supported.".into()
        }
    };
    SeError::new(Detail::ConfigurationInvalid(
        details::ConfigurationInvalid {
            subject: location,
            reason,
            next_step,
        },
    ))
}

fn key_path_at_line(text: &str, target_line: usize) -> Option<String> {
    let mut section: Option<String> = None;
    let mut key: Option<String> = None;
    for (idx, raw) in text.lines().enumerate() {
        let ln = idx + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if ln == target_line {
                break;
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("[[")
            && let Some((name, _)) = rest.split_once("]]")
        {
            section = Some(name.trim().to_owned());
            key = None;
        } else if let Some(rest) = trimmed.strip_prefix('[')
            && let Some((name, _)) = rest.split_once(']')
        {
            section = Some(name.trim().to_owned());
            key = None;
        } else if let Some((lhs, _)) = trimmed.split_once('=') {
            let lhs = lhs.trim();
            if !lhs.is_empty()
                && lhs.len() <= 64
                && lhs
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-. ".contains(&b))
            {
                key = Some(lhs.to_owned());
            }
        }
        if ln == target_line {
            break;
        }
    }
    match (section, key) {
        (Some(sec), Some(k)) if !sec.is_empty() => Some(format!("{sec}.{k}")),
        (None, Some(k)) => Some(k),
        (Some(sec), None) if !sec.is_empty() => Some(sec),
        _ => None,
    }
}

/// Retain structural schema diagnostics while redacting quoted string literals
/// that could echo arbitrary user-authored config values.
fn sanitize_message(raw: &str) -> String {
    let first = raw.lines().next().unwrap_or("").trim();
    if let Some((_, expected)) = first.split_once(", expected ") {
        let prefix = first
            .split_once(':')
            .map(|(head, _)| head.trim())
            .unwrap_or("invalid value");
        return format!("{prefix}, expected {expected}");
    }
    if first.starts_with("missing field `")
        || first.starts_with("duplicate key `")
        || first.starts_with("invalid TOML")
    {
        return first.to_owned();
    }
    if let Some((head, _)) = first.split_once('`')
        && !head.trim().is_empty()
    {
        return head.trim().to_owned();
    }
    "invalid TOML or a configuration value with an unsupported type or value".into()
}
