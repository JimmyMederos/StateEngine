//! Sanitized plain-English classification for provider and harness failures.
//! Raw provider text is inspected only to choose a fixed category; untrusted
//! text, tokens, and paths are never copied into public diagnostics.
use serde_json::Value;

const MAX_SCAN_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FailureCategory {
    UsageLimit,
    Authentication,
    ContextWindow,
    ModelUnavailable,
    MissingBinary,
    ServiceUnavailable,
    ProtocolError,
    #[default]
    General,
}

impl FailureCategory {
    /// Fixed plain-English summary for RPC/protocol failure messages.
    pub fn summary(self) -> &'static str {
        match self {
            Self::UsageLimit => "usage, quota, or rate limit reached",
            Self::Authentication => "authentication or sign-in required",
            Self::ContextWindow => "model context window exceeded",
            Self::ModelUnavailable => "selected model is unavailable or unsupported",
            Self::MissingBinary => "provider or harness executable was not found",
            Self::ServiceUnavailable => "provider service is unavailable or unreachable",
            Self::ProtocolError => "protocol handshake or request error",
            Self::General => "provider reported an error",
        }
    }

    /// Public activity category label used by runtime status views.
    pub fn activity_label(self) -> &'static str {
        match self {
            Self::UsageLimit => "usage-limit",
            Self::Authentication => "authentication-required",
            Self::ContextWindow => "context-limit",
            Self::ServiceUnavailable => "service-unavailable",
            _ => "failed",
        }
    }

    /// Plain-English recovery step tailored to this failure category and provider.
    pub fn next_step(self, provider: &str) -> String {
        let (status, login) = match provider {
            "Claude" => ("claude auth status", "claude auth login"),
            "Codex" => ("codex login status", "codex login"),
            _ => ("se doctor", "the harness CLI sign-in command"),
        };
        match self {
            Self::UsageLimit => {
                "Wait for your provider usage or rate limit to reset, check your plan or billing status with the provider, or switch this agent to another model or provider. Read this agent's saved history before retrying.".into()
            }
            Self::Authentication => {
                if matches!(provider, "Claude" | "Codex") {
                    format!(
                        "Complete or renew sign-in with `{login}` in your own terminal, or verify the provider API key if you use one. A cached `{status}` result does not prove the provider will accept that credential. Read this agent's saved history before retrying uncertain input."
                    )
                } else {
                    "Sign in to the harness CLI in your own terminal or verify its configured API key environment variable in config.toml, then retry. Read this agent's saved history before retrying uncertain input.".into()
                }
            }
            Self::ContextWindow => {
                "Export a handoff with `se handoff export` and start a fresh session, or switch this agent to a model with a larger context window.".into()
            }
            Self::ModelUnavailable => {
                "Check this agent's configured model with `se config list`, update or clear it with `se config set`, and retry.".into()
            }
            Self::MissingBinary => {
                "Run `se doctor` to verify the provider or harness executable is installed on PATH or configured in config.toml, then retry.".into()
            }
            Self::ServiceUnavailable => {
                "Check your network connection and provider service status, then retry once the service is reachable. Read this agent's saved history before retrying uncertain input.".into()
            }
            Self::ProtocolError => {
                "Run `se doctor` to verify the harness CLI version and configuration in config.toml, then retry. Read this agent's saved history before retrying uncertain input.".into()
            }
            Self::General => {
                if matches!(provider, "Claude" | "Codex") {
                    format!(
                        "Run `se doctor` to check provider health and read this agent's saved history before retrying. If sign-in may have expired, check `{status}`; otherwise check the configured model name (`se config list`), provider service status, or usage limits."
                    )
                } else {
                    "Run `se doctor` to verify harness setup, and check harness sign-in, usage limits, or model availability in your own terminal before retrying.".into()
                }
            }
        }
    }
}

/// Classify private stderr bytes into a blocking provider condition only.
pub fn classify_live_stderr(bytes: &[u8]) -> Option<FailureCategory> {
    if bytes.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    let category = classify_text(&text)?;
    matches!(
        category,
        FailureCategory::UsageLimit
            | FailureCategory::Authentication
            | FailureCategory::ContextWindow
            | FailureCategory::ModelUnavailable
            | FailureCategory::ServiceUnavailable
    )
    .then_some(category)
}

pub fn classify_http_status(status: u64) -> Option<FailureCategory> {
    match status {
        401 | 403 => Some(FailureCategory::Authentication),
        402 | 429 => Some(FailureCategory::UsageLimit),
        500 | 502 | 503 | 504 | 529 => Some(FailureCategory::ServiceUnavailable),
        _ => None,
    }
}

const TEXT_RULES: &[(FailureCategory, &[&str])] = &[
    (
        FailureCategory::UsageLimit,
        &[
            "usage limit",
            "usage_limit",
            "usagelimit",
            "rate limit",
            "rate_limit",
            "ratelimit",
            "too many requests",
            "insufficient_quota",
            "quota exceeded",
            "quota",
            "credit balance",
            "billing",
            "plan limit",
            "spend limit",
            "limit exceeded",
            "hit your limit",
            "exceeded your current",
            "out of usage",
            "resource_exhausted",
            "resource exhausted",
        ],
    ),
    (
        FailureCategory::Authentication,
        &[
            "unauthorized",
            "unauthenticated",
            "authentication",
            "not logged in",
            "logged out",
            "login required",
            "sign in",
            "sign-in",
            "invalid api key",
            "invalid_api_key",
            "missing api key",
            "no api key for provider route",
            "expired token",
            "token expired",
            "invalid token",
            "invalid credentials",
            "access denied",
        ],
    ),
    (
        FailureCategory::ContextWindow,
        &[
            "context window",
            "context_window",
            "context length",
            "context_length",
            "too many tokens",
            "maximum context",
            "prompt is too long",
        ],
    ),
    (
        FailureCategory::ModelUnavailable,
        &[
            "model not found",
            "model_not_found",
            "unknown model",
            "invalid model",
            "unsupported model",
            "no such model",
            "model is not available",
            "issue with the selected model",
        ],
    ),
    (
        FailureCategory::MissingBinary,
        &[
            "executable file not found",
            "command not found",
            "no such file or directory",
            "cannot find the file",
            "enoent",
        ],
    ),
    (
        FailureCategory::ServiceUnavailable,
        &[
            "service unavailable",
            "overloaded",
            "connection refused",
            "connection reset",
            "connection closed",
            "bad gateway",
            "gateway timeout",
            "timed out",
            "timeout",
            "network error",
            "temporarily unavailable",
        ],
    ),
];

pub fn classify_text(text: &str) -> Option<FailureCategory> {
    if text.is_empty() {
        return None;
    }
    let mut end = text.len().min(MAX_SCAN_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let lower = text[..end].to_ascii_lowercase();
    if let Some(category) = TEXT_RULES.iter().find_map(|(category, needles)| {
        needles
            .iter()
            .any(|needle| lower.contains(needle))
            .then_some(*category)
    }) {
        return Some(category);
    }
    if lower.contains("model")
        && [
            "not_found_error",
            "does not exist or you do not have access",
            "may not exist or you may not have access",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return Some(FailureCategory::ModelUnavailable);
    }
    None
}

fn classify_error_info_key(key: &str) -> Option<FailureCategory> {
    let lower = key.to_ascii_lowercase();
    if lower.contains("usagelimit")
        || lower.contains("ratelimit")
        || lower.contains("quota")
        || lower.contains("resourceexhausted")
        || lower.contains("resource_exhausted")
    {
        return Some(FailureCategory::UsageLimit);
    }
    if lower.contains("unauthorized") || lower.contains("auth") {
        return Some(FailureCategory::Authentication);
    }
    if lower.contains("contextwindow") || lower.contains("contextlength") {
        return Some(FailureCategory::ContextWindow);
    }
    if lower.contains("model") {
        return Some(FailureCategory::ModelUnavailable);
    }
    if lower.contains("unavailable")
        || lower.contains("overloaded")
        || lower.contains("connectionfailed")
        || lower.contains("disconnected")
    {
        return Some(FailureCategory::ServiceUnavailable);
    }
    None
}

/// Classify a Codex turn/notification `error` JSON object without copying raw text.
pub fn classify_codex_error(error: &Value) -> FailureCategory {
    if let Some(info) = error.get("codexErrorInfo") {
        if let Some(kind) = info.as_str()
            && let Some(cat) = classify_error_info_key(kind).or_else(|| classify_text(kind))
        {
            return cat;
        }
        if let Some(map) = info.as_object() {
            for (kind, nested) in map {
                if let Some(status) = nested
                    .get("httpStatusCode")
                    .or_else(|| nested.get("status"))
                    .and_then(Value::as_u64)
                    && let Some(cat) = classify_http_status(status)
                {
                    return cat;
                }
                if let Some(cat) = classify_error_info_key(kind) {
                    return cat;
                }
            }
        }
    }
    if let Some(status) = error
        .get("httpStatusCode")
        .or_else(|| error.get("status"))
        .and_then(Value::as_u64)
        && let Some(cat) = classify_http_status(status)
    {
        return cat;
    }
    for field in ["message", "additionalDetails", "code", "type"] {
        if let Some(text) = error.get(field).and_then(Value::as_str)
            && let Some(cat) = classify_text(text)
        {
            return cat;
        }
    }
    FailureCategory::General
}

/// Classify a Claude `result` frame with `is_error == true` without copying raw text.
pub fn classify_claude_result(frame: &Value) -> FailureCategory {
    for field in ["error", "subtype", "result"] {
        if let Some(text) = frame.get(field).and_then(Value::as_str)
            && let Some(cat) = classify_text(text)
        {
            return cat;
        }
    }
    if let Some(errors) = frame.get("errors").and_then(Value::as_array) {
        for item in errors {
            if let Some(text) = item.as_str()
                && let Some(cat) = classify_text(text)
            {
                return cat;
            }
        }
    }
    FailureCategory::General
}

/// Classify a JSON-RPC error (`code`, optional `message`, optional `data`) without copying raw text.
pub fn classify_rpc_error(
    code: i64,
    message: Option<&str>,
    data: Option<&Value>,
) -> FailureCategory {
    if let Some(text) = message
        && let Some(cat) = classify_text(text)
    {
        return cat;
    }
    if let Some(data) = data {
        if let Some(text) = data.as_str()
            && let Some(cat) = classify_text(text)
        {
            return cat;
        }
        for map in [
            data.as_object(),
            data.get("error").and_then(Value::as_object),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(status) = map
                .get("httpStatusCode")
                .or_else(|| map.get("status"))
                .or_else(|| map.get("statusCode"))
                .and_then(Value::as_u64)
                && let Some(cat) = classify_http_status(status)
            {
                return cat;
            }
            for field in ["message", "reason", "details", "error", "code", "type"] {
                if let Some(text) = map.get(field).and_then(Value::as_str)
                    && let Some(cat) = classify_text(text)
                {
                    return cat;
                }
            }
        }
    }
    match code {
        429 | -32029 => FailureCategory::UsageLimit,
        503 | 529 => FailureCategory::ServiceUnavailable,
        -32700 | -32600 | -32601 | -32602 => FailureCategory::ProtocolError,
        _ => FailureCategory::General,
    }
}

/// Classify a `SeError` produced inside StateEngine when recording binding failure state.
/// Checks typed error details first so internal paths or timeouts are never
/// misclassified as provider billing, auth, or missing-binary failures.
pub fn classify_se_error(error: &se_types::SeError) -> FailureCategory {
    match error.body.detail() {
        se_types::Detail::ProviderCliNotFound(_) => FailureCategory::MissingBinary,
        se_types::Detail::LaunchFailed(detail) => {
            classify_text(&detail.reason).unwrap_or(FailureCategory::General)
        }
        se_types::Detail::ProviderIncompatible(detail) => {
            classify_text(&detail.reason).unwrap_or(FailureCategory::ProtocolError)
        }
        se_types::Detail::SourceUnreadable(detail) => {
            classify_text(&detail.reason).unwrap_or(FailureCategory::General)
        }
        _ => FailureCategory::General,
    }
}

/// Classify a retained `ErrorBody` (e.g. an ACP protocol failure) into its
/// fixed category so status can report `usage-limit` / `authentication-required`
/// / `context-limit` instead of a generic failure.
pub fn classify_error_body(body: &se_types::ErrorBody) -> FailureCategory {
    match body.detail() {
        se_types::Detail::ProviderCliNotFound(_) => FailureCategory::MissingBinary,
        se_types::Detail::LaunchFailed(detail) => {
            classify_text(&detail.reason).unwrap_or(FailureCategory::General)
        }
        se_types::Detail::ProviderIncompatible(detail) => {
            classify_text(&detail.reason).unwrap_or(FailureCategory::ProtocolError)
        }
        se_types::Detail::SourceUnreadable(detail) => {
            classify_text(&detail.reason).unwrap_or(FailureCategory::General)
        }
        _ => classify_text(&body.message()).unwrap_or(FailureCategory::General),
    }
}
