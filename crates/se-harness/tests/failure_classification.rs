//! Focused tests for plain-English provider/harness failure classification and redaction.
use se_harness::harness::failure_class::{
    FailureCategory, classify_claude_result, classify_codex_error, classify_live_stderr,
    classify_rpc_error,
};
use serde_json::json;

#[test]
fn codex_usage_limit_is_classified_without_suggesting_login() {
    for payload in [
        json!({"codexErrorInfo": "usageLimitExceeded", "message": "You've hit your usage limit"}),
        json!({"codexErrorInfo": {"httpConnectionFailed": {"httpStatusCode": 429}}}),
        json!({"message": "Rate limit exceeded for account sk-secret-12345"}),
    ] {
        let category = classify_codex_error(&payload);
        assert_eq!(category, FailureCategory::UsageLimit);
        let step = category.next_step("Codex");
        assert!(!step.contains("codex login status"), "{step}");
        assert!(!step.contains("sk-secret-12345"), "{step}");
    }
}

#[test]
fn codex_authentication_is_classified_distinctly() {
    for payload in [
        json!({"codexErrorInfo": {"httpConnectionFailed": {"httpStatusCode": 401}}}),
        json!({"codexErrorInfo": "unauthorized"}),
        json!({"message": "Unauthorized: token expired for /home/alice/.codex/auth.json"}),
    ] {
        let category = classify_codex_error(&payload);
        assert_eq!(category, FailureCategory::Authentication);
        let step = category.next_step("Codex");
        assert!(step.contains("codex login"), "{step}");
        assert!(!step.contains("/home/alice"), "{step}");
    }
}

#[test]
fn claude_error_results_classify_quota_and_auth() {
    let quota =
        json!({"type": "result", "is_error": true, "result": "You've hit your limit for today"});
    assert_eq!(classify_claude_result(&quota), FailureCategory::UsageLimit);
    let auth =
        json!({"type": "result", "is_error": true, "errors": ["Invalid API key sk-ant-secret"]});
    assert_eq!(
        classify_claude_result(&auth),
        FailureCategory::Authentication
    );
}

#[test]
fn acp_rpc_errors_classify_quota_auth_and_protocol_without_echoing_secrets() {
    let secret = "Bearer sk-live-secret-999 /Users/bob/.secret";
    let cat = classify_rpc_error(
        -32000,
        Some(&format!("Quota exceeded while using {secret}")),
        None,
    );
    assert_eq!(cat, FailureCategory::UsageLimit);
    assert!(!cat.summary().contains("sk-live"));
    assert!(!cat.next_step("ACP").contains("sk-live"));

    let auth = classify_rpc_error(
        -32000,
        Some("Internal error"),
        Some(&json!({"httpStatusCode": 401, "details": secret})),
    );
    assert_eq!(auth, FailureCategory::Authentication);
    assert_eq!(
        classify_rpc_error(-32000, Some("unclassified server error"), None),
        FailureCategory::General
    );
    assert_eq!(
        classify_rpc_error(-32601, Some("Method not found"), None),
        FailureCategory::ProtocolError
    );
}

#[cfg(feature = "listener")]
#[test]
fn progress_view_surfaces_plain_english_usage_limit_and_calm_active_text() {
    use se_harness::harness::progress::Progress;
    let mut progress = Progress::default();
    progress.offered();
    let active = progress.view("Codex");
    assert_eq!(active.activity, "awaiting-provider");
    assert!(!active.detail.contains("Native process liveness"));

    progress.terminal_with("failed", FailureCategory::UsageLimit);
    let failed = progress.view("Codex");
    assert_eq!(failed.activity, "usage-limit");
    assert!(!failed.detail.contains("withheld"));
    assert!(failed.detail.contains("usage, quota, or rate limit"));
    let step = failed.next_step.unwrap_or_default();
    assert!(!step.contains("codex login status"), "{step}");
}

#[test]
fn wrong_model_errors_classify_as_model_unavailable_and_general_mentions_model() {
    let claude = json!({
        "type": "result",
        "is_error": true,
        "result": "There's an issue with the selected model (claude-nonsense-9). It may not exist or you may not have access to it."
    });
    assert_eq!(
        classify_claude_result(&claude),
        FailureCategory::ModelUnavailable
    );
    let api_not_found = json!({
        "type": "result",
        "is_error": true,
        "errors": ["not_found_error: model does not exist"]
    });
    assert_eq!(
        classify_claude_result(&api_not_found),
        FailureCategory::ModelUnavailable
    );
    let stderr_model =
        b"Error: The model `gpt-nonsense-9` does not exist or you do not have access to it.";
    assert_eq!(
        classify_live_stderr(stderr_model),
        Some(FailureCategory::ModelUnavailable)
    );
    let unrelated_404 = json!({
        "type": "result",
        "is_error": true,
        "errors": ["not_found_error: file does not exist or you do not have access"]
    });
    assert_eq!(
        classify_claude_result(&unrelated_404),
        FailureCategory::General
    );
    assert_eq!(
        classify_live_stderr(b"not_found_error: resource does not exist or you do not have access"),
        None
    );
    for provider in ["Claude", "Codex"] {
        let general = FailureCategory::General.next_step(provider);
        assert!(
            general.contains("configured model name") && general.contains("se config list"),
            "{provider} general fallback should mention configured model name: {general}"
        );
    }
}

#[test]
fn deepseek_missing_api_key_rpc_error_classifies_as_authentication() {
    let cat = classify_rpc_error(
        -32603,
        Some(
            "Internal error: turn failed: llm-deepseek: no API key for provider route \"deepseek-official\"; export DEEPSEEK_API_KEY in the launching environment",
        ),
        None,
    );
    assert_eq!(cat, FailureCategory::Authentication);
    for benign in [
        "no API key required for local model",
        "no API key for openai, skipping optional provider",
    ] {
        assert_eq!(
            classify_rpc_error(-32603, Some(benign), None),
            FailureCategory::General,
            "benign message must not trigger authentication failure: {benign}"
        );
        assert_eq!(
            classify_live_stderr(benign.as_bytes()),
            None,
            "benign stderr must not latch authentication issue: {benign}"
        );
    }
}
