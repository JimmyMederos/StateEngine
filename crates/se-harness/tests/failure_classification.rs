//! Focused tests for plain-English provider/harness failure classification and redaction.
use se_harness::harness::failure_class::{
    FailureCategory, classify_claude_result, classify_codex_error, classify_rpc_error,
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
