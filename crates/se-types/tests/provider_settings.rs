use se_types::{Provider, ProviderSettings};

#[test]
fn acp_allows_reasoning_effort_and_rejects_codex_only_fields() {
    let ok = ProviderSettings {
        reasoning_effort: Some("xhigh".into()),
        ..Default::default()
    };
    assert!(ok.validate(Provider::Acp).is_ok());

    let bad_provider = ProviderSettings {
        model_provider: Some("custom".into()),
        ..Default::default()
    };
    assert!(bad_provider.validate(Provider::Acp).is_err());

    let bad_ctx = ProviderSettings {
        context_window: Some(128_000),
        ..Default::default()
    };
    assert!(bad_ctx.validate(Provider::Acp).is_err());
}

#[test]
fn claude_leaves_label_support_to_the_provider() {
    let accepts = |label: &str| {
        ProviderSettings {
            reasoning_effort: Some(label.into()),
            ..Default::default()
        }
        .validate(Provider::Claude)
        .is_ok()
    };
    assert!(accepts("xhigh"));
    assert!(accepts(&"é".repeat(32)));
    for invalid in ["", "\n", "hi\u{85}", &"é".repeat(33)] {
        assert!(!accepts(invalid));
    }
}
