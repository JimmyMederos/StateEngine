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
