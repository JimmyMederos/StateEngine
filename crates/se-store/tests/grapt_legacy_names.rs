//! Existing stores replay unchanged after the Grapt rename: event bytes keep
//! the pre-rename `SeCode` and `secode` spellings, row keys stay `secode`, and
//! Grapt documents are accepted under either schema namespace.
use se_store::{Provider, SessionSurface};
use serde_json::json;

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn persisted_spellings_replay_and_stay_byte_identical() -> Check {
    let provider: Provider = serde_json::from_value(json!("SeCode"))?;
    assert_eq!(provider, Provider::Grapt);
    assert_eq!(serde_json::to_value(Provider::Grapt)?, json!("SeCode"));
    assert_eq!(Provider::Grapt.storage_key(), "secode");
    assert_eq!(Provider::from_id("secode"), Some(Provider::Grapt));
    assert_eq!(Provider::from_id("grapt"), Some(Provider::Grapt));
    assert_eq!(Provider::Grapt.id(), "grapt");
    assert_eq!(Provider::Claude.storage_key(), Provider::Claude.id());

    for spelling in ["secode", "grapt"] {
        let surface: SessionSurface = serde_json::from_value(json!(spelling))?;
        assert_eq!(surface, SessionSurface::Grapt);
    }
    assert_eq!(
        serde_json::to_value(SessionSurface::Grapt)?,
        json!("secode")
    );
    assert_eq!(SessionSurface::Grapt.as_str(), "grapt");
    Ok(())
}

#[test]
fn grapt_schemas_are_accepted_under_both_namespaces() {
    let grapt = se_types::Provider::Grapt;
    for schema in ["grapt.product.ready.v2", "secode.product.ready.v2"] {
        assert!(
            grapt.owns_schema(Some(schema), "product.ready.v2"),
            "{schema}"
        );
    }
    for schema in ["grapt.api.health.v1", "secode.api.health.v1"] {
        assert!(grapt.owns_schema(Some(schema), "api.health.v1"), "{schema}");
    }
    for rejected in [
        Some("grapt.product.ready.v1"),
        Some("other.product.ready.v2"),
        Some("grapt-product.ready.v2"),
        Some("product.ready.v2"),
        None,
    ] {
        assert!(
            !grapt.owns_schema(rejected, "product.ready.v2"),
            "{rejected:?}"
        );
    }
    let codex = se_types::Provider::Codex;
    assert!(!codex.owns_schema(Some("secode.product.ready.v2"), "product.ready.v2"));
}
