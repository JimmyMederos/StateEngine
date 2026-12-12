//! Configuration written before the Grapt rename still loads: the legacy
//! `secode` provider name and `[providers.secode]` table read as Grapt, while
//! saved configuration is written under the canonical `grapt` name.
use se_config::config_policy::{Providers, key_metadata};
use se_types::Provider;
use serde_json::json;

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn legacy_provider_table_reads_as_grapt_and_saves_canonically() -> Check {
    let legacy: Providers =
        serde_json::from_value(json!({"secode": {"command": "/opt/grapt/bin/secode"}}))?;
    let command = legacy.get(Provider::Grapt).command.as_deref();
    assert_eq!(command, Some("/opt/grapt/bin/secode"));
    let saved = serde_json::to_value(&legacy)?;
    assert_eq!(saved["grapt"]["command"], "/opt/grapt/bin/secode");
    assert!(saved.get("secode").is_none());

    let canonical: Providers = serde_json::from_value(json!({"grapt": {"model": "m"}}))?;
    assert_eq!(canonical.get(Provider::Grapt).model, "m");
    let both = json!({"grapt": {"model": "a"}, "secode": {"model": "b"}});
    assert!(serde_json::from_value::<Providers>(both).is_err());
    Ok(())
}

#[test]
fn provider_names_and_config_keys_accept_both_spellings() -> Check {
    for name in ["grapt", "secode"] {
        let provider: Provider = serde_json::from_value(json!(name))?;
        assert_eq!(provider, Provider::Grapt);
        assert_eq!(Provider::from_id(name), Some(Provider::Grapt));
        assert!(key_metadata(&format!("providers.{name}.command"))?.human_only());
        assert!(key_metadata(&format!("providers.{name}.seed_profile"))?.human_only());
    }
    assert_eq!(serde_json::to_value(Provider::Grapt)?, json!("grapt"));
    assert_eq!(Provider::Grapt.id(), "grapt");
    Ok(())
}

#[test]
fn default_providers_omit_unconfigured_grapt_entry() -> Check {
    let saved = serde_json::to_value(Providers::default())?;
    assert!(
        saved.get("grapt").is_none(),
        "default providers should omit unconfigured grapt: {saved}"
    );
    assert!(saved.get("claude").is_some());
    assert!(saved.get("codex").is_some());
    Ok(())
}
