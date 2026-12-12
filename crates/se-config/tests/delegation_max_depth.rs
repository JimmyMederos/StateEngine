//! `[delegation].max_depth` bounds how many temporary levels a delegation
//! tree may hold: 2 unless the Owner writes another value in 1..=4.
use se_config::config_policy::{
    ConfigFile, DEFAULT_MAX_DEPTH, DelegationConfig, MAX_DELEGATION_DEPTH,
};

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn max_depth_defaults_to_two_and_accepts_only_one_through_four() -> Check {
    let default: DelegationConfig = serde_json::from_value(serde_json::json!({}))?;
    assert_eq!(default.max_depth, None);
    assert_eq!(default.max_depth(), 2);
    assert_eq!(DEFAULT_MAX_DEPTH, 2);
    assert_eq!(MAX_DELEGATION_DEPTH, 4);
    assert!(default.is_default());
    assert_eq!(serde_json::to_value(&default)?, serde_json::json!({}));

    for depth in 1..=4 {
        let mut config = ConfigFile::default();
        config.delegation.max_depth = Some(depth);
        config.validate()?;
        assert_eq!(config.delegation.max_depth(), depth);
        assert!(!config.delegation.is_default());
        assert_eq!(
            serde_json::to_value(&config.delegation)?,
            serde_json::json!({ "max_depth": depth })
        );
    }
    for depth in [0, 5, u32::MAX] {
        let mut config = ConfigFile::default();
        config.delegation.max_depth = Some(depth);
        let error = config
            .validate()
            .err()
            .ok_or("an out-of-range max_depth validated")?;
        assert!(
            format!("{error:?}").contains("delegation.max_depth"),
            "{error:?}"
        );
    }
    Ok(())
}
