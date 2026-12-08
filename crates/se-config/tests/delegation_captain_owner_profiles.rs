//! `[delegation].allow_captain_owner_profiles` stays off unless the Owner
//! writes it, and it never rides along with an unrelated config edit.
use se_config::config_policy::DelegationConfig;

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn captain_owner_profiles_default_off_and_round_trip_only_when_set() -> Check {
    let default: DelegationConfig = serde_json::from_value(serde_json::json!({}))?;
    assert!(!default.allow_captain_owner_profiles);
    assert!(default.is_default());
    assert_eq!(serde_json::to_value(&default)?, serde_json::json!({}));

    let opted: DelegationConfig =
        serde_json::from_value(serde_json::json!({"allow_captain_owner_profiles": true}))?;
    assert!(opted.allow_captain_owner_profiles);
    assert!(!opted.is_default());
    assert!(opted.allow.is_empty());
    assert_eq!(
        serde_json::to_value(&opted)?,
        serde_json::json!({"allow_captain_owner_profiles": true})
    );

    let misspelled = serde_json::json!({"allow_captain_owner_profile": true});
    assert!(serde_json::from_value::<DelegationConfig>(misspelled).is_err());
    Ok(())
}
