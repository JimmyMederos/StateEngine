//! Ergonomic `[delegation].allow` / `remote_allow` shorthand and table forms,
//! plus structured config parse diagnostics.
use se_config::{
    config_policy::{ConfigFile, DelegationAllowEntry, Provider},
    parse_diagnostic::format_config_parse_error,
};
use se_types::Detail;
use serde_json::json;

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn delegation_allow_accepts_table_shorthand_and_mixed_forms() -> Check {
    let parsed: ConfigFile = serde_json::from_value(json!({
        "version": 1,
        "providers": {
            "acp": { "profile": "protocol" }
        },
        "profiles": {
            "default": {},
            "protocol": { "approval": "never" }
        },
        "delegation": {
            "allow": [
                "claude",
                "antigravity",
                "opencode",
                { "provider": "codex", "profile": "default" }
            ],
            "remote_allow": [
                "claude",
                { "provider": "acp", "profile": "protocol" }
            ]
        }
    }))?;
    parsed.validate()?;
    assert!(parsed.delegation.is_allowed(Provider::Claude, "default"));
    assert!(parsed.delegation.is_allowed(Provider::Acp, "protocol"));
    assert!(parsed.delegation.is_allowed(Provider::Codex, "default"));
    assert!(!parsed.delegation.is_allowed(Provider::Acp, "default"));
    assert!(
        parsed
            .delegation
            .require_allowed(Provider::Acp, "protocol")
            .is_ok()
    );
    assert!(
        parsed
            .delegation
            .require_remote_allowed(Provider::Claude, "default")
            .is_ok()
    );
    assert!(
        parsed
            .delegation
            .require_remote_allowed(Provider::Acp, "protocol")
            .is_ok()
    );
    // Deduplicated: antigravity and opencode both map to (acp, protocol).
    assert_eq!(
        parsed.delegation.allow,
        vec![
            DelegationAllowEntry {
                provider: Provider::Codex,
                profile: "default".into(),
            },
            DelegationAllowEntry {
                provider: Provider::Claude,
                profile: "default".into(),
            },
            DelegationAllowEntry {
                provider: Provider::Acp,
                profile: "protocol".into(),
            },
        ]
    );
    Ok(())
}

#[test]
fn delegation_shorthand_resolves_minimal_and_custom_harness_configs() -> Check {
    // Minimal config without [profiles.protocol] maps catalog preset to default profile.
    let minimal: ConfigFile = serde_json::from_value(json!({
        "version": 1,
        "delegation": {
            "allow": ["claude", "antigravity"]
        }
    }))?;
    minimal.validate()?;
    assert!(minimal.delegation.is_allowed(Provider::Claude, "default"));
    assert!(minimal.delegation.is_allowed(Provider::Acp, "default"));

    // Custom configured harness in [harnesses.<name>] resolves to its mapped profile.
    let custom: ConfigFile = serde_json::from_value(json!({
        "version": 1,
        "profiles": {
            "default": {},
            "protocol": { "approval": "never" }
        },
        "harnesses": {
            "my-local-acp": {
                "driver": "acp-stdio",
                "command": "/usr/bin/env",
                "permissions": {
                    "protocol": {}
                }
            }
        },
        "delegation": {
            "allow": ["my-local-acp"]
        }
    }))?;
    custom.validate()?;
    assert!(custom.delegation.is_allowed(Provider::Acp, "protocol"));
    Ok(())
}

#[test]
fn delegation_shorthand_rejects_unknown_names_in_validate() -> Check {
    let parsed: ConfigFile = serde_json::from_value(json!({
        "version": 1,
        "delegation": {
            "allow": ["claude", "nonexistent-harness"]
        }
    }))?;
    let err = parsed
        .validate()
        .err()
        .ok_or("expected unknown shorthand to fail validation")?;
    let Detail::ConfigurationInvalid(detail) = err.body.detail() else {
        return Err(format!("expected ConfigurationInvalid, got {:?}", err.body.detail()).into());
    };
    assert_eq!(detail.subject, "delegation.allow");
    assert!(
        detail.reason.contains("nonexistent-harness"),
        "{}",
        detail.reason
    );
    Ok(())
}

#[test]
fn delegation_parse_error_names_key_line_and_valid_example() -> Check {
    let text = "version = 1\n\n[delegation]\nallow = [123]\n";
    let offset = text.find("123").ok_or("offset missing")?;
    let err = format_config_parse_error(
        "/tmp/config.toml",
        text,
        Some(offset),
        "invalid type: integer `123`, expected a provider/harness name or table",
    );
    let Detail::ConfigurationInvalid(detail) = err.body.detail() else {
        return Err(format!("expected ConfigurationInvalid, got {:?}", err.body.detail()).into());
    };
    assert!(detail.subject.contains("line 4"), "{}", detail.subject);
    assert!(
        detail.reason.contains("delegation.allow"),
        "{}",
        detail.reason
    );
    assert!(
        detail
            .next_step
            .contains("allow = [\"claude\", \"antigravity\"]")
            && detail.next_step.contains("provider = \"acp\""),
        "{}",
        detail.next_step
    );
    Ok(())
}

#[test]
fn shorthands_survive_roundtrip_and_track_all_provider_default_changes() -> Check {
    let mut cfg: ConfigFile = serde_json::from_value(json!({
        "version": 1,
        "profiles": {
            "default": { "sandbox": "workspace-write" },
            "locked": { "preset": "locked", "sandbox": "read-only" }
        },
        "delegation": {
            "allow": [
                "claude",
                "opencode",
                { "provider": "codex", "profile": "default" }
            ],
            "remote_allow": ["claude", "grapt"]
        }
    }))?;
    cfg.validate()?;
    assert!(cfg.delegation.is_allowed(Provider::Claude, "default"));
    assert!(cfg.delegation.is_allowed(Provider::Acp, "default"));
    assert!(cfg.delegation.is_allowed(Provider::Codex, "default"));
    assert!(
        cfg.delegation
            .require_remote_allowed(Provider::Grapt, "default")
            .is_ok()
    );

    assert!(cfg.providers.set_default_profile("locked"));
    assert!(cfg.providers.all_default_profile("locked"));
    for provider in [
        Provider::Claude,
        Provider::Codex,
        Provider::Grapt,
        Provider::Acp,
    ] {
        assert_eq!(cfg.providers.get(provider).profile, "locked");
    }
    cfg.refresh_delegation_shorthands();
    cfg.validate()?;
    assert!(cfg.delegation.is_allowed(Provider::Claude, "locked"));
    assert!(!cfg.delegation.is_allowed(Provider::Claude, "default"));
    assert!(cfg.delegation.is_allowed(Provider::Acp, "locked"));
    assert!(cfg.delegation.is_allowed(Provider::Codex, "default"));
    assert!(
        cfg.delegation
            .require_remote_allowed(Provider::Claude, "locked")
            .is_ok()
    );
    assert!(
        cfg.delegation
            .require_remote_allowed(Provider::Grapt, "locked")
            .is_ok()
    );

    let encoded = serde_json::to_value(&cfg)?;
    let allow = encoded["delegation"]["allow"]
        .as_array()
        .ok_or("missing serialized delegation.allow")?;
    assert!(allow.contains(&json!("claude")));
    assert!(allow.contains(&json!("opencode")));
    let reloaded: ConfigFile = serde_json::from_value(encoded)?;
    reloaded.validate()?;
    assert!(reloaded.delegation.is_allowed(Provider::Claude, "locked"));
    assert!(!reloaded.delegation.is_allowed(Provider::Claude, "default"));
    assert!(reloaded.delegation.is_allowed(Provider::Acp, "locked"));
    assert!(reloaded.delegation.is_allowed(Provider::Codex, "default"));
    assert!(
        reloaded
            .delegation
            .require_remote_allowed(Provider::Claude, "locked")
            .is_ok()
    );
    assert!(
        reloaded
            .delegation
            .require_remote_allowed(Provider::Grapt, "locked")
            .is_ok()
    );
    Ok(())
}
