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
    assert!(
        parsed
            .delegation
            .is_allowed(Provider::Claude, None, "default")
    );
    assert!(
        parsed
            .delegation
            .is_allowed(Provider::Acp, Some("antigravity"), "protocol")
    );
    assert!(
        parsed
            .delegation
            .is_allowed(Provider::Codex, None, "default")
    );
    assert!(
        !parsed
            .delegation
            .is_allowed(Provider::Acp, Some("antigravity"), "default")
    );
    assert!(
        parsed
            .delegation
            .require_allowed(Provider::Acp, Some("opencode"), "protocol")
            .is_ok()
    );
    assert!(
        parsed
            .delegation
            .require_remote_allowed(Provider::Claude, None, "default")
            .is_ok()
    );
    assert!(
        parsed
            .delegation
            .require_remote_allowed(Provider::Acp, None, "protocol")
            .is_ok()
    );
    // Each named harness keeps its own entry; neither speaks for the other.
    let entry = |provider, harness: Option<&str>, profile: &str| DelegationAllowEntry {
        provider,
        harness: harness.map(str::to_owned),
        profile: profile.into(),
    };
    assert_eq!(
        parsed.delegation.allow,
        vec![
            entry(Provider::Codex, None, "default"),
            entry(Provider::Claude, None, "default"),
            entry(Provider::Acp, Some("antigravity"), "protocol"),
            entry(Provider::Acp, Some("opencode"), "protocol"),
        ]
    );
    Ok(())
}

#[test]
fn a_named_harness_entry_admits_only_that_harness() -> Check {
    let config: ConfigFile = serde_json::from_value(json!({
        "version": 1,
        "profiles": { "default": {}, "safe": { "approval": "never" } },
        "harnesses": {
            "made-up": {
                "driver": "acp-stdio",
                "command": "/usr/bin/env",
                "permissions": { "safe": {}, "default": {} }
            }
        },
        "delegation": {
            "allow": [
                "made-up:safe",
                { "provider": "acp", "harness": "opencode", "profile": "default" }
            ],
            "remote_allow": ["acp:safe"]
        }
    }))?;
    config.validate()?;
    let allowed = |harness: Option<&str>, profile: &str, remote: bool| {
        config.is_delegation_allowed(Provider::Acp, harness, profile, remote)
    };
    assert!(allowed(Some("made-up"), "safe", false));
    assert!(allowed(Some("opencode"), "default", false));
    // Another harness, an unnamed one and another profile are all refused.
    assert!(!allowed(Some("opencode"), "safe", false));
    assert!(!allowed(Some("goose"), "default", false));
    assert!(!allowed(Some("goose"), "safe", false));
    assert!(!allowed(None, "default", false));
    // A bare `acp` entry still speaks for every ACP harness.
    for harness in [Some("made-up"), Some("goose"), None] {
        assert!(allowed(harness, "safe", true), "{harness:?}");
    }
    let refusal = config
        .require_delegation_allowed(Provider::Acp, Some("goose"), "safe", false)
        .err()
        .ok_or("goose must refuse")?;
    let Detail::ConfigurationInvalid(detail) = refusal.body.detail() else {
        return Err("expected ConfigurationInvalid".into());
    };
    assert!(
        detail
            .next_step
            .contains("delegation.allow made-up:safe,opencode:default,goose:safe"),
        "{}",
        detail.next_step
    );

    for (bad, why) in [
        (json!("nope:safe"), "unknown harness"),
        (
            json!({ "provider": "acp", "harness": "nope", "profile": "safe" }),
            "unknown harness table",
        ),
        (
            json!({ "provider": "codex", "harness": "opencode", "profile": "safe" }),
            "harness under a native provider",
        ),
        (
            json!({ "provider": "acp", "harness": "claude", "profile": "safe" }),
            "provider name used as a harness",
        ),
    ] {
        let parsed: ConfigFile = serde_json::from_value(json!({
            "version": 1,
            "profiles": { "default": {}, "safe": {} },
            "delegation": { "allow": [bad] }
        }))?;
        assert!(parsed.validate().is_err(), "{why} must refuse");
    }
    Ok(())
}

#[test]
fn an_absent_allowlist_and_an_explicitly_empty_one_stay_apart() -> Check {
    let unset: ConfigFile = serde_json::from_value(json!({
        "version": 1, "delegation": { "max_depth": 1 }
    }))?;
    let none: ConfigFile = serde_json::from_value(json!({
        "version": 1, "delegation": { "allow": [] }
    }))?;
    assert_eq!(unset.delegation.allow_setting(), None);
    assert_eq!(none.delegation.allow_setting(), Some(&[][..]));
    assert_eq!(none.delegation.remote_allow_setting(), None);
    assert!(!none.delegation.is_default());
    for config in [&unset, &none] {
        assert!(!config.is_delegation_allowed(Provider::Claude, None, "locked", false));
        let reread: ConfigFile = serde_json::from_value(serde_json::to_value(config)?)?;
        assert_eq!(
            reread.delegation.allow_setting(),
            config.delegation.allow_setting()
        );
    }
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
    assert!(
        minimal
            .delegation
            .is_allowed(Provider::Claude, None, "default")
    );
    assert!(
        minimal
            .delegation
            .is_allowed(Provider::Acp, Some("antigravity"), "default")
    );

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
    assert!(
        custom
            .delegation
            .is_allowed(Provider::Acp, Some("my-local-acp"), "protocol")
    );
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
    assert!(cfg.delegation.is_allowed(Provider::Claude, None, "default"));
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("opencode"), "default")
    );
    assert!(cfg.delegation.is_allowed(Provider::Codex, None, "default"));
    assert!(
        cfg.delegation
            .require_remote_allowed(Provider::Grapt, None, "default")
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
    assert!(cfg.delegation.is_allowed(Provider::Claude, None, "locked"));
    assert!(!cfg.delegation.is_allowed(Provider::Claude, None, "default"));
    assert!(
        cfg.delegation
            .is_allowed(Provider::Acp, Some("opencode"), "locked")
    );
    assert!(cfg.delegation.is_allowed(Provider::Codex, None, "default"));
    assert!(
        cfg.delegation
            .require_remote_allowed(Provider::Claude, None, "locked")
            .is_ok()
    );
    assert!(
        cfg.delegation
            .require_remote_allowed(Provider::Grapt, None, "locked")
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
    assert!(
        reloaded
            .delegation
            .is_allowed(Provider::Claude, None, "locked")
    );
    assert!(
        !reloaded
            .delegation
            .is_allowed(Provider::Claude, None, "default")
    );
    assert!(
        reloaded
            .delegation
            .is_allowed(Provider::Acp, Some("opencode"), "locked")
    );
    assert!(
        reloaded
            .delegation
            .is_allowed(Provider::Codex, None, "default")
    );
    assert!(
        reloaded
            .delegation
            .require_remote_allowed(Provider::Claude, None, "locked")
            .is_ok()
    );
    assert!(
        reloaded
            .delegation
            .require_remote_allowed(Provider::Grapt, None, "locked")
            .is_ok()
    );
    Ok(())
}
