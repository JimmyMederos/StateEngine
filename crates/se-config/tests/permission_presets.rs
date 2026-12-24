//! Presets, ordering, and per-key authority read through the public
//! configuration API every harness and the kernel consume.
use se_config::config_policy::{
    Approval, ConfigFile, ConfigKeyAuthority, EffectiveSandbox, Preset, Profile, Provider, Sandbox,
    key_metadata,
};

type Check = Result<(), Box<dyn std::error::Error>>;

#[test]
fn preset_ordering_is_strictly_locked_lt_default_lt_full() {
    assert!(Preset::Locked < Preset::Default);
    assert!(Preset::Default < Preset::Full);
    assert!(Preset::Locked < Preset::Full);
    let mut presets = [Preset::Full, Preset::Locked, Preset::Default];
    presets.sort();
    assert_eq!(presets, [Preset::Locked, Preset::Default, Preset::Full]);
}

#[test]
fn delegation_and_network_need_the_owner_and_bypass_keeps_the_terminal() -> Check {
    for (key, authority) in [
        ("agent.main.model", ConfigKeyAuthority::AnyCaller),
        ("agent.main.reasoning_effort", ConfigKeyAuthority::AnyCaller),
        ("agent.main.can-create", ConfigKeyAuthority::Owner),
        ("agent.main.external", ConfigKeyAuthority::Owner),
        ("delegation.allow", ConfigKeyAuthority::Owner),
        ("delegation.remote_allow", ConfigKeyAuthority::Owner),
        ("delegation.max_preset", ConfigKeyAuthority::Owner),
        ("agent.main.profile", ConfigKeyAuthority::Owner),
        ("agent.main.base_url", ConfigKeyAuthority::Owner),
        ("profiles.work.network", ConfigKeyAuthority::Owner),
        ("profiles.work.bypass", ConfigKeyAuthority::HumanTerminal),
        ("profiles.work.preset", ConfigKeyAuthority::HumanTerminal),
        ("providers.codex.command", ConfigKeyAuthority::HumanTerminal),
        ("providers.codex.model", ConfigKeyAuthority::AnyCaller),
    ] {
        assert_eq!(key_metadata(key)?.authority, authority, "{key}");
    }
    for key in [
        "agent..model",
        "profiles..network",
        "providers.other.model",
        "x",
    ] {
        assert!(key_metadata(key).is_err(), "{key}");
    }
    Ok(())
}

#[test]
fn presets_resolve_from_profiles_and_enforce_bypass_and_max_preset() -> Check {
    let mut config = ConfigFile::default();
    for preset in [Preset::Locked, Preset::Full] {
        config
            .profiles
            .insert(preset.name().into(), Profile::for_preset(preset));
    }
    config.profiles.insert(
        "readonly".into(),
        Profile {
            sandbox: Sandbox::ReadOnly,
            ..Default::default()
        },
    );
    config.validate()?;
    for (name, preset, sandbox) in [
        ("default", Preset::Default, EffectiveSandbox::WorkspaceWrite),
        ("locked", Preset::Locked, EffectiveSandbox::ReadOnly),
        ("full", Preset::Full, EffectiveSandbox::Bypass),
        ("readonly", Preset::Locked, EffectiveSandbox::ReadOnly),
    ] {
        for provider in [
            Provider::Claude,
            Provider::Codex,
            Provider::Acp,
            Provider::Grapt,
        ] {
            let expected_detached =
                if sandbox == EffectiveSandbox::Bypass || provider == Provider::Grapt {
                    Approval::Never
                } else {
                    Approval::OnRequest
                };
            let detached = config.resolve_profile(name, provider, true)?;
            assert_eq!(
                (detached.preset, detached.sandbox, detached.approval),
                (preset, sandbox, expected_detached),
                "{name} detached {provider:?}"
            );
            let expected_attended = if sandbox == EffectiveSandbox::Bypass {
                Approval::Never
            } else {
                Approval::OnRequest
            };
            let attended = config.resolve_profile(name, provider, false)?;
            assert_eq!(
                (attended.preset, attended.sandbox, attended.approval),
                (preset, sandbox, expected_attended),
                "{name} attended {provider:?}"
            );
        }
    }
    let launch = config.launch_permissions("full", Provider::Claude)?;
    assert_eq!((launch.preset, launch.network), (Preset::Full, true));
    for profile in [
        Profile {
            preset: Some(Preset::Locked),
            ..Default::default()
        },
        Profile {
            sandbox: Sandbox::ReadOnly,
            bypass: true,
            preset: Some(Preset::Locked),
            ..Default::default()
        },
        Profile {
            bypass: true,
            preset: Some(Preset::Default),
            ..Default::default()
        },
    ] {
        let mut bad = ConfigFile::default();
        bad.profiles.insert("bad".into(), profile);
        assert!(bad.validate().is_err());
    }
    // Legacy configs with [profiles.default] preset = "full" (non-bypass) stay valid on upgrade.
    let mut legacy_default = ConfigFile::default();
    legacy_default.profiles.insert(
        "default".into(),
        Profile {
            preset: Some(Preset::Full),
            ..Default::default()
        },
    );
    legacy_default.validate()?;
    let mut bad_default_bypass = ConfigFile::default();
    bad_default_bypass.profiles.insert(
        "default".into(),
        Profile {
            bypass: true,
            preset: Some(Preset::Full),
            ..Default::default()
        },
    );
    assert!(bad_default_bypass.validate().is_err());

    Ok(())
}

#[test]
fn max_preset_and_stricter_delegation_allowlist() -> Check {
    let mut config = ConfigFile::default();
    for preset in [Preset::Locked, Preset::Full] {
        config
            .profiles
            .insert(preset.name().into(), Profile::for_preset(preset));
    }
    config.delegation.max_preset = Some(Preset::Default);
    config.validate()?;
    assert!(
        config
            .require_within_max_preset(Preset::Locked, "test")
            .is_ok()
    );
    assert!(
        config
            .require_within_max_preset(Preset::Default, "test")
            .is_ok()
    );
    assert!(
        config
            .require_within_max_preset(Preset::Full, "test")
            .is_err()
    );
    let encoded = serde_json::to_value(&config)?;
    assert_eq!(encoded["delegation"]["max_preset"], "default");
    let decoded: ConfigFile = serde_json::from_value(encoded)?;
    assert_eq!(decoded.delegation.max_preset, Some(Preset::Default));

    // Stricter profiles are admitted under a broader allowlisted entry; wider ones refuse.
    config.delegation.allow = vec![se_config::config_policy::DelegationAllowEntry {
        provider: Provider::Codex,
        harness: None,
        profile: "full".into(),
    }];
    assert!(config.is_delegation_allowed(Provider::Codex, None, "full", false));
    assert!(config.is_delegation_allowed(Provider::Codex, None, "default", false));
    assert!(config.is_delegation_allowed(Provider::Codex, None, "locked", false));
    assert!(!config.is_delegation_allowed(Provider::Claude, None, "locked", false));
    config.delegation.allow = vec![se_config::config_policy::DelegationAllowEntry {
        provider: Provider::Codex,
        harness: None,
        profile: "default".into(),
    }];
    assert!(config.is_delegation_allowed(Provider::Codex, None, "default", false));
    assert!(config.is_delegation_allowed(Provider::Codex, None, "locked", false));
    assert!(!config.is_delegation_allowed(Provider::Codex, None, "full", false));
    // Custom ACP profile names must be listed explicitly rather than matching non-exact presets.
    config.profiles.insert(
        "custom-acp".into(),
        Profile {
            sandbox: Sandbox::ReadOnly,
            preset: Some(Preset::Locked),
            ..Default::default()
        },
    );
    config.delegation.allow = vec![se_config::config_policy::DelegationAllowEntry {
        provider: Provider::Acp,
        harness: None,
        profile: "full".into(),
    }];
    assert!(config.is_delegation_allowed(Provider::Acp, None, "default", false));
    assert!(config.is_delegation_allowed(Provider::Acp, None, "locked", false));
    assert!(!config.is_delegation_allowed(Provider::Acp, None, "custom-acp", false));
    // Custom non-exact profiles on non-ACP providers must also be listed explicitly.
    config.profiles.insert(
        "net-ws".into(),
        Profile {
            sandbox: Sandbox::WorkspaceWrite,
            network: true,
            preset: Some(Preset::Default),
            ..Default::default()
        },
    );
    config.delegation.allow = vec![se_config::config_policy::DelegationAllowEntry {
        provider: Provider::Codex,
        harness: None,
        profile: "full".into(),
    }];
    assert!(!config.is_delegation_allowed(Provider::Codex, None, "net-ws", false));
    Ok(())
}

#[test]
fn absent_builtin_profile_error_mentions_plain_init_recovery()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let config = ConfigFile::default();
    for name in ["locked", "full"] {
        let err = config
            .resolve_profile(name, Provider::Claude, true)
            .err()
            .ok_or("absent built-in profile must fail closed")?;
        let text = format!("{err:?}");
        assert!(
            text.contains("saved named profile is absent"),
            "{name}: {text}"
        );
        assert!(
            text.contains("`se init`") && !text.contains("--preset"),
            "{name}: expected plain `se init` recovery without `--preset` in {text}"
        );
    }
    Ok(())
}

#[test]
fn absent_builtin_profile_above_max_preset_still_reports_absent_with_init_hint() -> Check {
    let mut config = ConfigFile::default();
    config.delegation.max_preset = Some(Preset::Default);

    for name in ["full", "locked"] {
        let err = config
            .resolve_profile(name, Provider::Claude, true)
            .err()
            .ok_or("absent built-in profile must fail closed")?;
        let text = format!("{err:?}");
        assert!(
            text.contains("saved named profile is absent")
                && text.contains("`se init`")
                && !text.contains("max_preset"),
            "absent {name} under max_preset=default must report absent with `se init` recovery, not cap Owner: {text}"
        );
    }
    Ok(())
}
