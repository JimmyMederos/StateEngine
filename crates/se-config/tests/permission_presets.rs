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
fn presets_resolve_from_profiles_and_never_combine_with_bypass() -> Check {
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
        ("full", Preset::Full, EffectiveSandbox::WorkspaceWrite),
        ("readonly", Preset::Locked, EffectiveSandbox::ReadOnly),
    ] {
        for provider in [
            Provider::Claude,
            Provider::Codex,
            Provider::Acp,
            Provider::Grapt,
        ] {
            let detached = config.resolve_profile(name, provider, true)?;
            assert_eq!(
                (detached.preset, detached.sandbox, detached.approval),
                (preset, sandbox, Approval::Never),
                "{name} detached {provider:?}"
            );
            let attended = config.resolve_profile(name, provider, false)?;
            assert_eq!(
                (attended.preset, attended.sandbox, attended.approval),
                (preset, sandbox, Approval::OnRequest),
                "{name} attended {provider:?}"
            );
        }
    }
    let launch = config.launch_permissions("full", Provider::Claude)?;
    assert_eq!((launch.preset, launch.network), (Preset::Full, false));
    for profile in [
        Profile {
            preset: Some(Preset::Locked),
            ..Default::default()
        },
        Profile {
            bypass: true,
            preset: Some(Preset::Full),
            ..Default::default()
        },
    ] {
        let mut bad = ConfigFile::default();
        bad.profiles.insert("bad".into(), profile);
        assert!(bad.validate().is_err());
    }
    Ok(())
}
