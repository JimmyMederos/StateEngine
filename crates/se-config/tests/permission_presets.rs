//! Presets, detected test commands and per-key authority, read through the
//! public configuration API every harness and the kernel consume.
use se_config::config_policy::{
    ConfigFile, ConfigKeyAuthority, EffectiveSandbox, Preset, Profile, Provider, Sandbox,
    TestCommands, key_metadata,
};

type Check = Result<(), Box<dyn std::error::Error>>;

fn detected(markers: &[&str]) -> TestCommands {
    TestCommands::detect(|name| markers.contains(&name))
}

#[test]
fn markers_select_only_their_own_test_commands() {
    assert_eq!(detected(&[]).commands().count(), 0);
    let rust: Vec<_> = detected(&["Cargo.toml"]).commands().collect();
    assert_eq!(rust, ["cargo test", "cargo nextest run"]);
    let mixed = detected(&["go.mod", "pytest.ini", "package.json"]);
    for command in [
        "go test ./...",
        "pytest -k slow",
        "npm test",
        "python -m pytest",
        "py -m pytest -q",
    ] {
        assert!(mixed.allows(command), "{command}");
    }
    assert!(!mixed.allows("cargo test"));
    assert!(se_config::permission_preset::test_markers().any(|m| m == "pyproject.toml"));
}

#[test]
fn root_python_test_files_enable_pytest_and_windows_launcher() {
    for entry in ["test_cart.py", "cart_test.py", "test_cart_test.py"] {
        let found = TestCommands::detect_entries([entry]);
        for command in [
            "pytest",
            "python -m pytest",
            "python3 -m pytest",
            "py -m pytest",
        ] {
            assert!(found.allows(command), "{entry} should allow {command}");
        }
    }
    for entry in [
        "cart.py",
        "test.py",
        "test_.py",
        "_test.py",
        "test_cart.txt",
    ] {
        let found = TestCommands::detect_entries([entry]);
        assert_eq!(found.commands().count(), 0, "{entry} should not match");
    }
}

#[test]
fn chained_or_altered_commands_are_never_a_test_command() {
    let tests = detected(&["Cargo.toml", "package.json"]);
    for command in [
        "cargo test; rm -rf target",
        "cargo test && curl example.invalid",
        "cargo test | tee out",
        "cargo test > out",
        "cargo test $(id)",
        "cargo test `id`",
        "cargo test\nrm -rf target",
        "RUST_LOG=1 cargo test",
        "cargo build",
        "cargo",
        "npm run test:unit",
        "/usr/bin/cargo test",
        "",
    ] {
        assert!(!tests.allows(command), "{command:?}");
    }
    assert!(tests.allows("cargo test -p crate -- --nocapture"));
    assert!(tests.allows("npm run test"));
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
        let resolved = config.resolve_profile(name, Provider::Acp, true)?;
        assert_eq!(
            (resolved.preset, resolved.sandbox),
            (preset, sandbox),
            "{name}"
        );
    }
    let tests = detected(&["go.mod"]);
    let launch = config.launch_permissions("full", Provider::Claude, tests)?;
    assert_eq!(
        (launch.preset, launch.network, launch.tests),
        (Preset::Full, false, tests)
    );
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
