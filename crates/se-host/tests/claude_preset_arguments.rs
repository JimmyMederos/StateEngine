//! Headless Claude launches carry the saved preset as their whole policy and
//! leave the user's personal settings, plugins and skills out.
use se_config::config_policy::{LaunchPermissions, Preset, TestCommands};
use se_host::{HarnessRequest, SessionIdentity, claude};
use se_proc::{
    ContainmentRequirement, LaunchMode, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy,
};
use se_types::{Body, IdempotencyKey, NativePath, ProviderSessionId, Read, Secret};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn request(
    permission: se_store::PermissionProfile,
    permissions: LaunchPermissions,
) -> Check<HarnessRequest> {
    let directory = std::env::current_dir()?;
    Ok(HarnessRequest {
        permissions,
        identity: SessionIdentity {
            project: se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
            agent: se_types::AgentId::from_parts(1_700_000_000_000, [2; 10])?,
            session: se_types::SessionId::from_parts(1_700_000_000_000, [3; 10])?,
        },
        executable: NativePath::from_local(directory.join("claude"))?,
        cwd: NativePath::from_local(directory.clone())?,
        profile: se_store::Profile {
            provider_settings: Default::default(),
            provider: se_store::Provider::Claude,
            model: None,
            permission,
            harness: None,
            named_profile: "default".into(),
            effort: None,
            external: false,
        },
        policy: LaunchPolicy {
            containment: ContainmentRequirement::BestAvailable,
            writes: WritePolicy::ReadOnly { scratch: directory },
            network: NetworkPolicy::Allow,
            hardening: OptionalHardening::Off,
        },
        mode: LaunchMode::Headless,
        resume: Read::Absent {
            checked: "new launch".into(),
        },
        transcript_roots: Vec::new(),
        #[cfg(feature = "listener")]
        replay: None,
        initial_input: Body::new("work")?,
        launch_credential: Secret::new(vec![1; 32])?,
        mcp_bearer: Secret::new(vec![2; 32])?,
        key: IdempotencyKey::new("preset-arguments")?,
        sign_in: None,
        project_instructions: None,
    })
}

fn arguments(request: &HarnessRequest) -> Check<Vec<String>> {
    let directory = std::env::current_dir()?;
    let conversation = ProviderSessionId::new("01234567-89ab-4cde-8f01-23456789abcd")?;
    let launch = claude::ClaudeLaunch {
        request,
        se_executable: &directory.join("se"),
        state_home: &directory,
        launch_directory: &directory,
        mcp_port: 21345,
        conversation: &conversation,
        resume: false,
    };
    Ok(claude::invocation(&launch, Vec::new())?
        .arguments
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect())
}

fn has(args: &[String], pair: [&str; 2]) -> bool {
    args.windows(2).any(|window| window == pair)
}

/// Protects: every headless preset names its permission mode and isolates
/// personal settings; default pre-approves only detected tests, full any
/// shell, locked none; web tools stay off unless the profile allows network.
#[test]
fn headless_claude_follows_the_saved_preset() -> Check {
    use se_store::PermissionProfile::{ReadOnly, WorkspaceWrite};
    let tests = TestCommands::detect(|marker| marker == "Cargo.toml");
    let permissions = |preset, network| LaunchPermissions {
        preset,
        network,
        tests,
    };
    let default = arguments(&request(
        WorkspaceWrite,
        permissions(Preset::Default, false),
    )?)?;
    for pair in [
        ["--setting-sources", "project,local"],
        ["--permission-mode", "acceptEdits"],
        ["--disallowedTools", "WebFetch"],
    ] {
        assert!(has(&default, pair), "{pair:?} in {default:?}");
    }
    for rule in [
        "Bash(cargo test:*)",
        "PowerShell(cargo test:*)",
        "Bash(cargo nextest run:*)",
        "PowerShell(cargo nextest run:*)",
        "WebSearch",
    ] {
        assert!(default.iter().any(|a| a == rule), "{rule} in {default:?}");
    }
    assert!(!default.iter().any(|a| a == "Bash" || a == "PowerShell"));
    let full = arguments(&request(WorkspaceWrite, permissions(Preset::Full, true))?)?;
    assert!(full.iter().any(|a| a == "Bash"));
    assert!(full.iter().any(|a| a == "PowerShell"));
    assert!(!full.iter().any(|a| a == "--disallowedTools"));
    let locked = arguments(&request(ReadOnly, permissions(Preset::Locked, false))?)?;
    assert!(has(&locked, ["--permission-mode", "default"]));
    assert!(has(&locked, ["--tools", "Read,Glob,Grep,ToolSearch"]));
    assert!(
        !locked
            .iter()
            .any(|a| a.starts_with("Bash") || a.starts_with("PowerShell"))
    );
    Ok(())
}

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(label: &str) -> Check<Self> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!("se-{label}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Protects: a Python repository with only root `test_*.py` or `*_test.py`
/// files detects pytest (including Windows `py -m pytest`) and allows both
/// Bash and PowerShell rules for Claude headless launches.
#[test]
fn root_python_test_files_reach_claude_bash_and_powershell_rules() -> Check {
    use se_store::PermissionProfile::WorkspaceWrite;
    for filename in ["test_cart.py", "cart_test.py"] {
        let dir = TempDir::new("py-test")?;
        std::fs::write(dir.path().join(filename), "def test_ok(): assert True\n")?;
        let tests = se_host::launch_permissions::test_commands(dir.path())?;
        let args = arguments(&request(
            WorkspaceWrite,
            LaunchPermissions {
                preset: Preset::Default,
                network: false,
                tests,
            },
        )?)?;
        for rule in [
            "Bash(pytest:*)",
            "PowerShell(pytest:*)",
            "Bash(python -m pytest:*)",
            "PowerShell(python -m pytest:*)",
            "Bash(python3 -m pytest:*)",
            "PowerShell(python3 -m pytest:*)",
            "Bash(py -m pytest:*)",
            "PowerShell(py -m pytest:*)",
        ] {
            assert!(
                args.iter().any(|a| a == rule),
                "{filename}: missing {rule} in {args:?}"
            );
        }
    }
    let dir_only = TempDir::new("py-dir")?;
    std::fs::create_dir(dir_only.path().join("test_not_a_file.py"))?;
    let none = se_host::launch_permissions::test_commands(dir_only.path())?;
    assert_eq!(none.commands().count(), 0);
    Ok(())
}
