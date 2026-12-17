//! Cross-platform unit tests for unmodified legacy stock harness upgrades.
use se_config::config_policy::ConfigFile;
use serde_json::{Value, json};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

const OMP_STOCK_ENV: [&str; 10] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_OAUTH_TOKEN",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "PI_CONFIG_DIR",
    "PI_CODING_AGENT_DIR",
    "OMP_PROFILE",
];

fn omp_config(command: &str, env: &[&str]) -> Value {
    json!({
        "version": 1,
        "profiles": {
            "default": {},
            "full": {"preset": "full"}
        },
        "harnesses": {
            "omp": {
                "driver": "acp-stdio",
                "command": command,
                "arguments": ["acp"],
                "environment": env,
                "permissions": {
                    "default": {"arguments": [], "mode": ""},
                    "full": {"arguments": [], "mode": ""}
                }
            }
        }
    })
}

#[test]
fn omp_legacy_stock_upgrades_bare_and_persisted_absolute_commands() -> Check {
    for command in [
        "omp",
        "/usr/local/bin/omp",
        r"C:\Users\alice\AppData\Local\omp\omp.exe",
        r"\\?\C:\Users\alice\AppData\Local\omp\OMP.EXE",
    ] {
        let cfg: ConfigFile = serde_json::from_value(omp_config(command, &OMP_STOCK_ENV))?;
        for profile in ["default", "full"] {
            let s = cfg.acp_settings(Some("omp"), profile)?;
            assert_eq!(
                s.arguments,
                vec!["acp", "--approval-mode", "always-ask"],
                "command={command} profile={profile}"
            );
            assert_eq!(s.mode, "default", "command={command} profile={profile}");
            assert_eq!(s.environment.len(), 10, "must not expand env allowlist");
            assert!(!s.environment.iter().any(|v| v == "PI_PROFILE"));
        }
    }
    Ok(())
}

#[test]
fn omp_legacy_case_insensitive_exact_env_upgrades_while_custom_configs_stay_intact() -> Check {
    let case_env = [
        "anthropic_api_key",
        "ANTHROPIC_OAUTH_TOKEN",
        "openai_api_key",
        "GEMINI_API_KEY",
        "OPENROUTER_API_KEY",
        "XAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "PI_CONFIG_DIR",
        "PI_CODING_AGENT_DIR",
        "omp_profile",
    ];
    let upgraded: ConfigFile =
        serde_json::from_value(omp_config("/opt/homebrew/bin/omp", &case_env))?;
    let s = upgraded.acp_settings(Some("omp"), "default")?;
    assert_eq!(s.arguments, vec!["acp", "--approval-mode", "always-ask"]);
    assert_eq!(s.mode, "default");

    let superset_env = [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_OAUTH_TOKEN",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "OPENROUTER_API_KEY",
        "XAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "PI_CONFIG_DIR",
        "PI_CODING_AGENT_DIR",
        "OMP_PROFILE",
        "CUSTOM_KEY",
    ];
    let custom_cases = [
        omp_config("/usr/local/bin/my-omp", &OMP_STOCK_ENV),
        omp_config("./bin/omp", &OMP_STOCK_ENV),
        omp_config("/usr/local/bin/omp", &superset_env),
        omp_config("/usr/local/bin/omp", &["ANTHROPIC_API_KEY"]),
    ];
    for (idx, raw) in custom_cases.into_iter().enumerate() {
        let cfg: ConfigFile = serde_json::from_value(raw)?;
        let settings = cfg.acp_settings(Some("omp"), "default")?;
        assert_eq!(
            settings.arguments,
            vec!["acp"],
            "case {idx} must stay intact"
        );
        assert!(settings.mode.is_empty(), "case {idx} must keep empty mode");
    }
    Ok(())
}
