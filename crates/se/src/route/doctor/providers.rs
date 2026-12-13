//! Provider CLI, configured harness, and Codex MCP-entry checks.
//! One ready provider or harness is enough to launch; a missing built-in CLI is
//! not applicable when another is ready.
use super::{CheckFix, CheckState, DiagnosisCheck};
use crate::config::{Loaded, Origin};
use se_config::config_policy::ConfigFile;
use se_core::harness_selection::catalog;
use se_host::{
    adoption::Kind,
    provider_cli::{self, CliState, HarnessState},
    provider_mcp::codex_transport::{self, Observation, Severity, UserEntryStatus},
};
use se_types::RenderCx;

pub(super) fn checks(
    config: &Loaded<ConfigFile>,
    expected_home: &std::path::Path,
    at: &str,
) -> Vec<DiagnosisCheck> {
    let config_file = match &config.origin {
        Origin::File(path) => Some(path.as_path()),
        Origin::BuiltIn => None,
    };
    let states: Vec<_> = Kind::ALL
        .into_iter()
        .map(|kind| (kind, provider_cli::observe(&config.value, kind)))
        .collect();
    let harness_states: Vec<_> = config
        .value
        .harnesses
        .keys()
        .map(|name| {
            (
                name.clone(),
                provider_cli::observe_harness(&config.value, Some(name), config_file),
            )
        })
        .collect();
    let legacy_acp = config
        .value
        .providers
        .acp
        .command
        .as_ref()
        .map(|_| provider_cli::observe_harness(&config.value, None, config_file));
    let codex_ready = states
        .iter()
        .any(|(kind, state)| *kind == Kind::Codex && matches!(state, CliState::Ready { .. }));
    let any_ready = states
        .iter()
        .any(|(_, state)| matches!(state, CliState::Ready { .. }))
        || harness_states
            .iter()
            .any(|(_, state)| matches!(state, HarnessState::Ready { .. }))
        || matches!(legacy_acp, Some(HarnessState::Ready { .. }));
    let mut checks: Vec<_> = states
        .into_iter()
        .map(|(kind, state)| cli(kind, state, any_ready, at))
        .collect();
    let presets = catalog::presets().ok();
    for (name, state) in harness_states {
        let setup_url = presets
            .and_then(|map| map.get(&name))
            .map(|preset| preset.setup_url.as_str());
        checks.push(harness(&name, state, setup_url, at));
    }
    if let Some(state) = legacy_acp {
        checks.push(harness("acp", state, None, at));
    }
    checks.push(codex_mcp(codex_ready, expected_home, at));
    checks
}

fn harness(name: &str, state: HarnessState, setup_url: Option<&str>, at: &str) -> DiagnosisCheck {
    let id = format!("harness.{name}");
    let title = format!("Configured harness `{name}`");
    let mut value = super::check(&id, &title, CheckState::Ok, String::new(), at);
    value.expected = Some(
        "Configured native executable (and any script entrypoint) is present and runnable".into(),
    );
    match state {
        HarnessState::Ready {
            executable,
            entrypoint,
        } => {
            value.observed = Some(match entrypoint {
                Some(script) => format!(
                    "Ready at {} (entrypoint {})",
                    executable.display(),
                    script.display()
                ),
                None => format!("Ready at {}", executable.display()),
            });
        }
        HarnessState::Missing { command } => {
            value.state = CheckState::Failed;
            value.observed = Some(format!(
                "Configured command `{command}` was not found on PATH or at its absolute path"
            ));
            let install = setup_url
                .map(|url| format!(" Follow setup instructions at {url}, or"))
                .unwrap_or_default();
            value.fix = Some(text(format!(
                "Install the `{name}` CLI so `{command}` is runnable.{install} update [harnesses.{name}].command in config.toml, then rerun se doctor."
            )));
        }
        HarnessState::Refused(error) => {
            value.state = CheckState::Failed;
            value.observed = Some(error.body.message());
            value.code = Some(error.code().as_str().into());
            let remedy = error.body.remedy(&RenderCx::default()).ok();
            value.fix = Some(text(remedy.map_or_else(
                || format!("Fix [harnesses.{name}] in config.toml, then rerun se doctor."),
                |remedy| remedy.text,
            )));
        }
    }
    value
}

fn cli(kind: Kind, state: CliState, any_ready: bool, at: &str) -> DiagnosisCheck {
    let id = format!("provider.{}", kind.name());
    let title = format!("{} CLI", kind.label());
    let mut value = super::check(&id, &title, CheckState::Ok, String::new(), at);
    value.expected = Some(format!(
        "Installed, meeting the version StateEngine launches with ({})",
        provider_cli::minimum(kind)
    ));
    match state {
        CliState::Ready {
            executable,
            version,
        } => {
            value.observed = Some(format!("{version} at {}", executable.display()));
        }
        CliState::Missing => {
            // One signed-in provider is enough; the other is only needed to launch with it.
            value.state = if any_ready {
                CheckState::NotApplicable
            } else {
                CheckState::Failed
            };
            value.observed = Some(format!("`{}` was not found on PATH", kind.name()));
            value.fix = Some(text(format!(
                "Install {} {} or newer, sign in, then rerun se doctor.",
                kind.label(),
                provider_cli::minimum(kind)
            )));
        }
        CliState::Refused(error) => {
            value.state = CheckState::Failed;
            value.observed = Some(error.body.message());
            value.code = Some(error.code().as_str().into());
            let remedy = error.body.remedy(&RenderCx::default()).ok();
            value.fix = Some(text(remedy.map_or_else(
                || {
                    format!(
                        "Install {} {} or newer.",
                        kind.label(),
                        provider_cli::minimum(kind)
                    )
                },
                |remedy| remedy.text,
            )));
        }
    }
    value
}

fn codex_mcp(codex_ready: bool, expected_home: &std::path::Path, at: &str) -> DiagnosisCheck {
    let mut value = super::check(
        "provider.codex_mcp",
        "Codex MCP entry",
        CheckState::Ok,
        String::new(),
        at,
    );
    value.expected = Some(
        "The Codex user configuration file is readable and its `[mcp_servers.stateengine]` table sets one transport for this home with a runnable executable; no project configuration file overrides that server"
            .into(),
    );
    let observed = std::env::current_dir()
        .map_err(|error| error.to_string())
        .and_then(|cwd| codex_transport::observe(&cwd).map_err(|error| error.body.message()));
    match observed {
        Ok(observation) => codex_findings(&mut value, &observation, codex_ready, expected_home),
        Err(reason) => {
            value.state = CheckState::Unmeasured;
            value.observed = Some(format!("Codex configuration was not located: {reason}"));
        }
    }
    value
}

fn state_rank(state: CheckState) -> u8 {
    match state {
        CheckState::Failed => 3,
        CheckState::Unmeasured => 2,
        CheckState::Warning => 1,
        CheckState::Ok | CheckState::Skipped | CheckState::NotApplicable => 0,
    }
}

fn same_home(a: &std::path::Path, b: &std::path::Path) -> bool {
    let norm =
        |p: &std::path::Path| se_proc::canonicalize_path(p).unwrap_or_else(|_| p.to_path_buf());
    norm(a) == norm(b)
}

fn quoted_home_arg(expected_home: &std::path::Path) -> String {
    se_core::ops::AgentCommand::home_argument(expected_home)
        .and_then(se_core::ops::AgentCommand::quoted_word)
        .unwrap_or_else(|| format!("<{}>", se_core::ops::AgentCommand::HOME_UNAVAILABLE))
}

fn codex_register_fix(expected_home: &std::path::Path) -> String {
    if crate::bootstrap::default_home()
        .ok()
        .is_some_and(|default| same_home(&default, expected_home))
    {
        return "Run `se init --harness codex` (or `codex mcp add stateengine -- se mcp`) to register StateEngine with Codex.".into();
    }
    let home = quoted_home_arg(expected_home);
    format!(
        "Run `se --home {home} init --harness codex` (or `codex mcp add stateengine -- se --home {home} mcp`) to register StateEngine with Codex for this home."
    )
}

/// Only a valid `[mcp_servers.stateengine]` entry targeting this home is `ok`.
fn codex_findings(
    value: &mut DiagnosisCheck,
    observation: &Observation,
    codex_ready: bool,
    expected_home: &std::path::Path,
) {
    let findings = observation.findings();
    let finding_state = findings
        .iter()
        .map(|f| match f.severity {
            Severity::Blocking | Severity::Problem => CheckState::Failed,
            Severity::UnreadableUser | Severity::Unmeasured => CheckState::Unmeasured,
            Severity::Advisory => CheckState::Warning,
        })
        .max_by_key(|state| state_rank(*state));
    let mut fixes: Vec<String> = findings.into_iter().map(|f| f.text).collect();

    let (base_state, observed, extra_fix) = match observation.user_status() {
        UserEntryStatus::Absent { path } => (
            if codex_ready {
                CheckState::Warning
            } else {
                CheckState::NotApplicable
            },
            format!(
                "No Codex configuration file exists at {} (no `[mcp_servers.stateengine]` entry)",
                path.display()
            ),
            codex_ready.then(|| codex_register_fix(expected_home)),
        ),
        UserEntryStatus::NoEntry { path } => (
            CheckState::Warning,
            format!(
                "{} exists, but has no `[mcp_servers.stateengine]` entry",
                path.display()
            ),
            Some(codex_register_fix(expected_home)),
        ),
        UserEntryStatus::Unreadable { path, reason } => (
            CheckState::Unmeasured,
            format!("{} could not be read ({reason})", path.display()),
            None,
        ),
        UserEntryStatus::Malformed { path, reason } => (
            CheckState::Failed,
            format!(
                "{} has a malformed `[mcp_servers.stateengine]` entry ({reason})",
                path.display()
            ),
            None,
        ),
        UserEntryStatus::Present { path, home } => {
            codex_present_status(&path, home.as_deref(), expected_home)
        }
    };

    value.observed = Some(observed);
    if let Some(fix) = extra_fix {
        fixes.insert(0, fix);
    }
    value.state = match finding_state {
        Some(found) if state_rank(found) >= state_rank(base_state) => found,
        _ => base_state,
    };
    if !fixes.is_empty() {
        value.fix = Some(text(fixes.join(" ")));
    }
}

fn codex_present_status(
    path: &std::path::Path,
    home: Option<&std::path::Path>,
    expected_home: &std::path::Path,
) -> (CheckState, String, Option<String>) {
    let mismatch = match home {
        Some(configured) if configured.is_dir() && !same_home(configured, expected_home) => {
            Some(format!("--home {}", configured.display()))
        }
        None if crate::bootstrap::default_home()
            .ok()
            .is_some_and(|default| !same_home(&default, expected_home)) =>
        {
            Some("the default home".into())
        }
        _ => None,
    };
    if let Some(target) = mismatch {
        return (
            CheckState::Warning,
            format!(
                "{} registers `[mcp_servers.stateengine]` for {target}, not this home ({})",
                path.display(),
                expected_home.display()
            ),
            Some(format!(
                "To use Codex with this home, run `codex mcp remove stateengine` and then `se --home {} init --harness codex`.",
                quoted_home_arg(expected_home)
            )),
        );
    }
    (
        CheckState::Ok,
        format!("{} configures `[mcp_servers.stateengine]`", path.display()),
        None,
    )
}

fn text(text: String) -> CheckFix {
    CheckFix {
        text,
        command: None,
        argv: None,
    }
}
