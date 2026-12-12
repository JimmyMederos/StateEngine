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
    provider_mcp::codex_transport::{self, Observation, Severity},
};
use se_types::RenderCx;

pub(super) fn checks(config: &Loaded<ConfigFile>, at: &str) -> Vec<DiagnosisCheck> {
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
    checks.push(codex_mcp(at));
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

fn codex_mcp(at: &str) -> DiagnosisCheck {
    let mut value = super::check(
        "provider.codex_mcp",
        "Codex MCP entry",
        CheckState::Ok,
        String::new(),
        at,
    );
    value.expected = Some(
        "The Codex user configuration file is readable and its `stateengine` MCP server sets one transport, with a home and executable that exist; no project configuration file defines that server"
            .into(),
    );
    let observed = std::env::current_dir()
        .map_err(|error| error.to_string())
        .and_then(|cwd| codex_transport::observe(&cwd).map_err(|error| error.body.message()));
    match observed {
        Ok(observation) => codex_findings(&mut value, &observation),
        Err(reason) => {
            value.state = CheckState::Unmeasured;
            value.observed = Some(format!("Codex configuration was not located: {reason}"));
        }
    }
    value
}

/// Broken user entry: failed. Unreadable file: unmeasured. Project-file entry: warning.
fn codex_findings(value: &mut DiagnosisCheck, observation: &Observation) {
    let files = observation.files();
    value.observed = Some(if files.is_empty() {
        "No Codex configuration file exists yet".into()
    } else {
        format!(
            "Found {}",
            files
                .iter()
                .map(|file| file.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    });
    let findings = observation.findings();
    let rank = |severity: Severity| match severity {
        Severity::Blocking | Severity::Problem => (3, CheckState::Failed),
        Severity::UnreadableUser | Severity::Unmeasured => (2, CheckState::Unmeasured),
        Severity::Advisory => (1, CheckState::Warning),
    };
    if let Some((_, state)) = findings
        .iter()
        .map(|finding| rank(finding.severity))
        .max_by_key(|(order, _)| *order)
    {
        value.state = state;
        value.fix = Some(text(
            findings
                .into_iter()
                .map(|finding| finding.text)
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
}

fn text(text: String) -> CheckFix {
    CheckFix {
        text,
        command: None,
        argv: None,
    }
}
