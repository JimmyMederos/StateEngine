//! Whether a provider CLI or configured harness is installed and runnable, before any launch.
use crate::adoption::Kind;
use se_config::config_policy::ConfigFile;
use se_types::{Detail, Result, SeError};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const CLAUDE_BUDGET: Duration = Duration::from_secs(5);
const CODEX_BUDGET: Duration = se_harness::codex_rpc::probe::DEFAULT_BUDGET;

/// One provider CLI as launch would find it. A refusal keeps the launch probe's own reason.
pub enum CliState {
    Ready {
        executable: PathBuf,
        version: String,
    },
    Missing,
    Refused(SeError),
}

/// One configured protocol harness (`[harnesses.<name>]` or legacy `[providers.acp]`).
pub enum HarnessState {
    Ready {
        executable: PathBuf,
        entrypoint: Option<PathBuf>,
    },
    Missing {
        command: String,
    },
    Refused(SeError),
}

/// The version floor launch enforces, as `major.minor.patch`.
pub fn minimum(kind: Kind) -> String {
    let (major, minor, patch) = match kind {
        Kind::Claude => se_harness::CLAUDE_MINIMUM_VERSION,
        Kind::Codex => se_harness::CODEX_MINIMUM_VERSION,
    };
    format!("{major}.{minor}.{patch}")
}

pub fn observe(configuration: &ConfigFile, kind: Kind) -> CliState {
    let executable =
        match crate::resolve_provider_executable(configuration, kind.provider().into(), None, None)
        {
            Ok(executable) => executable,
            Err(error) if matches!(error.body.detail(), Detail::ProviderCliNotFound(_)) => {
                return CliState::Missing;
            }
            Err(error) => return CliState::Refused(error),
        };
    match version(&executable, kind) {
        Ok(version) => CliState::Ready {
            executable,
            version,
        },
        Err(error) => CliState::Refused(error),
    }
}

/// Verify a configured protocol harness's executable (and any absolute script
/// entrypoint in its first argument) without spawning the agent.
pub fn observe_harness(
    configuration: &ConfigFile,
    name: Option<&str>,
    configuration_file: Option<&Path>,
) -> HarnessState {
    let (command, first_arg) = match name {
        Some(harness) => match configuration.harnesses.get(harness) {
            Some(descriptor) => (
                descriptor.command.as_str(),
                descriptor.arguments.first().map(String::as_str),
            ),
            None => {
                return HarnessState::Refused(SeError::invalid(
                    "harness",
                    &format!("descriptor {harness:?} is not configured"),
                ));
            }
        },
        None => (
            configuration
                .providers
                .acp
                .command
                .as_deref()
                .unwrap_or_default(),
            configuration.acp.arguments.first().map(String::as_str),
        ),
    };
    let executable = match crate::resolve_provider_executable(
        configuration,
        se_types::Provider::Acp,
        configuration_file,
        name,
    ) {
        Ok(executable) => executable,
        Err(error) if matches!(error.body.detail(), Detail::ProviderCliNotFound(_)) => {
            return HarnessState::Missing {
                command: command.to_owned(),
            };
        }
        Err(error) => return HarnessState::Refused(error),
    };
    let entrypoint = match first_arg {
        Some(arg) if !arg.starts_with('-') && Path::new(arg).is_absolute() => {
            let path = PathBuf::from(arg);
            if let Err(error) = se_proc::file_access::with_readable_regular_file(&path, |_| Ok(()))
            {
                return HarnessState::Refused(se_core::scope::unreadable(
                    "harness entrypoint",
                    &format!("{} is not readable: {error}", path.display()),
                ));
            }
            Some(path)
        }
        _ => None,
    };
    HarnessState::Ready {
        executable,
        entrypoint,
    }
}

/// The same probes launch runs, on a private reactor so no caller runtime is blocked.
fn version(executable: &Path, kind: Kind) -> Result<String> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| {
                        se_core::scope::unreadable("provider version probe", &error.to_string())
                    })?;
                runtime.block_on(async {
                    match kind {
                        Kind::Claude => {
                            se_harness::probe_claude_version(executable, CLAUDE_BUDGET).await
                        }
                        Kind::Codex => {
                            se_harness::codex_rpc::probe::probe(executable, CODEX_BUDGET)
                                .await
                                .map(|probed| probed.version)
                        }
                    }
                })
            })
            .join()
            .map_err(|_| SeError::invalid("provider version probe", "a joined native probe"))?
    })
}
