use super::*;
use crate::client::lease::Deadline;
use se_core::ops::agent_launch::LaunchPlan;
use se_types::{Result, Secret};

pub(super) use se_harness::provider_image::ProviderExecutable;
pub(super) fn resolve_provider_launch(
    configuration: &se_config::config_policy::ConfigFile,
    provider: se_types::Provider,
    selected_file: Option<&std::path::Path>,
    harness: Option<&str>,
) -> Result<ProviderExecutable> {
    if provider == se_types::Provider::Codex && harness.is_none() {
        return provider_command_with(
            configuration.provider_command(provider),
            provider,
            selected_file,
            harness,
            |path| se_harness::provider_image::package_launch(path, provider),
        );
    }
    #[cfg(windows)]
    if provider == se_types::Provider::Acp {
        let command = match harness {
            Some(name) => &configuration.harness(name)?.command,
            None => configuration.provider_command(provider),
        };
        return provider_command_with(command, provider, selected_file, harness, |path| {
            se_harness::provider_image::package_launch(path, provider)
        });
    }
    resolve_provider(configuration, provider, selected_file, harness)
        .map(ProviderExecutable::direct)
}

impl LaunchCoordinator {
    pub(super) async fn probe_launch_command(
        &self,
        harness: &dyn crate::Harness,
        provider: se_types::Provider,
        harness_name: Option<String>,
        deadline: &Deadline,
    ) -> Result<ProviderExecutable> {
        let (configuration, configuration_file) =
            (self.live_configuration(), self.configuration_file.clone());
        let (command, qualification) = self
            .on_pool(deadline, move || {
                let command = resolve_provider_launch(
                    &configuration,
                    provider,
                    configuration_file.as_deref(),
                    harness_name.as_deref(),
                )?;
                // Reuse this existing filesystem job instead of adding queue
                // round trips to the warm qualification path.
                let qualification = if provider == se_types::Provider::Codex {
                    se_proc::native_ipc::ExecutableStamp::observe(&command.executable)
                        .map_err(|e| error("Codex qualification image", e))?
                } else {
                    None
                };
                Ok((command, qualification))
            })
            .await?;
        let request = crate::ProbeRequest {
            kind: harness.kind(),
            command: command.executable.clone(),
        };
        harness
            .probe_direct(
                request,
                qualification,
                call(self.store.generation, deadline)?,
            )
            .await?;
        Ok(command)
    }
}

pub(crate) fn resolve_acp_harness_setup(
    configuration: &se_config::config_policy::ConfigFile,
    selected_file: Option<&std::path::Path>,
    harness: &str,
) -> Result<PathBuf> {
    provider_command_with(
        &configuration.harness(harness)?.command,
        se_types::Provider::Acp,
        selected_file,
        Some(harness),
        |path| se_harness::provider_image::setup_executable(path, Some(se_types::Provider::Acp)),
    )
}

pub fn resolve_provider(
    configuration: &se_config::config_policy::ConfigFile,
    provider: se_types::Provider,
    selected_file: Option<&std::path::Path>,
    harness: Option<&str>,
) -> Result<PathBuf> {
    if let Some(harness) = harness {
        if provider != se_types::Provider::Acp {
            return Err(se_types::SeError::invalid(
                "harness binding",
                "a saved ACP harness must keep its original provider",
            ));
        }
        return resolve_provider_command(
            &configuration.harness(harness)?.command,
            provider,
            selected_file,
            Some(harness),
        );
    }
    if provider == se_types::Provider::Grapt && configuration.provider(provider).command.is_none() {
        if let Some(bundled) = crate::harness::grapt_image::bundle::discover()? {
            return Ok(bundled);
        }
        // An install from before the product rename may expose only its
        // legacy `secode` entry point on PATH. Absence of both keeps the first
        // lookup's install remedy.
        let missing = |found: &Result<PathBuf>| {
            let detail = found.as_ref().err().map(|error| error.body.detail());
            matches!(detail, Some(se_types::Detail::ProviderCliNotFound(_)))
        };
        let command = configuration.provider_command(provider);
        let first = resolve_provider_command(command, provider, selected_file, None);
        if !missing(&first) {
            return first;
        }
        let legacy = resolve_provider_command("secode", provider, selected_file, None);
        return if missing(&legacy) { first } else { legacy };
    }
    resolve_provider_command(
        configuration.provider_command(provider),
        provider,
        selected_file,
        None,
    )
}

pub(super) use se_grapt_service::{call_context as call, wait_wake as wait};
pub(super) fn token(prefix: &str) -> Result<Secret> {
    let random = se_proc::random_secret().map_err(|e| error("session credential entropy", e))?;
    crate::encode_prefixed_token(prefix, random.expose())
}
#[cfg(unix)]
pub(super) fn script_launcher(path: &std::path::Path) -> Result<bool> {
    use std::io::Read;

    let mut file = std::fs::File::open(path).map_err(|e| error("provider launcher", e))?;
    let mut header = [0; 2];
    match file.read_exact(&mut header) {
        Ok(()) => Ok(header == *b"#!"),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(cause) => Err(error("provider launcher", cause)),
    }
}
#[cfg(unix)]
pub(super) fn stabilize_alias(
    mut invocation: crate::ProviderInvocation,
    required: bool,
) -> Result<crate::ProviderInvocation> {
    if !required {
        return Ok(invocation);
    }
    let selected = invocation.executable.to_local()?;
    // A native alias can exec an interpreter after its first image is observed.
    // Keep a stable parent in the owned scope instead of weakening root identity.
    // The fixed program passes separate argv words through "$@"; provider paths,
    // arguments and credentials are never interpolated into shell source.
    let parent =
        se_proc::canonicalize_path("/bin/sh").map_err(|e| error("provider alias supervisor", e))?;
    let mut arguments = vec![
        "-c".into(),
        concat!(
            "exec 3<&0; \"$@\" <&3 3<&- & se_provider_pid=$!; exec 3<&-; ",
            "trap 'kill -TERM \"$se_provider_pid\"; wait \"$se_provider_pid\"; exit $?' TERM; ",
            "trap 'kill -INT \"$se_provider_pid\"; wait \"$se_provider_pid\"; exit $?' INT; ",
            "wait \"$se_provider_pid\"; se_provider_status=$?; trap - TERM INT; exit \"$se_provider_status\""
        ).into(),
        "se-provider-alias".into(),
        selected.into_os_string(),
    ];
    arguments.append(&mut invocation.arguments);
    invocation.executable = NativePath::from_local(parent)?;
    invocation.arguments = arguments;
    Ok(invocation)
}
/// The harness permissions this planned launch enforces, pinned to the exact
/// snapshot resolved at planning time rather than re-reading live configuration.
pub(super) fn launch_permissions(
    plan: &LaunchPlan,
    admission: &se_store::Admission,
) -> se_config::config_policy::LaunchPermissions {
    let force_non_interactive =
        plan.remote.is_some() || matches!(admission.actor, se_store::Actor::Remote(_));
    launch_permissions_for(&plan.resolved, force_non_interactive)
}

fn launch_permissions_for(
    resolved: &se_config::config_policy::ResolvedProfile,
    force_non_interactive: bool,
) -> se_config::config_policy::LaunchPermissions {
    let mut permissions = resolved.launch_permissions();
    if force_non_interactive || resolved.approval == se_config::config_policy::Approval::Never {
        permissions.approval = se_config::config_policy::ApprovalMode::NonInteractive;
    }
    permissions
}

#[derive(Clone, Copy)]
enum DelegationCheck {
    None,
    Local,
    Remote,
}

struct PlannedLaunchSnapshot<'a> {
    profile: &'a se_store::Profile,
    detach: bool,
    resolved: &'a se_config::config_policy::ResolvedProfile,
    git_write: bool,
    reviewed: Option<(
        Option<se_store::Revision>,
        &'a se_types::remote::LaunchReview,
    )>,
    delegation: DelegationCheck,
    is_remote: bool,
}

/// Refuse before reservation if a live configuration reload altered this
/// launch's planned profile permissions, reviewed remote access, or delegation
/// policy (`allow`, `remote_allow`, `max_preset`).
pub(super) fn verify_launch_config_unchanged(
    plan: &LaunchPlan,
    live: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    let reviewed = plan
        .remote_basis
        .as_ref()
        .filter(|_| plan.delegated_from.is_none())
        .map(|basis| {
            let revision = match &plan.control.profile {
                se_types::Read::Present { value } => Some(value.revision),
                _ => None,
            };
            (revision, &basis.review)
        });
    let delegation = if plan
        .remote_basis
        .as_ref()
        .is_some_and(|b| b.child.is_some())
        || plan.delegated_from.is_some()
    {
        DelegationCheck::Remote
    } else if plan.is_delegated() {
        DelegationCheck::Local
    } else {
        DelegationCheck::None
    };
    check_launch_config_unchanged(
        &PlannedLaunchSnapshot {
            profile: &plan.profile,
            detach: plan.input.detach,
            resolved: &plan.resolved,
            git_write: plan.git_write.allowed(),
            reviewed,
            delegation,
            is_remote: plan.remote.is_some(),
        },
        live,
    )
}

fn check_launch_config_unchanged(
    planned: &PlannedLaunchSnapshot<'_>,
    live: &se_config::config_policy::ConfigFile,
) -> Result<()> {
    let provider: se_config::config_policy::Provider = planned.profile.provider.into();
    let live_resolved =
        live.resolve_profile(&planned.profile.named_profile, provider, planned.detach)?;
    live.require_within_max_preset(live_resolved.preset, "agent.launch")?;
    match planned.delegation {
        DelegationCheck::None => (),
        DelegationCheck::Local => {
            se_core::ops::agent::require_delegated_profile(live, planned.profile, false)?;
        }
        DelegationCheck::Remote => {
            se_core::ops::agent::require_delegated_profile(live, planned.profile, true)?;
        }
    }
    let live_git_write = live
        .profiles
        .get(&planned.profile.named_profile)
        .is_some_and(|profile| profile.git_write);
    let drifted = live_resolved != *planned.resolved || live_git_write != planned.git_write;
    let review_drifted = match planned.reviewed {
        Some((Some(revision), review)) => {
            se_core::remote::launch_review(live, revision, planned.profile)? != *review
        }
        Some((None, _)) => true,
        None => false,
    };
    if drifted || review_drifted {
        return Err(se_types::SeError::new(se_types::Detail::StateConflict(
            se_types::details::StateConflict {
                subject: if planned.is_remote {
                    "remote launch"
                } else {
                    "launch permissions"
                }
                .into(),
                reason: "the host configuration changed after this launch was planned, altering the profile's permissions".into(),
                next_step: if planned.is_remote {
                    "Review the updated profile with se remote permissions --name <saved-alias> --launch in a terminal, then retry with a new launch key."
                } else {
                    "Retry the launch so it is planned against the current configuration."
                }
                .into(),
            },
        )));
    }
    Ok(())
}

pub(super) fn policy(plan: &LaunchPlan, home: &std::path::Path) -> Result<se_proc::LaunchPolicy> {
    let scratch = super::files::temporary_directory(home, &plan.session)?;
    if plan.workspace == se_core::ops::agent_launch::LaunchWorkspace::CoordinationHome {
        crate::chief::workdir::prepare(home, &plan.cwd)?;
    }
    Ok(se_proc::LaunchPolicy {
        containment: se_proc::ContainmentRequirement::BestAvailable,
        writes: match plan.resolved.sandbox {
            se_config::config_policy::EffectiveSandbox::ReadOnly => {
                se_proc::WritePolicy::ReadOnly { scratch }
            }
            se_config::config_policy::EffectiveSandbox::WorkspaceWrite => {
                se_proc::WritePolicy::Workspace {
                    roots: super::git_workspace::roots(
                        plan.cwd.to_local()?,
                        plan.git_write.allowed(),
                    )?,
                    scratch,
                }
            }
            se_config::config_policy::EffectiveSandbox::Bypass => {
                se_proc::WritePolicy::NamedUnrestricted {
                    profile: plan.profile.named_profile.clone(),
                }
            }
        },
        network: if plan.resolved.network {
            se_proc::NetworkPolicy::Allow
        } else {
            se_proc::NetworkPolicy::Offline
        },
        hardening: se_proc::OptionalHardening::Off,
    })
}

// Every provider and launch surface uses the same native scratch grant. Inherit
// the owner's temp location only when its named profile explicitly bypasses it.
pub(super) fn route_temporary_files(
    environment: &mut se_proc::Environment,
    policy: &se_proc::LaunchPolicy,
) {
    let scratch = match &policy.writes {
        se_proc::WritePolicy::ReadOnly { scratch }
        | se_proc::WritePolicy::Workspace { scratch, .. } => scratch,
        se_proc::WritePolicy::NamedUnrestricted { .. } => return,
    };
    environment.entries.retain(|(key, _)| {
        !["TMPDIR", "TMP", "TEMP"].contains(&key.to_string_lossy().to_ascii_uppercase().as_str())
    });
    for key in ["TMPDIR", "TMP", "TEMP"] {
        environment
            .entries
            .push((key.into(), scratch.as_os_str().to_owned()));
    }
}

#[cfg(unix)]
pub(super) fn resolve_command(command: &str) -> Result<PathBuf> {
    let found = find_command(command, |path| {
        se_harness::provider_image::native_executable(path, None)
    })?
    .ok_or_else(|| {
        se_core::scope::unreadable(
            "provider executable",
            "configured command was not found in absolute PATH entries",
        )
    })?;
    se_proc::canonicalize_path(found).map_err(|e| error("provider executable", e))
}

pub(super) fn resolve_provider_command(
    command: &str,
    provider: se_types::Provider,
    configuration_file: Option<&std::path::Path>,
    harness: Option<&str>,
) -> Result<PathBuf> {
    provider_command_with(command, provider, configuration_file, harness, |path| {
        se_harness::provider_image::native_executable(path, Some(provider))
    })
}

fn provider_command_with<T>(
    command: &str,
    provider: se_types::Provider,
    configuration_file: Option<&std::path::Path>,
    harness: Option<&str>,
    native: impl FnMut(&std::path::Path) -> std::io::Result<Option<T>>,
) -> Result<T> {
    let (name, title, install) = match provider {
        se_types::Provider::Codex => ("codex", "Codex", "https://developers.openai.com/codex/cli"),
        se_types::Provider::Claude => (
            "claude",
            "Claude Code",
            "https://code.claude.com/docs/en/setup",
        ),
        se_types::Provider::Acp => (
            harness.unwrap_or("acp"),
            "ACP harness",
            "the selected harness installation instructions",
        ),
        se_types::Provider::Grapt => ("grapt", "Grapt", "the Grapt installation instructions"),
    };
    let destination = match configuration_file {
        Some(path) => format!("configuration file {}", path.display()),
        None => "the host application's provider configuration".into(),
    };
    let text = if provider == se_types::Provider::Acp {
        let (command_table, argument_table) = harness.map_or_else(
            || ("providers.acp".into(), "acp".into()),
            |name| (format!("harnesses.{name}"), format!("harnesses.{name}")),
        );
        format!(
            "Configured protocol command: {command:?}. In {destination}, set [{command_table}].command to the native executable's absolute path. For a script-installed agent, set command to its native interpreter's absolute path and put the agent script's absolute path first in [{argument_table}].arguments, followed by its documented protocol arguments. Script shims are not native images. Restart this home's runtime with the same configuration selection, then retry launch."
        )
    } else {
        format!(
            "Configured {title} command: {command:?}. Install {title} using {install}, or set command to its native executable's absolute path under [providers.{name}] in {destination}. Restart this home's runtime from your owner terminal with the same configuration selection after changing PATH or configuration, then retry the launch."
        )
    };
    let help = se_types::Remedy {
        text,
        command: Some(se_types::Cmd::Manual),
    };
    let with_help = |mut error: se_types::SeError| {
        error.body = error.body.with_remedy(help.clone());
        error
    };
    match find_command(command, native) {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(with_help(se_types::SeError::new(
            se_types::Detail::ProviderCliNotFound(se_types::details::ProviderCliNotFound {
                provider: name.into(),
                searched: vec![command.into()],
            }),
        ))),
        Err(error) => Err(with_help(error)),
    }
}

fn find_command<T>(
    command: &str,
    mut native: impl FnMut(&std::path::Path) -> std::io::Result<Option<T>>,
) -> Result<Option<T>> {
    let path = PathBuf::from(command);
    if path.is_absolute() {
        return native(&path).map_err(|e| error("provider executable", e));
    }
    if path.components().count() != 1 {
        return Err(se_types::SeError::invalid(
            "provider command",
            "an absolute path or executable name resolved through the host's explicit PATH",
        ));
    }
    let paths = std::env::var_os("PATH").ok_or_else(|| {
        se_core::scope::unreadable(
            "provider executable",
            "PATH is absent from the host's admitted environment",
        )
    })?;
    let mut unreadable = None;
    for directory in std::env::split_paths(&paths) {
        if !directory.is_absolute() {
            continue;
        }
        match native(&directory.join(command)) {
            Ok(Some(candidate)) => {
                // Multicall launchers select the provider through argv[0].
                // Image identity is still observed by the native process arena.
                return Ok(Some(candidate));
            }
            Ok(None) => (),
            Err(error) if unreadable.is_none() => unreadable = Some(error),
            Err(_) => (),
        }
    }
    match unreadable {
        Some(cause) => Err(error("provider executable", cause)),
        None => Ok(None),
    }
}
pub(super) fn view(
    root: &se_proc::ProcessIdentity,
    deadline: std::time::Instant,
) -> Result<se_core::ops::ProcessView> {
    let born = se_proc::observe_process_birth(root, deadline)
        .map_err(|e| error("provider process birth", e))?;
    Ok(se_core::ops::ProcessView {
        pid: root.pid.0,
        started_at: se_core::ops::receipt::timestamp(born.unix_micros())?,
        exe: root.image.to_string_lossy().into_owned(),
        machine_id: root.machine.to_string(),
    })
}
/// Pin the provider's birth at launch. A provider that already exited is
/// witnessed as exited, not as an unreadable identity: its harness owns the
/// user-facing diagnosis for that class of failure.
pub(super) fn view_at_launch(
    root: &se_proc::ProcessIdentity,
    deadline: std::time::Instant,
) -> Result<Option<se_core::ops::ProcessView>> {
    match se_proc::observe_process_birth(root, deadline) {
        Ok(born) => Ok(Some(se_core::ops::ProcessView {
            pid: root.pid.0,
            started_at: se_core::ops::receipt::timestamp(born.unix_micros())?,
            exe: root.image.to_string_lossy().into_owned(),
            machine_id: root.machine.to_string(),
        })),
        Err(cause)
            if cause.code == se_proc::ProcErrorCode::IdentityChanged
                && matches!(
                    *cause.detail,
                    se_proc::ProcErrorDetail::Identity { found: None, .. }
                ) =>
        {
            Ok(None)
        }
        Err(cause) => Err(error("provider process birth", cause)),
    }
}

/// The coordination folder a Chief of Staff launch pins, as owned inputs for
/// the blocking pool: the data home and the planned folder.
pub(super) fn chief_folder(
    plan: &LaunchPlan,
    home: &std::path::Path,
) -> Option<(std::path::PathBuf, se_types::NativePath)> {
    (plan.workspace == se_core::ops::agent_launch::LaunchWorkspace::CoordinationHome)
        .then(|| (home.to_owned(), plan.cwd.clone()))
}

/// Native preparation, after pinning a Chief of Staff launch's coordination
/// folder checked again just before it, so its exec is checked against it.
/// Blocking; the caller runs it on its pool.
pub(super) fn prepare_native(
    native: &NativeProcessRuntime,
    reservation: se_proc::LaunchReservation,
    spec: se_proc::LaunchSpec,
    folder: Option<(std::path::PathBuf, se_types::NativePath)>,
) -> Result<(
    se_proc::PreparedScope,
    Option<crate::chief::workdir::PreparedDir>,
)> {
    let folder = folder
        .map(|(home, cwd)| crate::chief::workdir::prepare(&home, &cwd))
        .transpose()?;
    let prepared = native
        .prepare_launch(reservation, spec)
        .map_err(super::prepare_error)?;
    Ok((prepared, folder))
}

/// The pinned coordination folder a Chief of Staff launch's paused root must
/// be in when it is authorized to exec, with that root's PID.
pub(super) fn cwd_check(
    work: &super::owned::Work,
    root: &se_proc::RootCheckpoint,
) -> Option<(crate::chief::workdir::PreparedDir, u32)> {
    let folder = work.launch.chief_folder.clone();
    folder.map(|prepared| (prepared, root.pre_exec.pid.0))
}

/// Let the paused root exec, after `check` proves its working directory.
pub(super) fn authorize_exec(
    native: &NativeProcessRuntime,
    ticket: &se_proc::LaunchTicket,
    check: Option<(crate::chief::workdir::PreparedDir, u32)>,
) -> Result<()> {
    if let Some((prepared, pid)) = check {
        crate::chief::workdir::verify_child(&prepared, pid)?;
    }
    native
        .authorize_exec(ticket)
        .map_err(|e| error("exec authorization", e))
}

#[cfg(test)]
mod pinned_permission_tests {
    use super::*;
    use se_config::config_policy::{
        ApprovalMode, ConfigFile, EffectiveSandbox, Preset, Profile as ConfigProfile,
    };
    use se_store::{PermissionProfile, Profile, Provider, Revision};
    use se_types::Detail;

    #[test]
    fn launch_preparation_pins_planned_permissions_and_refuses_config_drift() -> Result<()> {
        let mut planned_cfg = ConfigFile::default();
        planned_cfg
            .profiles
            .insert("worker".into(), ConfigProfile::for_preset(Preset::Default));
        planned_cfg
            .delegation
            .remote_allow
            .push(se_config::config_policy::DelegationAllowEntry {
                provider: se_config::config_policy::Provider::Claude,
                profile: "worker".into(),
            });
        let profile = Profile {
            provider: Provider::Claude,
            named_profile: "worker".into(),
            permission: PermissionProfile::WorkspaceWrite,
            provider_settings: Default::default(),
            harness: None,
            model: None,
            effort: None,
            external: false,
        };
        let resolved = planned_cfg.resolve_profile("worker", profile.provider.into(), true)?;
        let revision = Revision {
            value: std::num::NonZeroU64::MIN,
        };
        let review = se_core::remote::launch_review(&planned_cfg, revision, &profile)?;
        let snapshot = PlannedLaunchSnapshot {
            profile: &profile,
            detach: true,
            resolved: &resolved,
            git_write: false,
            reviewed: Some((Some(revision), &review)),
            delegation: DelegationCheck::Remote,
            is_remote: true,
        };
        check_launch_config_unchanged(&snapshot, &planned_cfg)?;

        let perms = launch_permissions_for(&resolved, true);
        assert_eq!(perms.preset, Preset::Default);
        assert!(!perms.network);
        assert_eq!(perms.approval, ApprovalMode::NonInteractive);
        assert_eq!(resolved.sandbox, EffectiveSandbox::WorkspaceWrite);

        for broaden in [
            ConfigProfile {
                network: true,
                ..ConfigProfile::for_preset(Preset::Default)
            },
            ConfigProfile {
                preset: Some(Preset::Full),
                ..ConfigProfile::for_preset(Preset::Default)
            },
            ConfigProfile {
                git_write: true,
                ..ConfigProfile::for_preset(Preset::Default)
            },
            ConfigProfile::for_preset(Preset::Full),
        ] {
            let mut drifted = planned_cfg.clone();
            drifted.profiles.insert("worker".into(), broaden);
            let Some(err) = check_launch_config_unchanged(&snapshot, &drifted).err() else {
                return Err(error("config drift", "config drift must refuse"));
            };
            assert!(
                matches!(err.body.detail(), Detail::StateConflict(_)),
                "unexpected drift refusal: {}",
                err.body.message()
            );
        }
        // Revoking remote_allow or lowering [delegation].max_preset must refuse before reservation.
        let mut revoked_allow = planned_cfg.clone();
        revoked_allow.delegation.remote_allow.clear();
        assert!(
            check_launch_config_unchanged(&snapshot, &revoked_allow).is_err(),
            "revoked remote_allow must refuse before reservation"
        );
        let mut lowered_max = planned_cfg.clone();
        lowered_max.delegation.max_preset = Some(Preset::Locked);
        assert!(
            check_launch_config_unchanged(&snapshot, &lowered_max).is_err(),
            "lowered max_preset must refuse before reservation"
        );
        Ok(())
    }
}

#[cfg(test)]
mod temporary_environment_tests {
    use super::*;
    use se_proc::{Environment, LaunchPolicy, NetworkPolicy, OptionalHardening, WritePolicy};

    #[test]
    fn every_sandboxed_surface_replaces_all_temp_spellings_and_keeps_named_bypass() {
        let scratch = PathBuf::from("launch-scratch");
        for writes in [
            WritePolicy::ReadOnly {
                scratch: scratch.clone(),
            },
            WritePolicy::Workspace {
                roots: vec![PathBuf::from("project")],
                scratch: scratch.clone(),
            },
            WritePolicy::NamedUnrestricted {
                profile: "operator-bypass".into(),
            },
        ] {
            let bypass = matches!(writes, WritePolicy::NamedUnrestricted { .. });
            let mut environment = Environment {
                entries: vec![
                    ("TMPDIR".into(), "outside-one".into()),
                    ("Temp".into(), "outside-two".into()),
                    ("tmp".into(), "outside-three".into()),
                    ("PATH".into(), "provider-path".into()),
                ],
            };
            let before = environment.entries.clone();
            route_temporary_files(
                &mut environment,
                &LaunchPolicy {
                    containment: se_proc::ContainmentRequirement::BestAvailable,
                    writes,
                    network: NetworkPolicy::Offline,
                    hardening: OptionalHardening::Off,
                },
            );
            if bypass {
                assert_eq!(environment.entries, before);
            } else {
                assert_eq!(environment.entries.len(), 4);
                for key in ["TMPDIR", "TMP", "TEMP"] {
                    assert!(
                        environment
                            .entries
                            .iter()
                            .any(|(name, value)| name == key && value == scratch.as_os_str())
                    );
                }
                assert!(
                    environment
                        .entries
                        .iter()
                        .any(|(key, value)| key == "PATH" && value == "provider-path")
                );
            }
        }
    }
}
