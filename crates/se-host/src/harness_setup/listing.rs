//! Every harness an owner can choose: how each one is launched, whether it is
//! installed, and whether this machine's host can launch it at all.
use super::live::resolve_preset;
use se_config::config_policy::{ConfigFile, harness::HarnessDescriptor};
use se_core::{
    harness_selection::catalog,
    ops::{
        HarnessAvailability, HarnessEntryKind, HarnessLaunchView, HarnessListEntry,
        HarnessListOutput, HarnessPermissionView,
    },
};
use se_types::{Detail, Provider, Result};
use std::path::{Path, PathBuf};

/// Serve the owner's `harness.list` from the host's current configuration.
#[cfg(feature = "listener")]
pub(crate) async fn execute(
    context: &crate::runtime::ExecutionContext,
    admission: &se_store::Admission,
    deadline: &crate::client::lease::Deadline,
) -> Result<crate::runtime::ExecutedCall> {
    super::live::require_owner(admission, "harness.list")?;
    let output = super::publish::run_live_config(context, deadline, |state_dir, live, custody| {
        live.refresh_from_disk(state_dir, custody)?;
        let (configuration, file) = live.snapshot_with_file()?;
        list_harnesses(&configuration.unwrap_or_default(), file.as_deref())
    })
    .await?;
    Ok(crate::runtime::ExecutedCall {
        host_phases: Default::default(),
        output: output.into(),
        write_timings: None,
        committed: None,
        reply_committed: None,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}

/// List built-in providers, configured harnesses, and unconfigured catalog
/// presets with executable detection status.
pub fn list_harnesses(
    configuration: &ConfigFile,
    config_file: Option<&Path>,
) -> Result<HarnessListOutput> {
    configuration.validate()?;
    let presets = catalog::presets()?;
    let mut harnesses = Vec::new();
    for reg in se_types::HARNESS_REGISTRY {
        if !reg.selectable || (!cfg!(feature = "grapt") && reg.provider == Provider::Grapt) {
            continue;
        }
        harnesses.push(entry(
            Listed {
                name: reg.provider.id(),
                title: reg.selection_title,
                kind: HarnessEntryKind::Builtin,
                provider: reg.provider,
                command: configuration.provider_command(reg.provider),
                descriptor: None,
                setup_url: None,
            },
            probe_provider(configuration, reg.provider, config_file, None),
        ));
    }
    for (name, descriptor) in &configuration.harnesses {
        let preset = presets.get(name);
        harnesses.push(entry(
            Listed {
                name,
                title: preset.map_or(name.as_str(), |p| p.title.as_str()),
                kind: HarnessEntryKind::Configured,
                provider: Provider::Acp,
                command: &descriptor.command,
                descriptor: Some(descriptor),
                setup_url: preset.map(|p| p.setup_url.as_str()),
            },
            probe_provider(configuration, Provider::Acp, config_file, Some(name)),
        ));
    }
    for (name, preset) in presets {
        if configuration.harnesses.contains_key(name) {
            continue;
        }
        harnesses.push(entry(
            Listed {
                name,
                title: &preset.title,
                kind: HarnessEntryKind::Preset,
                provider: Provider::Acp,
                command: &preset.descriptor.command,
                descriptor: Some(&preset.descriptor),
                setup_url: Some(&preset.setup_url),
            },
            probe_preset(configuration, name, preset),
        ));
    }
    let acp_command = configuration.provider_command(Provider::Acp);
    if configuration.acp.harness.is_none() && !acp_command.is_empty() {
        harnesses.push(entry(
            Listed {
                name: Provider::Acp.id(),
                title: Provider::Acp.registration().selection_title,
                kind: HarnessEntryKind::Configured,
                provider: Provider::Acp,
                command: acp_command,
                descriptor: None,
                setup_url: None,
            },
            probe_provider(configuration, Provider::Acp, config_file, None),
        ));
    }
    Ok(HarnessListOutput {
        configuration: config_file.map(|path| path.display().to_string()),
        harnesses,
    })
}

/// One harness as its registry, configuration or catalogue names it.
struct Listed<'a> {
    name: &'a str,
    title: &'a str,
    kind: HarnessEntryKind,
    provider: Provider,
    command: &'a str,
    /// Absent for a built-in provider, which StateEngine launches itself.
    descriptor: Option<&'a HarnessDescriptor>,
    setup_url: Option<&'a str>,
}

fn entry(listed: Listed<'_>, probe: Probe) -> HarnessListEntry {
    let unsupported_reason = host_refusal(listed.provider);
    HarnessListEntry {
        name: listed.name.into(),
        title: listed.title.into(),
        kind: listed.kind,
        provider: listed.provider,
        configured: !matches!(listed.kind, HarnessEntryKind::Preset),
        status: probe.status,
        executable: probe.executable,
        command: Some(listed.command.into()),
        arguments: listed
            .descriptor
            .map(|descriptor| descriptor.arguments.clone())
            .unwrap_or_default(),
        reason: probe.reason,
        setup_url: listed.setup_url.map(Into::into),
        launch: listed.descriptor.map(launch_view).unwrap_or_default(),
        host_supported: unsupported_reason.is_none(),
        unsupported_reason,
    }
}

/// How the descriptor launches, without any environment value: a value the
/// owner wrote into a permission mapping may be a credential.
fn launch_view(descriptor: &HarnessDescriptor) -> HarnessLaunchView {
    let mut environment_keys = descriptor.environment.clone();
    environment_keys.sort();
    environment_keys.dedup();
    HarnessLaunchView {
        driver: Some(descriptor.driver),
        model_arguments: descriptor.model_arguments.clone(),
        model_environment: descriptor.model_environment.clone(),
        environment_keys,
        permissions: descriptor
            .permissions
            .iter()
            .map(|(level, choice)| {
                let view = HarnessPermissionView {
                    arguments: choice.arguments.clone(),
                    environment_keys: choice.environment.keys().cloned().collect(),
                    mode: (!choice.mode.is_empty()).then(|| choice.mode.clone()),
                };
                (level.clone(), view)
            })
            .collect(),
    }
}

/// Why no installation of this provider can be launched by a host on this
/// machine; none when the operating system and build both support it.
fn host_refusal(provider: Provider) -> Option<String> {
    #[cfg(all(
        feature = "listener",
        any(target_os = "linux", target_os = "macos", windows)
    ))]
    let refusal = match provider {
        Provider::Grapt => se_grapt_service::platform_refusal(),
        Provider::Claude | Provider::Codex | Provider::Acp => None,
    }
    .map(|refusal| {
        format!(
            "{}: {}. {}",
            refusal.subject, refusal.reason, refusal.next_step
        )
    });
    #[cfg(not(all(
        feature = "listener",
        any(target_os = "linux", target_os = "macos", windows)
    )))]
    let refusal = {
        let _ = provider;
        Some(UNSUPPORTED_BUILD.into())
    };
    refusal
}

/// What looking for one harness executable found.
struct Probe {
    status: HarnessAvailability,
    executable: Option<String>,
    reason: Option<String>,
}

fn probe_outcome(result: Result<PathBuf>) -> Probe {
    match result {
        Ok(path) => Probe {
            status: HarnessAvailability::Available,
            executable: Some(path.display().to_string()),
            reason: None,
        },
        Err(error) => Probe {
            status: if matches!(error.body.detail(), Detail::ProviderCliNotFound(_)) {
                HarnessAvailability::NotFound
            } else {
                HarnessAvailability::Unavailable
            },
            executable: None,
            reason: Some(error.body.message()),
        },
    }
}

#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
fn probe_provider(
    configuration: &ConfigFile,
    provider: Provider,
    config_file: Option<&Path>,
    harness: Option<&str>,
) -> Probe {
    probe_outcome(crate::resolve_provider_executable(
        configuration,
        provider,
        config_file,
        harness,
    ))
}

#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
const UNSUPPORTED_BUILD: &str = "native harness detection is not supported on this platform";

#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
fn probe_provider(_: &ConfigFile, _: Provider, _: Option<&Path>, _: Option<&str>) -> Probe {
    Probe {
        status: HarnessAvailability::Unavailable,
        executable: None,
        reason: Some(UNSUPPORTED_BUILD.into()),
    }
}

fn probe_preset(base: &ConfigFile, name: &str, preset: &catalog::Preset) -> Probe {
    let mut temp = base.clone();
    temp.harnesses
        .insert(name.into(), preset.descriptor.clone());
    probe_outcome(resolve_preset(&temp, name, preset, None).map(|(executable, _)| executable))
}
