//! Shared harness preset preparation, listing, and owner-only live config reload.
#[cfg(feature = "listener")]
pub(crate) use super::config_reload::{CONFIG_LIMIT, LiveConfig};
#[cfg(feature = "listener")]
use crate::runtime::{BlockingClass, ExecutedCall, ExecutionContext, HostedInput};
#[cfg(feature = "listener")]
use crate::{client::lease::Deadline, state_files::Files};
#[cfg(feature = "listener")]
use se_config::config_policy::harness::{Driver, PermissionChoice};
use se_config::config_policy::{Approval, ConfigFile, Profile, harness::HarnessDescriptor};
#[cfg(feature = "listener")]
use se_core::ops::{HarnessAdd, HarnessAddOutput, inputs::Validate};
#[cfg(feature = "listener")]
use se_core::store_error::store_error;
use se_core::{
    harness_selection::catalog,
    ops::{HarnessAvailability, HarnessEntryKind, HarnessListEntry, HarnessListOutput},
    scope,
};
#[cfg(feature = "listener")]
use se_store::{Actor, Admission, Scope, StateFiles};
use se_types::{Detail, Provider, Result, SeError};
#[cfg(feature = "listener")]
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[cfg(feature = "listener")]
pub(crate) fn needs_reload(input: &HostedInput, admission: &Admission) -> bool {
    let owner = matches!(admission.actor, Actor::Human(_)) && admission.session.is_none();
    match input {
        HostedInput::Operation(se_core::ops::AnyOp::AgentCreate(op)) => {
            owner && op.harness.is_some()
        }
        HostedInput::Operation(se_core::ops::AnyOp::DelegateStart(op)) => {
            op.harness.is_some() && (owner || matches!(admission.actor, Actor::Agent(_)))
        }
        _ => false,
    }
}

#[cfg(feature = "listener")]
fn require_owner(admission: &Admission, op: &'static str) -> Result<()> {
    if matches!(&admission.actor, Actor::Human(_)) && admission.session.is_none() {
        return Ok(());
    }
    Err(SeError::new(Detail::OwnerRequired(
        se_types::details::OwnerRequired { op: op.into() },
    )))
}

/// Prepare a catalog preset into an in-memory `ConfigFile`.
pub fn prepare_preset(
    base: &ConfigFile,
    name: &str,
    provider: Option<Provider>,
    config_file: Option<&Path>,
) -> Result<Option<(ConfigFile, HarnessDescriptor, bool)>> {
    prepare_preset_with_profile(base, name, provider, config_file, None)
}

pub fn prepare_preset_with_profile(
    base: &ConfigFile,
    name: &str,
    provider: Option<Provider>,
    config_file: Option<&Path>,
    fixed_profile: Option<&str>,
) -> Result<Option<(ConfigFile, HarnessDescriptor, bool)>> {
    if base.harnesses.contains_key(name) {
        return Ok(None);
    }
    let Some(preset) = catalog::presets()?.get(name) else {
        return Ok(None);
    };
    if provider.is_some_and(|explicit| explicit != Provider::Acp) {
        return Err(SeError::invalid(
            "harness provider",
            "this named harness uses provider acp; select --provider acp or omit --provider",
        ));
    }
    let mut updated = base.clone();
    let mut descriptor = preset.descriptor.clone();
    if !descriptor.permissions.contains_key("default") {
        return Err(SeError::invalid(
            "harness catalogue",
            "an announced native permission default",
        ));
    }
    let profile_changed = match fixed_profile {
        Some(_) => false,
        None => protocol_profile(&mut updated)?.1,
    };
    updated.harnesses.insert(name.into(), descriptor.clone());
    updated.validate()?;
    let (executable, script) = resolve_preset(&updated, name, preset, config_file)?;
    descriptor.command = executable
        .to_str()
        .ok_or_else(|| SeError::invalid("harness executable", "a UTF-8 native path"))?
        .into();
    if let Some(script) = script {
        descriptor.arguments.insert(
            0,
            script
                .to_str()
                .ok_or_else(|| SeError::invalid("harness package entry", "a UTF-8 native path"))?
                .into(),
        );
    }
    updated.harnesses.insert(name.into(), descriptor.clone());
    updated.validate()?;
    Ok(Some((updated, descriptor, profile_changed)))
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
        let (status, executable, reason) =
            probe_provider(configuration, reg.provider, config_file, None);
        harnesses.push(HarnessListEntry {
            name: reg.provider.id().into(),
            title: reg.selection_title.into(),
            kind: HarnessEntryKind::Builtin,
            provider: reg.provider,
            configured: true,
            status,
            executable,
            command: Some(configuration.provider_command(reg.provider).into()),
            arguments: Vec::new(),
            reason,
            setup_url: None,
        });
    }
    for (name, desc) in &configuration.harnesses {
        let preset = presets.get(name);
        let (status, executable, reason) =
            probe_provider(configuration, Provider::Acp, config_file, Some(name));
        harnesses.push(HarnessListEntry {
            name: name.clone(),
            title: preset.map_or_else(|| name.clone(), |p| p.title.clone()),
            kind: HarnessEntryKind::Configured,
            provider: Provider::Acp,
            configured: true,
            status,
            executable,
            command: Some(desc.command.clone()),
            arguments: desc.arguments.clone(),
            reason,
            setup_url: preset.map(|p| p.setup_url.clone()),
        });
    }
    for (name, preset) in presets {
        if configuration.harnesses.contains_key(name) {
            continue;
        }
        let (status, executable, reason) = probe_preset(configuration, name, preset);
        harnesses.push(HarnessListEntry {
            name: name.clone(),
            title: preset.title.clone(),
            kind: HarnessEntryKind::Preset,
            provider: Provider::Acp,
            configured: false,
            status,
            executable,
            command: Some(preset.descriptor.command.clone()),
            arguments: preset.descriptor.arguments.clone(),
            reason,
            setup_url: Some(preset.setup_url.clone()),
        });
    }
    if configuration.acp.harness.is_none()
        && !configuration.provider_command(Provider::Acp).is_empty()
    {
        let (status, executable, reason) =
            probe_provider(configuration, Provider::Acp, config_file, None);
        harnesses.push(HarnessListEntry {
            name: Provider::Acp.id().into(),
            title: Provider::Acp.registration().selection_title.into(),
            kind: HarnessEntryKind::Configured,
            provider: Provider::Acp,
            configured: true,
            status,
            executable,
            command: Some(configuration.provider_command(Provider::Acp).into()),
            arguments: Vec::new(),
            reason,
            setup_url: None,
        });
    }
    Ok(HarnessListOutput {
        configuration: config_file.map(|path| path.display().to_string()),
        harnesses,
    })
}

/// Append `[harnesses.NAME]` after existing config bytes.
pub fn with_harness(text: &str, name: &str, descriptor: &HarnessDescriptor) -> Result<String> {
    let entry = BTreeMap::from([("harnesses", BTreeMap::from([(name, descriptor)]))]);
    let encoded = toml::to_string(&entry)
        .map_err(|e| scope::unreadable("harness encoding", &e.to_string()))?;
    let mut updated = text.to_owned();
    if !updated.is_empty() {
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push('\n');
    }
    updated.push_str(&encoded);
    Ok(updated)
}

/// Encode a preset update, preserving existing config bytes when only the
/// harness table was appended.
pub fn encode_preset_update(
    prior: &Option<Vec<u8>>,
    updated: &ConfigFile,
    harness: &str,
    descriptor: &HarnessDescriptor,
    profile_changed: bool,
) -> Result<String> {
    if !profile_changed
        && let Some(bytes) = prior
        && let Ok(text) = std::str::from_utf8(bytes)
        && let Ok(appended) = with_harness(text, harness, descriptor)
        && let Ok(decoded) = toml::from_str::<ConfigFile>(&appended)
        && decoded.validate().is_ok()
        && decoded
            .harnesses
            .get(harness)
            .and_then(|saved| descriptor_identity(saved).ok())
            == descriptor_identity(descriptor).ok()
    {
        return Ok(appended);
    }
    toml::to_string_pretty(updated)
        .map_err(|e| scope::unreadable("configuration encoding", &e.to_string()))
}

#[cfg(feature = "listener")]
pub(crate) async fn execute_harness_add(
    context: &ExecutionContext,
    input: HarnessAdd,
    admission: &Admission,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    require_owner(admission, "harness.add")?;
    if admission.scope != Scope::Registry {
        return Err(SeError::new(Detail::OwnerRequired(
            se_types::details::OwnerRequired {
                op: "harness.add".into(),
            },
        )));
    }
    let (state_dir, live, custody) = (
        context.state_directory.clone(),
        context.live_config.clone(),
        context.custody.get().cloned(),
    );
    let output = context
        .blocking
        .run(BlockingClass::Foreground, deadline, move || {
            add_harness_blocking(&state_dir, &live, custody.as_deref(), input)
        })
        .await?;
    Ok(ExecutedCall {
        host_phases: Default::default(),
        output: output.into(),
        write_timings: None,
        committed: None,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}

#[cfg(feature = "listener")]
pub(crate) async fn ensure_harness_for_owner(
    context: &ExecutionContext,
    admission: &Admission,
    provider: Option<Provider>,
    harness: &str,
    deadline: &Deadline,
) -> Result<ConfigFile> {
    ensure_harness_for_owner_with_profile(context, admission, provider, harness, None, deadline)
        .await
}

#[cfg(feature = "listener")]
pub(crate) async fn ensure_harness_for_owner_with_profile(
    context: &ExecutionContext,
    admission: &Admission,
    provider: Option<Provider>,
    harness: &str,
    fixed_profile: Option<&str>,
    deadline: &Deadline,
) -> Result<ConfigFile> {
    require_owner(admission, "harness.reload")?;
    let (state_dir, live, custody, name, fixed) = (
        context.state_directory.clone(),
        context.live_config.clone(),
        context.custody.get().cloned(),
        harness.to_owned(),
        fixed_profile.map(str::to_owned),
    );
    context
        .blocking
        .run(BlockingClass::Foreground, deadline, move || {
            ensure_harness_blocking(
                &state_dir,
                &live,
                custody.as_deref(),
                provider,
                &name,
                None,
                fixed.as_deref(),
            )
        })
        .await
}

/// Prepare a catalog harness for an agent whose create grant and `[delegation].allow`
/// entry were verified. Never alters `providers.acp.profile` or creates `approval = "never"`.
#[cfg(feature = "listener")]
pub(crate) async fn ensure_harness_for_agent(
    context: &ExecutionContext,
    admission: &Admission,
    provider: Option<Provider>,
    harness: &str,
    target_profile: &str,
    deadline: &Deadline,
) -> Result<ConfigFile> {
    if !matches!(admission.actor, Actor::Agent(_)) {
        return Err(SeError::new(Detail::OwnerRequired(
            se_types::details::OwnerRequired {
                op: "delegate.start".into(),
            },
        )));
    }
    let (state_dir, live, custody, name, profile) = (
        context.state_directory.clone(),
        context.live_config.clone(),
        context.custody.get().cloned(),
        harness.to_owned(),
        target_profile.to_owned(),
    );
    context
        .blocking
        .run(BlockingClass::Foreground, deadline, move || {
            ensure_harness_blocking(
                &state_dir,
                &live,
                custody.as_deref(),
                provider,
                &name,
                Some(&profile),
                Some(&profile),
            )
        })
        .await
}

#[cfg(feature = "listener")]
fn add_harness_blocking(
    state_dir: &Path,
    live: &LiveConfig,
    custody: Option<&dyn crate::runtime::CustodyExecutor>,
    input: HarnessAdd,
) -> Result<HarnessAddOutput> {
    input.validate()?;
    let _guard = live.lock_write()?;
    let path = live
        .file()?
        .unwrap_or_else(|| state_dir.join("config.toml"));
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    let (observed, prior) = load_observed_config(&mut pin)?;
    if observed.harnesses.contains_key(&input.name) {
        return Err(SeError::invalid(
            "harness name",
            &format!(
                "a new name; [harnesses.{}] already exists in {}. Edit that entry there, or choose another name",
                input.name,
                path.display()
            ),
        ));
    }
    let profile = observed.providers.acp.profile.clone();
    let descriptor = HarnessDescriptor {
        driver: Driver::AcpStdio,
        command: input.command.clone(),
        arguments: input.arguments.clone(),
        model_arguments: Vec::new(),
        environment: input.environment.clone(),
        model_environment: None,
        unadvertised_http_mcp: false,
        permissions: BTreeMap::from([
            ("default".into(), PermissionChoice::default()),
            ("full".into(), PermissionChoice::default()),
        ]),
    };
    let mut proposed = observed.clone();
    proposed
        .harnesses
        .insert(input.name.clone(), descriptor.clone());
    resolve_command(&proposed, &input.name, Some(&path))?;
    let text = match &prior {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| SeError::invalid("configuration", "UTF-8 TOML"))?
            .to_owned(),
        None => toml::to_string_pretty(&observed)
            .map_err(|e| scope::unreadable("configuration encoding", &e.to_string()))?,
    };
    let bytes = with_harness(&text, &input.name, &descriptor)?;
    let updated: ConfigFile = toml::from_str(&bytes).map_err(|e| {
        let mut error = scope::unreadable("harness configuration", &e.to_string());
        error.body = error.body.with_remedy(se_types::Remedy {
            text: format!(
                "{} defines harnesses in a form a new section cannot join, such as harnesses = {{ ... }}. Rewrite each entry as its own [harnesses.NAME] section, then retry; nothing was written.",
                path.display()
            ),
            command: Some(se_types::Cmd::Manual),
        });
        error
    })?;
    updated.validate()?;
    let saved = updated
        .harnesses
        .get(&input.name)
        .ok_or_else(|| scope::unreadable("harness configuration", "the new entry is absent"))?;
    if descriptor_identity(saved)? != descriptor_identity(&descriptor)? {
        return Err(scope::unreadable(
            "harness configuration",
            "the edited file decodes to a different descriptor; nothing was written",
        ));
    }
    publish_bytes(state_dir, &path, pin, prior.as_deref(), bytes.as_bytes())?;
    if let Some(custody) = custody {
        custody.reload_configuration(updated.clone())?;
    }
    live.replace(updated)?;
    Ok(HarnessAddOutput {
        name: input.name,
        command: input.command,
        arguments: input.arguments,
        environment: input.environment,
        profile,
        configuration: path.display().to_string(),
    })
}

#[cfg(feature = "listener")]
fn ensure_harness_blocking(
    state_dir: &Path,
    live: &LiveConfig,
    custody: Option<&dyn crate::runtime::CustodyExecutor>,
    provider: Option<Provider>,
    harness: &str,
    agent_profile: Option<&str>,
    fixed_profile: Option<&str>,
) -> Result<ConfigFile> {
    let _guard = live.lock_write()?;
    if let Some(current) = live.snapshot()?
        && current.harnesses.contains_key(harness)
    {
        return Ok(current);
    }
    let path = live
        .file()?
        .unwrap_or_else(|| state_dir.join("config.toml"));
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    let (observed, prior) = load_observed_config(&mut pin)?;
    if observed.harnesses.contains_key(harness) {
        if let Some(custody) = custody {
            custody.reload_configuration(observed.clone())?;
        }
        live.replace(observed.clone())?;
        return Ok(observed);
    }
    if let Some(profile) = agent_profile {
        let allowed = observed
            .delegation
            .is_allowed(se_config::config_policy::Provider::Acp, profile);
        let non_bypass = observed
            .resolve_profile(profile, se_config::config_policy::Provider::Acp, true)
            .is_ok_and(|resolved| {
                resolved.sandbox != se_config::config_policy::EffectiveSandbox::Bypass
            });
        if !allowed || !non_bypass {
            return Ok(observed);
        }
    }
    let Some((updated, descriptor, profile_changed)) =
        prepare_preset_with_profile(&observed, harness, provider, Some(&path), fixed_profile)?
    else {
        if agent_profile.is_none() {
            se_core::harness_selection::resolve(&observed, provider, Some(harness))?;
        }
        return Ok(observed);
    };
    let bytes = encode_preset_update(&prior, &updated, harness, &descriptor, profile_changed)?;
    let parsed: ConfigFile = toml::from_str(&bytes)
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    parsed.validate()?;
    publish_bytes(state_dir, &path, pin, prior.as_deref(), bytes.as_bytes())?;
    if let Some(custody) = custody {
        custody.reload_configuration(parsed.clone())?;
    }
    live.replace_published(parsed.clone(), path.clone(), bytes.as_bytes())?;
    Ok(parsed)
}

fn protocol_profile(configuration: &mut ConfigFile) -> Result<(String, bool)> {
    const PROTOCOL: &str = "protocol";
    let acp = &configuration.providers.acp;
    let shipped = |profile: &Profile| -> Result<bool> {
        let id = |v: &Profile| {
            serde_json::to_value(v).map_err(|e| SeError::invalid("launch profile", &e.to_string()))
        };
        Ok(id(profile)? == id(&Profile::default())?)
    };
    let untouched = acp.profile == "default"
        && acp.command.is_none()
        && configuration.harnesses.is_empty()
        && configuration
            .profiles
            .get("default")
            .map_or(Ok(true), shipped)?;
    if !untouched {
        return Ok((acp.profile.clone(), false));
    }
    configuration.providers.acp.profile = PROTOCOL.into();
    configuration
        .profiles
        .entry(PROTOCOL.into())
        .or_insert_with(|| Profile {
            approval: Some(Approval::Never),
            ..Default::default()
        });
    Ok((PROTOCOL.into(), true))
}

#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
fn resolve_preset(
    configuration: &ConfigFile,
    name: &str,
    preset: &catalog::Preset,
    config_file: Option<&Path>,
) -> Result<(PathBuf, Option<PathBuf>)> {
    let remedy = || se_types::Remedy {
        text: format!(
            "{} must already be installed and logged in. Complete its native setup at {}, then retry; no setup configuration has been published.",
            preset.title, preset.setup_url
        ),
        command: Some(se_types::Cmd::Manual),
    };
    let with_remedy = |mut e: SeError| {
        e.body = e.body.with_remedy(remedy());
        e
    };
    if preset.descriptor.command == "node" {
        let executable = crate::resolve_provider_executable(
            configuration,
            Provider::Acp,
            config_file,
            Some(name),
        )
        .map_err(with_remedy)?;
        let script = preset
            .package
            .as_ref()
            .map(|package| super::node_entrypoint(package, &executable))
            .transpose()
            .map_err(with_remedy)?;
        return Ok((executable, script));
    }
    match crate::resolve_provider_executable(configuration, Provider::Acp, config_file, Some(name))
    {
        Ok(executable) => Ok((executable, None)),
        Err(original) if matches!(original.body.detail(), Detail::ProviderCliNotFound(_)) => {
            let Some(package) = preset.package.as_ref() else {
                return Err(with_remedy(original));
            };
            let mut node_config = configuration.clone();
            if let Some(descriptor) = node_config.harnesses.get_mut(name) {
                descriptor.command = "node".into();
            }
            let Ok(node_exe) = crate::resolve_provider_executable(
                &node_config,
                Provider::Acp,
                config_file,
                Some(name),
            ) else {
                return Err(with_remedy(original));
            };
            match super::node_entrypoint(package, &node_exe) {
                Ok(script) => Ok((node_exe, Some(script))),
                Err(error) if matches!(error.body.detail(), Detail::ProviderCliNotFound(_)) => {
                    Err(with_remedy(original))
                }
                Err(error) => Err(with_remedy(error)),
            }
        }
        Err(error) => Err(with_remedy(error)),
    }
}

#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
fn resolve_preset(
    _: &ConfigFile,
    _: &str,
    _: &catalog::Preset,
    _: Option<&Path>,
) -> Result<(PathBuf, Option<PathBuf>)> {
    Err(SeError::new(Detail::FeatureUnavailable(
        se_types::details::FeatureUnavailable {
            subject: "native harness catalogue setup".into(),
            reason: "native protocol launches are not implemented on this platform".into(),
            next_step: "Use a supported Linux or Windows installation for this protocol harness."
                .into(),
        },
    )))
}

#[cfg(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
))]
fn resolve_command(
    configuration: &ConfigFile,
    name: &str,
    config_file: Option<&Path>,
) -> Result<()> {
    crate::resolve_provider_executable(configuration, Provider::Acp, config_file, Some(name))
        .map(drop)
        .map_err(|mut e| {
            e.body = e.body.with_remedy(se_types::Remedy {
                text: "Install the command, or pass its absolute path (or an interpreter with the script as the first --arg) to --command, then run se harness add again; nothing was written.".into(),
                command: Some(se_types::Cmd::Manual),
            });
            e
        })
}

#[cfg(all(
    feature = "listener",
    not(any(target_os = "linux", target_os = "macos", windows))
))]
fn resolve_command(_: &ConfigFile, _: &str, _: Option<&Path>) -> Result<()> {
    Ok(())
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
) -> (HarnessAvailability, Option<String>, Option<String>) {
    match crate::resolve_provider_executable(configuration, provider, config_file, harness) {
        Ok(path) => (
            HarnessAvailability::Available,
            Some(path.display().to_string()),
            None,
        ),
        Err(e) if matches!(e.body.detail(), Detail::ProviderCliNotFound(_)) => {
            (HarnessAvailability::NotFound, None, Some(e.body.message()))
        }
        Err(e) => (
            HarnessAvailability::Unavailable,
            None,
            Some(e.body.message()),
        ),
    }
}

#[cfg(not(all(
    feature = "listener",
    any(target_os = "linux", target_os = "macos", windows)
)))]
fn probe_provider(
    _: &ConfigFile,
    _: Provider,
    _: Option<&Path>,
    _: Option<&str>,
) -> (HarnessAvailability, Option<String>, Option<String>) {
    (
        HarnessAvailability::Unavailable,
        None,
        Some("native harness detection is not supported on this platform".into()),
    )
}

fn probe_preset(
    base: &ConfigFile,
    name: &str,
    preset: &catalog::Preset,
) -> (HarnessAvailability, Option<String>, Option<String>) {
    let mut temp = base.clone();
    temp.harnesses
        .insert(name.into(), preset.descriptor.clone());
    match resolve_preset(&temp, name, preset, None) {
        Ok((exe, _)) => (
            HarnessAvailability::Available,
            Some(exe.display().to_string()),
            None,
        ),
        Err(e) if matches!(e.body.detail(), Detail::ProviderCliNotFound(_)) => {
            (HarnessAvailability::NotFound, None, Some(e.body.message()))
        }
        Err(e) => (
            HarnessAvailability::Unavailable,
            None,
            Some(e.body.message()),
        ),
    }
}

fn descriptor_identity(descriptor: &HarnessDescriptor) -> Result<serde_json::Value> {
    serde_json::to_value(descriptor)
        .map_err(|e| scope::unreadable("harness identity", &e.to_string()))
}

#[cfg(feature = "listener")]
pub(super) fn load_observed_config(
    pin: &mut Option<se_proc::OwnedFile>,
) -> Result<(ConfigFile, Option<Vec<u8>>)> {
    let prior = pin
        .as_mut()
        .map(|p| p.read(CONFIG_LIMIT))
        .transpose()
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    let observed = match &prior {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| SeError::invalid("configuration", "UTF-8 TOML"))?;
            toml::from_str::<ConfigFile>(text)
                .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?
        }
        None => ConfigFile::default(),
    };
    observed.validate()?;
    Ok((observed, prior))
}

#[cfg(feature = "listener")]
pub(super) fn publish_bytes(
    state_dir: &Path,
    path: &Path,
    pin: Option<se_proc::OwnedFile>,
    prior: Option<&[u8]>,
    bytes: &[u8],
) -> Result<()> {
    if bytes.len() > CONFIG_LIMIT {
        return Err(SeError::invalid(
            "configuration size",
            &format!(
                "at most {CONFIG_LIMIT} bytes; the edited file would be {} bytes, so {} was not changed. Remove unused entries from it, then retry",
                bytes.len(),
                path.display()
            ),
        ));
    }
    match pin {
        Some(pin) => pin
            .replace(
                Sha256::digest(prior.ok_or_else(|| {
                    SeError::invalid("configuration identity", "the retained prior bytes")
                })?)
                .into(),
                bytes,
            )
            .map_err(|e| scope::unreadable("harness configuration publication", &e.to_string()))?,
        None => {
            let files = Files::open(state_dir).map_err(|e| store_error(&e))?;
            files
                .replace_owned(path, None, bytes)
                .map_err(|e| store_error(&e))?;
        }
    }
    let mut readback = se_proc::OwnedFile::open(path)
        .map_err(|e| scope::unreadable("harness configuration readback", &e.to_string()))?
        .ok_or_else(|| {
            scope::unreadable(
                "harness configuration readback",
                "published configuration is absent",
            )
        })?;
    if readback
        .read(CONFIG_LIMIT)
        .map_err(|e| scope::unreadable("harness configuration readback", &e.to_string()))?
        != bytes
    {
        return Err(scope::unreadable(
            "harness configuration readback",
            "the independently reopened bytes differ",
        ));
    }
    Ok(())
}
