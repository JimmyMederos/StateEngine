//! Persist and reload `se init` built-in profiles and preset selections on a live host.
use super::{
    live::LiveConfig,
    publish::{load_observed_config, publish_bytes},
};
use crate::{
    client::lease::Deadline,
    runtime::{BlockingClass, CustodyExecutor, ExecutionContext},
};
use se_config::config_policy::{ConfigFile, Preset};
use se_core::{ops::project, scope};
use se_types::{Provider, Result};
use std::path::Path;

fn apply_init_profiles(
    config: &mut ConfigFile,
    provider: Option<Provider>,
    preset: Option<Preset>,
) -> Result<bool> {
    match preset {
        Some(preset) => project::ensure_preset_profile(config, provider, preset),
        None => Ok(project::ensure_builtin_profiles(config)),
    }
}

pub(crate) async fn ensure_preset_for_owner(
    context: &ExecutionContext,
    provider: Option<Provider>,
    preset: Option<Preset>,
    current: &ConfigFile,
    deadline: &Deadline,
) -> Result<(ConfigFile, bool)> {
    let mut check = current.clone();
    if !apply_init_profiles(&mut check, provider, preset)? {
        return Ok((current.clone(), false));
    }
    let (state_dir, live, custody) = (
        context.state_directory.clone(),
        context.live_config.clone(),
        context.custody.get().cloned(),
    );
    context
        .blocking
        .run(BlockingClass::Foreground, deadline, move || {
            ensure_preset_blocking(&state_dir, &live, custody.as_deref(), provider, preset)
        })
        .await
}

fn ensure_preset_blocking(
    state_dir: &Path,
    live: &LiveConfig,
    custody: Option<&dyn CustodyExecutor>,
    provider: Option<Provider>,
    preset: Option<Preset>,
) -> Result<(ConfigFile, bool)> {
    let _write_guard = live.lock_write()?;
    let path = live
        .file()?
        .unwrap_or_else(|| state_dir.join("config.toml"));
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("preset configuration", &e.to_string()))?;
    let (mut observed, prior) = load_observed_config(&mut pin)?;
    let changed = apply_init_profiles(&mut observed, provider, preset)?;
    let published = if changed {
        let encoded = toml::to_string_pretty(&observed)
            .map_err(|e| scope::unreadable("configuration encoding", &e.to_string()))?;
        publish_bytes(state_dir, &path, pin, prior.as_deref(), encoded.as_bytes())?;
        Some(encoded.into_bytes())
    } else {
        None
    };
    if let Some(custody) = custody {
        custody.reload_configuration(observed.clone())?;
    }
    if let Some(bytes) = published {
        live.replace_published(observed.clone(), path, &bytes)?;
    } else {
        live.replace(observed.clone())?;
    }
    Ok((observed, changed))
}

/// Normalize `input.harness` and `input.provider` through `harness_selection::resolve`
/// (with catalog preview for unconfigured ACP descriptors) before checking existing
/// agents or creating the initial agent, matching `se init` CLI behavior.
pub(crate) fn normalize_init_harness(
    configuration: &ConfigFile,
    input: &mut se_core::ops::ProjectInit,
) -> Result<()> {
    let Some(name) = input.harness.as_deref() else {
        return Ok(());
    };
    let is_builtin = Provider::from_id(name).is_some_and(|p| p.registration().selectable);
    let mut preview = configuration.clone();
    if !is_builtin
        && let Some(with_harness) = se_core::ops::agent::preview_catalog_harness(&preview, name)?
    {
        preview = with_harness;
    }
    let binding = se_core::harness_selection::resolve(&preview, input.provider, Some(name))?;
    input.provider = Some(binding.provider);
    input.harness = binding.harness;
    Ok(())
}

pub(crate) fn preview_preset_and_harness(
    configuration: &ConfigFile,
    input: &se_core::ops::ProjectInit,
) -> Result<()> {
    let profile = match input.requested_profile() {
        Some(profile) => profile,
        None if input.harness.is_some() => configuration.providers.acp.profile.as_str(),
        None => return Ok(()),
    };
    let mut preview = configuration.clone();
    if let Some(preset) = input.preset {
        project::ensure_preset_profile(&mut preview, input.provider, preset)?;
    } else {
        project::ensure_builtin_profiles(&mut preview);
    }
    let resolved_provider = if let Some(name) = input.harness.as_deref() {
        let is_builtin = Provider::from_id(name).is_some_and(|p| p.registration().selectable);
        if !is_builtin
            && let Some(with_harness) =
                se_core::ops::agent::preview_catalog_harness(&preview, name)?
        {
            preview = with_harness;
        }
        let binding = se_core::harness_selection::resolve(&preview, input.provider, Some(name))?;
        if binding.provider == Provider::Acp {
            let harness = binding
                .harness
                .as_deref()
                .or(preview.acp.harness.as_deref());
            preview.acp_settings(harness, profile)?;
        }
        binding.provider
    } else {
        let provider = input.provider.unwrap_or(preview.launch.provider);
        if input.provider == Some(Provider::Acp) {
            preview.acp_settings(preview.acp.harness.as_deref(), profile)?;
        }
        provider
    };
    if let Some(requested) = input.profile.as_deref() {
        preview.resolve_profile(requested, resolved_provider, true)?;
    }
    Ok(())
}

pub(crate) async fn prepare_init_configuration(
    context: &ExecutionContext,
    admission: &se_store::Admission,
    input: &se_core::ops::ProjectInit,
    mut configuration: ConfigFile,
    deadline: &Deadline,
    changed: &mut Vec<String>,
) -> Result<ConfigFile> {
    preview_preset_and_harness(&configuration, input)?;
    if let Some(name) = input.harness.as_deref() {
        let is_selectable_builtin =
            Provider::from_id(name).is_some_and(|provider| provider.registration().selectable);
        if !is_selectable_builtin && !configuration.harnesses.contains_key(name) {
            configuration = super::live::ensure_harness_for_owner(
                context,
                admission,
                input.provider,
                name,
                deadline,
            )
            .await?;
        }
    }
    validate_harness(&configuration, input)?;
    let (updated, persisted) = ensure_preset_for_owner(
        context,
        input.provider,
        input.preset,
        &configuration,
        deadline,
    )
    .await?;
    if persisted {
        changed.push("persisted the setup configuration".into());
    }
    configuration = updated;
    Ok(configuration)
}

fn validate_harness(configuration: &ConfigFile, input: &se_core::ops::ProjectInit) -> Result<()> {
    let Some(name) = input.harness.as_deref() else {
        return Ok(());
    };
    let is_selectable_builtin =
        Provider::from_id(name).is_some_and(|provider| provider.registration().selectable);
    if !is_selectable_builtin && !configuration.harnesses.contains_key(name) {
        return Err(se_types::SeError::new(se_types::Detail::StateConflict(
            se_types::details::StateConflict {
                subject: "running host configuration".into(),
                reason: format!(
                    "harness `{name}` is not loaded in the running host's startup configuration"
                ),
                next_step: "Check and restart the running host (`se down` then `se up` with the same --home) after publishing the harness descriptor, then retry `se init`".into(),
            },
        )));
    }
    se_core::harness_selection::resolve(configuration, input.provider, Some(name))?;
    Ok(())
}
