//! Persist and reload `se init` built-in profiles and preset selections on a live host.
use super::publish::{open_observed_config, publish_bytes, reload_live, run_live_config};
use crate::{client::lease::Deadline, runtime::ExecutionContext};
use se_config::config_policy::{ConfigFile, Preset};
use se_core::{ops::project, scope};
use se_types::{Provider, Result};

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

async fn ensure_preset_for_owner(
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
    run_live_config(context, deadline, move |state_dir, live, custody| {
        let _write_guard = live.lock_write()?;
        let (path, pin, mut observed, prior) =
            open_observed_config(state_dir, live, "preset configuration")?;
        let changed = apply_init_profiles(&mut observed, provider, preset)?;
        let published = if changed {
            let encoded = toml::to_string_pretty(&observed)
                .map_err(|e| scope::unreadable("configuration encoding", &e.to_string()))?;
            publish_bytes(state_dir, &path, pin, prior.as_deref(), encoded.as_bytes())?;
            Some(encoded.into_bytes())
        } else {
            None
        };
        reload_live(
            live,
            custody,
            observed.clone(),
            published.as_deref().map(|b| (path, b)),
        )
        .map_err(|error| crate::guard_prior_write(changed, error))?;
        Ok((observed, changed))
    })
    .await
}

pub(super) fn is_selectable_builtin(name: &str) -> bool {
    Provider::from_id(name).is_some_and(|p| p.registration().selectable)
}

fn resolve_preview_harness(
    preview: &mut ConfigFile,
    provider: Option<Provider>,
    name: &str,
) -> Result<se_core::harness_selection::Binding> {
    if !is_selectable_builtin(name)
        && let Some(with_harness) = se_core::ops::agent::preview_catalog_harness(preview, name)?
    {
        *preview = with_harness;
    }
    se_core::harness_selection::resolve(preview, provider, Some(name))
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
    if input.no_config_write.is_skip() {
        se_core::harness_selection::check_no_config_write_harness(configuration, name)?;
        let binding =
            se_core::harness_selection::resolve(configuration, input.provider, Some(name))?;
        input.provider = Some(binding.provider);
        input.harness = binding.harness;
        return Ok(());
    }
    let binding = resolve_preview_harness(&mut configuration.clone(), input.provider, name)?;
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
    if input.no_config_write.is_write() {
        apply_init_profiles(&mut preview, input.provider, input.preset)?;
    }
    let (resolved_provider, acp_harness) = if let Some(name) = input.harness.as_deref() {
        let binding = if input.no_config_write.is_skip() {
            se_core::harness_selection::resolve(&preview, input.provider, Some(name))?
        } else {
            resolve_preview_harness(&mut preview, input.provider, name)?
        };
        (binding.provider, binding.harness)
    } else {
        (input.provider.unwrap_or(preview.launch.provider), None)
    };
    if resolved_provider == Provider::Acp
        && (input.harness.is_some() || input.provider == Some(Provider::Acp))
    {
        let harness = acp_harness.as_deref().or(preview.acp.harness.as_deref());
        preview.acp_settings(harness, profile)?;
    }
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
) -> Result<(ConfigFile, bool)> {
    preview_preset_and_harness(&configuration, input)?;
    if input.no_config_write.is_skip() {
        if let Some(name) = input.harness.as_deref() {
            se_core::harness_selection::check_no_config_write_harness(&configuration, name)?;
            se_core::harness_selection::resolve(&configuration, input.provider, Some(name))?;
        }
        return Ok((configuration, false));
    }
    let mut persisted_harness = false;
    if let Some(name) = input.harness.as_deref() {
        if !is_selectable_builtin(name) && !configuration.harnesses.contains_key(name) {
            let ensured = super::live::ensure_harness_for_owner(
                context,
                admission,
                input.provider,
                name,
                deadline,
            )
            .await?;
            persisted_harness = ensured.published;
            configuration = ensured.config;
        }
        if !is_selectable_builtin(name) && !configuration.harnesses.contains_key(name) {
            return Err(crate::guard_prior_write(
                persisted_harness,
                se_types::SeError::new(se_types::Detail::StateConflict(
                    se_types::details::StateConflict {
                        subject: "running host configuration".into(),
                        reason: format!(
                            "harness `{name}` is not loaded in the running host's startup configuration"
                        ),
                        next_step: "Check and restart the running host (`se down` then `se up` with the same --home) after publishing the harness descriptor, then retry `se init`".into(),
                        stop_conflict: None,
                    },
                )),
            ));
        }
        se_core::harness_selection::resolve(&configuration, input.provider, Some(name))
            .map_err(|error| crate::guard_prior_write(persisted_harness, error))?;
    }
    let (updated, persisted) = ensure_preset_for_owner(
        context,
        input.provider,
        input.preset,
        &configuration,
        deadline,
    )
    .await
    .map_err(|error| crate::guard_prior_write(persisted_harness, error))?;
    let published = persisted || persisted_harness;
    if published {
        changed.push("persisted the setup configuration".into());
    }
    Ok((updated, published))
}
