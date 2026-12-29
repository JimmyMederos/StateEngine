//! Harness descriptors in `config.toml`: prepare a catalogue choice from an
//! existing installation before setup writes, list available harnesses, or
//! register an owner's own protocol agent (directly or live through the host).
use super::{files::Files, home_config};
use crate::{bootstrap::Bootstrap, config::Origin};
use se_config::config_policy::{
    ConfigFile,
    harness::{Driver, HarnessDescriptor, PermissionChoice},
};
use se_core::{
    ops::{AnyOp, AnyOutput, HarnessAdd, HarnessAddOutput, ProjectInit, inputs::Validate},
    scope,
};
use se_types::{Provider, Result, SeError};
use std::collections::BTreeMap;

pub(super) fn prepare(cx: &Bootstrap, input: &ProjectInit) -> Result<ConfigFile> {
    let Some(name) = input.harness.as_deref() else {
        return Ok(cx.config.value.clone());
    };
    if input.no_config_write.is_skip() {
        se_core::harness_selection::check_no_config_write_harness(&cx.config.value, name)?;
        return Ok(cx.config.value.clone());
    }
    let config_file = match &cx.config.origin {
        Origin::File(path) => Some(path.as_path()),
        Origin::BuiltIn => None,
    };
    Ok(se_host::harness_setup::live::prepare_preset(
        &cx.config.value,
        name,
        input.provider,
        config_file,
    )?
    .map_or_else(|| cx.config.value.clone(), |(updated, _)| updated))
}

pub(super) fn list(cx: &Bootstrap) -> Result<AnyOutput> {
    super::setup::uncommitted((|| {
        let config_file = match &cx.config.origin {
            Origin::File(path) => Some(path.as_path()),
            Origin::BuiltIn => None,
        };
        Ok(se_host::harness_setup::listing::list_harnesses(&cx.config.value, config_file)?.into())
    })())
}

pub(super) fn prepare_direct_agent_harness(
    cx: &Bootstrap,
    files: &Files,
    harness: &str,
    provider: Option<Provider>,
) -> Result<(ConfigFile, bool)> {
    if cx.config.value.harnesses.contains_key(harness)
        || Provider::from_id(harness).is_some_and(|p| p.registration().selectable)
    {
        return Ok((cx.config.value.clone(), false));
    }
    let path = match &cx.config.origin {
        Origin::File(path) => path.clone(),
        Origin::BuiltIn => cx.home.join("config.toml"),
    };
    let prepared = super::setup::uncommitted((|| {
        let mut pin = se_proc::OwnedFile::open(&path)
            .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
        let (observed, prior) = home_config::load_observed_config(&mut pin)?;
        let Some((updated, descriptor)) = se_host::harness_setup::live::prepare_preset(
            &observed,
            harness,
            provider,
            Some(&path),
        )?
        else {
            return Ok(Err(observed));
        };
        let bytes = se_host::harness_setup::live::encode_preset_update(
            &prior,
            &updated,
            harness,
            &descriptor,
        )?;
        Ok(Ok((pin, prior, updated, bytes)))
    })())?;
    let (pin, prior, updated, bytes) = match prepared {
        Ok(ready) => ready,
        Err(observed) => return Ok((observed, false)),
    };
    home_config::publish_bytes(&path, pin, files, prior.as_deref(), bytes.as_bytes())?;
    Ok((updated, true))
}

pub(super) fn add(cx: &Bootstrap, input: HarnessAdd) -> Result<AnyOutput> {
    let path = match &cx.config.origin {
        Origin::File(path) => path.clone(),
        Origin::BuiltIn => cx.home.join("config.toml"),
    };
    let profile = cx.config.value.providers.acp.profile.clone();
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
    let observed_owner = super::setup::uncommitted((|| {
        input.validate()?;
        if cx.config.value.harnesses.contains_key(&input.name) {
            return Err(SeError::invalid(
                "harness name",
                &format!(
                    "a new name; [harnesses.{}] already exists in {}. Edit that entry there, or choose another name",
                    input.name,
                    path.display()
                ),
            ));
        }
        let mut proposed = cx.config.value.clone();
        proposed
            .harnesses
            .insert(input.name.clone(), descriptor.clone());
        resolve_command(&proposed, &input.name)?;
        home_config::authorize(cx, None, "harness.add")
    })())?;
    let Some(lease) = home_config::try_exclusive_home(cx)? else {
        return home_config::forward_live(
            cx,
            AnyOp::HarnessAdd(input),
            &observed_owner,
            "harness registration",
            "se harness add",
        );
    };
    let files = &lease.files;
    home_config::authorize(cx, Some(files), "harness.add")?;
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    let (observed, prior) = home_config::load_observed_config(&mut pin)?;
    home_config::observed_matches_bootstrap(&observed, cx)?;
    let text = match &prior {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| SeError::invalid("configuration", "UTF-8 TOML"))?
            .to_owned(),
        None => toml::to_string_pretty(&observed)
            .map_err(|e| scope::unreadable("configuration encoding", &e.to_string()))?,
    };
    let bytes = se_host::harness_setup::live::with_harness(&text, &input.name, &descriptor)?;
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
    if identity(saved)? != identity(&descriptor)? {
        return Err(scope::unreadable(
            "harness configuration",
            "the edited file decodes to a different descriptor; nothing was written",
        ));
    }
    home_config::publish_bytes(&path, pin, files, prior.as_deref(), bytes.as_bytes())?;
    Ok(HarnessAddOutput {
        name: input.name,
        command: input.command,
        arguments: input.arguments,
        environment: input.environment,
        profile,
        configuration: path.display().to_string(),
    }
    .into())
}

fn identity(descriptor: &HarnessDescriptor) -> Result<serde_json::Value> {
    serde_json::to_value(descriptor)
        .map_err(|e| scope::unreadable("harness identity", &e.to_string()))
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn resolve_command(configuration: &ConfigFile, name: &str) -> Result<()> {
    se_host::resolve_provider_executable(configuration, Provider::Acp, None, Some(name))
        .map(drop)
        .map_err(|mut error| {
            error.body = error.body.with_remedy(se_types::Remedy {
                text: "Install the command, or pass its absolute path (or an interpreter with the script as the first --arg) to --command, then run se harness add again; nothing was written.".into(),
                command: Some(se_types::Cmd::Manual),
            });
            error
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn resolve_command(_: &ConfigFile, _: &str) -> Result<()> {
    Ok(())
}
