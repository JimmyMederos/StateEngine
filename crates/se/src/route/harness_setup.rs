//! Harness descriptors in `config.toml`: prepare a catalogue choice from an
//! existing installation before setup writes, list available harnesses, or
//! register an owner's own protocol agent (directly or live through the host).
use super::{
    execute,
    files::{DirectLease, Files},
    init_config, owner, setup,
};
use crate::{bootstrap::Bootstrap, config::Origin};
use se_config::config_policy::{
    ConfigFile,
    harness::{Driver, HarnessDescriptor, PermissionChoice},
};
use se_core::{
    ops::{
        AnyOp, AnyOutput, CliSelections, HarnessAdd, HarnessAddOutput, ProjectInit,
        inputs::Validate, receipt,
    },
    scope,
    store_error::store_error,
};
use se_store::{LeaseIdentity, LeaseMode};
use se_types::{Detail, Provider, Read, Result, SeError};
use std::collections::BTreeMap;

pub(super) fn prepare(cx: &Bootstrap, input: &ProjectInit) -> Result<ConfigFile> {
    let Some(name) = input.harness.as_deref() else {
        return Ok(cx.config.value.clone());
    };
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
    .map_or_else(|| cx.config.value.clone(), |(updated, _, _)| updated))
}

pub(super) fn list(cx: &Bootstrap) -> Result<AnyOutput> {
    let config_file = match &cx.config.origin {
        Origin::File(path) => Some(path.as_path()),
        Origin::BuiltIn => None,
    };
    Ok(se_host::harness_setup::live::list_harnesses(&cx.config.value, config_file)?.into())
}

pub(super) fn prepare_direct_agent_harness(
    cx: &Bootstrap,
    files: &Files,
    harness: &str,
    provider: Option<Provider>,
) -> Result<ConfigFile> {
    if cx.config.value.harnesses.contains_key(harness)
        || Provider::from_id(harness).is_some_and(|p| p.registration().selectable)
    {
        return Ok(cx.config.value.clone());
    }
    let path = match &cx.config.origin {
        Origin::File(path) => path.clone(),
        Origin::BuiltIn => cx.home.join("config.toml"),
    };
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    let (observed, prior) = init_config::load_observed_config(&mut pin)?;
    let Some((updated, descriptor, profile_changed)) =
        se_host::harness_setup::live::prepare_preset(&observed, harness, provider, Some(&path))?
    else {
        return Ok(observed);
    };
    let bytes = se_host::harness_setup::live::encode_preset_update(
        &prior,
        &updated,
        harness,
        &descriptor,
        profile_changed,
    )?;
    init_config::publish_bytes(&path, pin, files, prior.as_deref(), bytes.as_bytes())?;
    Ok(updated)
}

pub(super) fn add(cx: &Bootstrap, input: HarnessAdd) -> Result<AnyOutput> {
    input.validate()?;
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
            ("locked".into(), PermissionChoice::default()),
            (profile.clone(), PermissionChoice::default()),
        ]),
    };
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
    let observed_owner = authorize(cx, None)?;
    let Some(lease) = try_exclusive_home(cx)? else {
        return forward_live_add(cx, input, &observed_owner);
    };
    authorize(cx, Some(&lease.files))?;
    let files = &lease.files;
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("harness configuration", &e.to_string()))?;
    let (observed, prior) = init_config::load_observed_config(&mut pin)?;
    init_config::observed_matches_bootstrap(&observed, cx)?;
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
    init_config::publish_bytes(&path, pin, files, prior.as_deref(), bytes.as_bytes())?;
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

fn authorize(cx: &Bootstrap, files: Option<&Files>) -> Result<owner::FileOwner> {
    let before = setup::inspect(&cx.home, receipt::timestamp(execute::now_us()?)?)?;
    let observed = match &before {
        setup::Setup::Absent(_) => owner::without_store(&cx.home)?,
        setup::Setup::Present(reader) => {
            let opened;
            let files = match files {
                Some(files) => files,
                None => {
                    opened = Files::open(&cx.home).map_err(|e| store_error(&e))?;
                    &opened
                }
            };
            owner::from_inventory(&owner::inventory(reader, files)?)?
        }
    };
    observed.authorize(
        "harness.add",
        observed.os_owner(),
        cx.session.is_some(),
        false,
    )?;
    Ok(observed)
}

fn forward_live_add(
    cx: &Bootstrap,
    input: HarnessAdd,
    observed_owner: &owner::FileOwner,
) -> Result<AnyOutput> {
    let files = Files::open(&cx.home).map_err(|e| store_error(&e))?;
    if let Read::Present { value: endpoint } = execute::endpoint(&files)? {
        let credential = execute::credential(cx, &files)?;
        let options = execute::forwarding_options(cx, &files, &endpoint)?;
        return crate::ipc::forward(
            &endpoint,
            credential,
            AnyOp::HarnessAdd(input),
            &CliSelections::default(),
            Some(observed_owner.native_observation()),
            &options,
        );
    }
    Err(SeError::new(Detail::StateConflict(
        se_types::details::StateConflict {
            subject: "harness registration".into(),
            reason: "another setup or removal holds this home's lease".into(),
            next_step: "Wait for that operation to finish, then retry se harness add".into(),
        },
    )))
}

fn try_exclusive_home(cx: &Bootstrap) -> Result<Option<DirectLease>> {
    let files = Files::create(&cx.home).map_err(|e| store_error(&e))?;
    let identity = LeaseIdentity {
        store: None,
        generation: 1,
        mode: LeaseMode::DirectClient,
    };
    DirectLease::acquire_setup(files, identity).map_err(|e| store_error(&e))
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
