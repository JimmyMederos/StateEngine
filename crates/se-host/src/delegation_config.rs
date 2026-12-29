//! Owner edits of `[delegation]` in `config.toml`. One document edit keeps
//! surrounding sections, comments, trailing value comments and line endings
//! (replacing a list replaces that list's items), then the whole resulting
//! configuration must
//! decode, validate and read back as exactly the requested change before
//! anything is written. The owner CLI runs it under the home lease; while a
//! host holds that lease the CLI forwards the call here instead.
#[cfg(feature = "listener")]
use crate::client::lease::Deadline;
#[cfg(feature = "listener")]
use crate::harness_setup::{
    live::{LiveConfig, require_owner},
    publish::{load_observed_config, publish_bytes},
};
#[cfg(feature = "listener")]
use crate::runtime::{BlockingClass, ExecutedCall, ExecutionContext};
use se_config::config_policy::{ConfigFile, Preset};
#[cfg(feature = "listener")]
use se_core::ops::{AnyOutput, ConfigGet, ConfigList, config_listing};
use se_core::{
    ops::{
        AllowSpec, DelegationEdit, DelegationSet, DelegationSetOutput, DelegationSetting,
        delegation_value, inputs::Validate,
    },
    scope,
};
#[cfg(feature = "listener")]
use se_store::{Admission, Scope};
use se_types::{Detail, Result, SeError, details};
use std::path::Path;
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value};

/// A validated replacement for `config.toml`, or the observation that the
/// file already holds the requested setting.
pub struct Edited {
    pub bytes: String,
    pub updated: ConfigFile,
    pub changed: bool,
}

impl Edited {
    pub fn output(&self, input: &DelegationSet, path: &Path) -> DelegationSetOutput {
        DelegationSetOutput {
            key: input.setting.key().into(),
            value: delegation_value(&self.updated, input.setting),
            changed: self.changed,
            configuration: path.display().to_string(),
        }
    }
}

/// Apply `input` to the observed file. Refuses, writing nothing, unless the
/// result is a valid configuration that differs from `observed` only in the
/// requested setting.
pub fn edit(
    prior: Option<&[u8]>,
    observed: &ConfigFile,
    input: &DelegationSet,
    path: &Path,
) -> Result<Edited> {
    input.validate()?;
    let change = input.edit()?;
    let text = match prior {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| SeError::invalid("configuration", "UTF-8 TOML"))?
            .to_owned(),
        None => toml::to_string_pretty(observed)
            .map_err(|e| scope::unreadable("configuration encoding", &e.to_string()))?,
    };
    let mut document: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| scope::unreadable("configuration", &e.to_string()))?;
    let (field, written) = match &change {
        DelegationEdit::Allow(specs) | DelegationEdit::RemoteAllow(specs) => {
            require_known_names(input.setting, specs, observed)?;
            (input.setting.field(), Some(allow_value(specs)))
        }
        DelegationEdit::MaxPreset(preset) => (
            input.setting.field(),
            preset.map(|preset| Value::from(preset.name())),
        ),
    };
    let crlf = text.contains("\r\n");
    set_field(&mut document, field, written, path)?;
    let bytes = if crlf {
        document
            .to_string()
            .replace("\r\n", "\n")
            .replace('\n', "\r\n")
    } else {
        document.to_string()
    };
    let updated: ConfigFile = toml::from_str(&bytes)
        .map_err(|e| scope::unreadable("edited configuration", &e.to_string()))?;
    // The observed file was valid, so a failure here is the value's own.
    updated
        .validate()
        .map_err(|error| value_refusal(error, input.setting))?;
    verify_only_setting_changed(observed, &updated, input.setting, &change)?;
    if let DelegationEdit::Allow(specs) | DelegationEdit::RemoteAllow(specs) = &change {
        require_distinct_within_ceiling(&updated, input.setting, specs.len())?;
    }
    let changed = identity(&updated)? != identity(observed)?;
    Ok(Edited {
        bytes,
        updated,
        changed,
    })
}

fn value_refusal(mut error: SeError, setting: DelegationSetting) -> SeError {
    let text = match setting {
        DelegationSetting::Allow | DelegationSetting::RemoteAllow => format!(
            "Name a built-in provider (claude, codex or acp) or a configured or catalog harness such as opencode, alone or as NAME:PROFILE with a defined profile, then rerun se config set {}; config.toml was not changed.",
            setting.key()
        ),
        DelegationSetting::MaxPreset => format!(
            "Choose another value for se config set {}; config.toml was not changed.",
            setting.key()
        ),
    };
    error.body = error.body.with_remedy(se_types::Remedy {
        text,
        command: Some(se_types::Cmd::Manual),
    });
    error
}

/// The list as written. An empty one is written too: the Owner's explicit
/// "nothing" is a different fact from a key nobody set.
fn allow_value(specs: &[AllowSpec]) -> Value {
    let mut array = Array::new();
    for spec in specs {
        match spec {
            AllowSpec::Shorthand(name) => array.push(name.as_str()),
            AllowSpec::Explicit(entry) => {
                let mut table = InlineTable::new();
                table.insert("provider", entry.provider.id().into());
                if let Some(harness) = &entry.harness {
                    table.insert("harness", harness.as_str().into());
                }
                table.insert("profile", entry.profile.as_str().into());
                array.push(table);
            }
        }
    }
    Value::Array(array)
}

/// Set or remove one `[delegation]` field in whichever table form the file
/// uses. Clearing a field the file never had changes nothing.
fn set_field(
    document: &mut DocumentMut,
    field: &str,
    value: Option<Value>,
    path: &Path,
) -> Result<()> {
    let root = document.as_table_mut();
    if value.is_none() && !root.contains_key("delegation") {
        return Ok(());
    }
    let table = root
        .entry("delegation")
        .or_insert_with(|| Item::Table(Table::new()))
        .as_table_like_mut()
        .ok_or_else(|| {
            SeError::new(Detail::ConfigurationInvalid(
                details::ConfigurationInvalid {
                    subject: "delegation".into(),
                    reason: "delegation is not a table".into(),
                    next_step: format!(
                        "Rewrite delegation in {} as a [delegation] section, then retry; nothing was written.",
                        path.display()
                    ),
                },
            ))
        })?;
    match value {
        Some(mut value) => {
            if let Some(existing) = table.get_mut(field) {
                if let Some(old_decor) = existing.as_value().map(|v| v.decor().clone()) {
                    *value.decor_mut() = old_decor;
                }
                *existing = Item::Value(value);
            } else {
                table.insert(field, Item::Value(value));
            }
        }
        None => {
            table.remove(field);
        }
    }
    Ok(())
}

/// Name an explicit entry's missing harness or profile before whole-file
/// validation, which only says that some entry names an absent one.
fn require_known_names(
    setting: DelegationSetting,
    specs: &[AllowSpec],
    observed: &ConfigFile,
) -> Result<()> {
    for spec in specs {
        let AllowSpec::Explicit(entry) = spec else {
            continue;
        };
        if let Some(harness) = &entry.harness
            && !observed.knows_acp_harness(harness)
        {
            return Err(SeError::new(Detail::ConfigurationInvalid(
                details::ConfigurationInvalid {
                    subject: setting.key().into(),
                    reason: format!(
                        "{entry} names '{harness}', which is neither a built-in provider nor a configured or catalog harness"
                    ),
                    next_step: format!(
                        "Add it first with `se harness add {harness} --command PATH`, or name another harness; nothing was written."
                    ),
                },
            )));
        }
        let profile = &entry.profile;
        if profile != "default" && !observed.profiles.contains_key(profile) {
            let known: Vec<&str> = observed.profiles.keys().map(String::as_str).collect();
            return Err(SeError::new(Detail::ConfigurationInvalid(
                details::ConfigurationInvalid {
                    subject: setting.key().into(),
                    reason: format!(
                        "{entry} names permission profile '{profile}', which config.toml does not define"
                    ),
                    next_step: format!(
                        "Use a defined profile ({}), or add [profiles.{profile}] to config.toml first; nothing was written.",
                        known.join(", ")
                    ),
                },
            )));
        }
    }
    Ok(())
}

/// Every entry must name its own pair and stay within `[delegation].max_preset`;
/// an entry above the ceiling could never be used.
fn require_distinct_within_ceiling(
    updated: &ConfigFile,
    setting: DelegationSetting,
    requested: usize,
) -> Result<()> {
    let list = match setting {
        DelegationSetting::Allow => &updated.delegation.allow,
        DelegationSetting::RemoteAllow => &updated.delegation.remote_allow,
        DelegationSetting::MaxPreset => return Ok(()),
    };
    if list.len() != requested {
        return Err(SeError::invalid(
            setting.key(),
            "entries that each name a different agent and profile; two entries here resolve to the same one, so name it once",
        ));
    }
    for entry in list {
        let resolved = updated.resolve_profile(&entry.profile, entry.provider, true)?;
        if setting == DelegationSetting::RemoteAllow && resolved.bypass {
            return Err(SeError::new(Detail::CapabilityInvalid(
                details::CapabilityInvalid {
                    subject: setting.key().into(),
                    reason: format!(
                        "{entry} resolves to a bypass profile, which remote delegation never allows"
                    ),
                    next_step: "Name a non-bypass profile such as default or locked for delegation.remote_allow; nothing was written.".into(),
                },
            )));
        }
        updated
            .require_within_max_preset(resolved.preset, setting.key())
            .map_err(|_| {
                let next_step = match (setting, resolved.preset) {
                    (DelegationSetting::RemoteAllow, Preset::Full) => {
                        "Name a narrower non-bypass profile (such as default or locked), or raise [delegation].max_preset to full with a non-bypass profile; nothing was written.".into()
                    }
                    (_, needed) => format!(
                        "Name a narrower profile, or raise the ceiling first with `se config set delegation.max_preset {}`; nothing was written.",
                        needed.name()
                    ),
                };
                SeError::new(Detail::CapabilityInvalid(details::CapabilityInvalid {
                    subject: setting.key().into(),
                    reason: format!(
                        "{entry} resolves to preset '{}', above [delegation].max_preset = '{}'",
                        resolved.preset.name(),
                        updated
                            .delegation
                            .max_preset
                            .map_or("none", Preset::name)
                    ),
                    next_step,
                }))
            })?;
    }
    Ok(())
}

/// The decoded file must differ from the observed one in the requested
/// setting alone, and hold exactly the entries written.
fn verify_only_setting_changed(
    observed: &ConfigFile,
    updated: &ConfigFile,
    setting: DelegationSetting,
    change: &DelegationEdit,
) -> Result<()> {
    let without = |configuration: &ConfigFile| -> Result<serde_json::Value> {
        let mut value = identity(configuration)?;
        if let Some(delegation) = value
            .get_mut("delegation")
            .and_then(serde_json::Value::as_object_mut)
        {
            delegation.remove(setting.field());
            if delegation.is_empty()
                && let Some(object) = value.as_object_mut()
            {
                object.remove("delegation");
            }
        }
        Ok(value)
    };
    let written = identity(updated)?
        .get("delegation")
        .and_then(|delegation| delegation.get(setting.field()))
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let expected = match change {
        DelegationEdit::Allow(specs) | DelegationEdit::RemoteAllow(specs) => specs
            .iter()
            .map(|spec| match spec {
                AllowSpec::Shorthand(name) => Ok(serde_json::json!(name)),
                AllowSpec::Explicit(entry) => serde_json::to_value(entry),
            })
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| scope::unreadable("delegation setting", &e.to_string()))?,
        DelegationEdit::MaxPreset(preset) => {
            preset.map_or(serde_json::Value::Null, |preset| preset.name().into())
        }
    };
    if without(observed)? != without(updated)? || written != expected {
        return Err(scope::unreadable(
            "delegation configuration",
            "the edited file decodes to a different configuration than requested; nothing was written",
        ));
    }
    Ok(())
}

fn identity(configuration: &ConfigFile) -> Result<serde_json::Value> {
    serde_json::to_value(configuration)
        .map_err(|e| scope::unreadable("configuration identity", &e.to_string()))
}

/// The live host's half: the owner CLI forwarded the call because this host
/// holds the home lease. Edit under the host's config write lock, publish,
/// then load the result so the next call sees it.
#[cfg(feature = "listener")]
pub(crate) async fn execute(
    context: &ExecutionContext,
    input: DelegationSet,
    admission: &Admission,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    require_owner(admission, "config.set")?;
    if admission.scope != Scope::Registry {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired {
                op: "config.set".into(),
            },
        )));
    }
    let (state_dir, live, custody) = (
        context.state_directory.clone(),
        context.live_config.clone(),
        context.custody.get().cloned(),
    );
    let (output, changed) = context
        .blocking
        .run(BlockingClass::Foreground, deadline, move || {
            set_blocking(&state_dir, &live, custody.as_deref(), input)
        })
        .await?;
    Ok(ExecutedCall {
        host_phases: Default::default(),
        output: output.into(),
        write_timings: None,
        committed: None,
        reply_committed: Some(if changed {
            se_types::ErrorCommitted::Yes
        } else {
            se_types::ErrorCommitted::No
        }),
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}

#[cfg(feature = "listener")]
fn set_blocking(
    state_dir: &Path,
    live: &LiveConfig,
    custody: Option<&dyn crate::runtime::CustodyExecutor>,
    input: DelegationSet,
) -> Result<(DelegationSetOutput, bool)> {
    let _guard = live.lock_write()?;
    let path = require_home_bound_live_file(state_dir, live)?;
    let mut pin = se_proc::OwnedFile::open(&path)
        .map_err(|e| scope::unreadable("delegation configuration", &e.to_string()))?;
    let (observed, prior) = load_observed_config(&mut pin)?;
    let edited = edit(prior.as_deref(), &observed, &input, &path)?;
    if edited.changed {
        publish_bytes(
            state_dir,
            &path,
            pin,
            prior.as_deref(),
            edited.bytes.as_bytes(),
        )?;
        if let Some(custody) = custody {
            custody
                .reload_configuration(edited.updated.clone())
                .map_err(|e| crate::guard_prior_write(true, e))?;
        }
        live.replace_published(
            edited.updated.clone(),
            path.clone(),
            edited.bytes.as_bytes(),
        )
        .map_err(|e| crate::guard_prior_write(true, e))?;
    } else if let Some(prior_bytes) = prior.as_deref()
        && live.file()?.is_none()
    {
        if let Some(custody) = custody {
            custody.reload_configuration(edited.updated.clone())?;
        }
        live.replace_published(edited.updated.clone(), path.clone(), prior_bytes)?;
    }
    Ok((edited.output(&input, &path), edited.changed))
}

#[cfg(feature = "listener")]
fn require_home_bound_live_file(state_dir: &Path, live: &LiveConfig) -> Result<std::path::PathBuf> {
    let home_config = state_dir.join("config.toml");
    if let Some(bound) = live.file()?
        && bound != home_config
    {
        return Err(SeError::new(Detail::ConfigurationInvalid(
            details::ConfigurationInvalid {
                subject: "delegation configuration".into(),
                reason: format!(
                    "running host is bound to external configuration {}, outside state home {}",
                    bound.display(),
                    state_dir.display()
                ),
                next_step: "Restart the host using this home's config.toml, or edit the external SE_CONFIG file directly.".into(),
            },
        )));
    }
    Ok(home_config)
}

#[cfg(feature = "listener")]
pub(crate) enum HomeConfigRead {
    DelegationGet(ConfigGet),
    List(ConfigList),
}

/// Serve owner-only home configuration reads (`config get delegation.*` and
/// `config list`) from the live host's effective policy after refreshing disk.
#[cfg(feature = "listener")]
pub(crate) async fn execute_read(
    context: &ExecutionContext,
    read: HomeConfigRead,
    admission: &Admission,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    let op_name = match &read {
        HomeConfigRead::DelegationGet(_) => "config.get",
        HomeConfigRead::List(_) => "config.list",
    };
    require_owner(admission, op_name)?;
    if admission.scope != Scope::Registry {
        return Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired { op: op_name.into() },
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
            read_blocking(&state_dir, &live, custody.as_deref(), read)
        })
        .await?;
    Ok(ExecutedCall {
        host_phases: Default::default(),
        output,
        write_timings: None,
        committed: None,
        reply_committed: None,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}

#[cfg(feature = "listener")]
fn read_blocking(
    state_dir: &Path,
    live: &LiveConfig,
    custody: Option<&dyn crate::runtime::CustodyExecutor>,
    read: HomeConfigRead,
) -> Result<AnyOutput> {
    let _ = require_home_bound_live_file(state_dir, live)?;
    let _ = live.refresh_from_disk(state_dir, custody)?;
    let (current, bound_file) = live.snapshot_with_file()?;
    let effective = current.unwrap_or_default();
    let origin = match bound_file {
        Some(path) => format!("config.toml {}", path.display()),
        None => "built-in defaults".to_owned(),
    };
    match read {
        HomeConfigRead::DelegationGet(input) => {
            config_listing::get_delegation(&effective, Some(&origin), input).map(Into::into)
        }
        HomeConfigRead::List(input) => {
            config_listing::list(&effective, Some(&origin), input).map(Into::into)
        }
    }
}
