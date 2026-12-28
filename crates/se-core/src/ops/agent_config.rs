//! Saved agent metadata is a FULL store write, never a project config layer.
//! The effective configuration list/pager lives in `config_listing`.
use super::{ConfigGet, ConfigSet, inputs::Validate};
use crate::{
    commit::Cx,
    dispatch::{Kernel, admitted},
    scope,
    store_error::store_error,
};
use se_config::config_policy::{ConfigFile, EffectiveSandbox};
use se_store::{
    Actor, AtomicBatch, EventBody, Expected, GrantKey, InputText, PermissionProfile,
    ProjectionRecord, Snapshot,
};
use se_types::{AgentId, IdempotencyKey, Read, Result, SeError};
use serde_json::Value;

#[derive(Clone, Copy)]
pub(crate) enum Field {
    Model,
    Profile,
    Role,
    CanCreate,
    External,
    ProviderSetting(&'static str),
}
impl Field {
    pub(crate) fn default_value(self) -> Option<Value> {
        match self {
            Self::CanCreate => Some(Value::Bool(false)),
            Self::Model
            | Self::Profile
            | Self::Role
            | Self::External
            | Self::ProviderSetting(_) => None,
        }
    }
    pub(crate) fn parse(key: &str) -> Result<(&str, Self)> {
        // This field is a setting name, never its possibly sensitive value.
        let invalid_key = |expected: &str| {
            let mut error = SeError::new(se_types::Detail::UsageInvalidValue(
                se_types::details::UsageInvalidValue {
                    argument: "agent configuration key".into(),
                    got: key.chars().flat_map(char::escape_debug).collect(),
                    expected: expected.into(),
                },
            ));
            error.body = error.body.with_remedy(se_types::Remedy {
                text: "Use an agent setting such as agent.main.model; se config get --help lists the supported forms. Permission profiles are edited in config.toml.".into(),
                command: None,
            });
            error
        };
        if key.starts_with("atlas.") {
            return Err(SeError::new(se_types::Detail::ConfigurationInvalid(se_types::details::ConfigurationInvalid {
                subject: key.into(),
                reason: "Atlas settings are user config.toml entries; se config get/set supports saved agent settings.".into(),
                next_step: "Edit [atlas] in the selected config.toml (inside the data home printed by se status, unless SE_CONFIG selects another file); set enabled = true, then run se down and se up with the same --home. Use se atlas for query help.".into(),
            })));
        }
        let (selector, field) = key
            .strip_prefix("agent.")
            .and_then(|key| key.rsplit_once('.'))
            .filter(|(selector, _)| !selector.is_empty())
            .ok_or_else(|| invalid_key("agent.<AGENT>.model, .profile, .role, .can-create, .external, .model_provider, .base_url, .wire_api, .reasoning_effort or .context_window"))?;
        Ok((
            selector,
            match field {
                "model" => Self::Model,
                "profile" => Self::Profile,
                "role" => Self::Role,
                "can-create" => Self::CanCreate,
                "external" => Self::External,
                "model_provider" => Self::ProviderSetting("model_provider"),
                "base_url" => Self::ProviderSetting("base_url"),
                "wire_api" => Self::ProviderSetting("wire_api"),
                "reasoning_effort" => Self::ProviderSetting("reasoning_effort"),
                "context_window" => Self::ProviderSetting("context_window"),
                _ => {
                    return Err(invalid_key(
                        "agent.<AGENT>.model, .profile, .role, .can-create, .external, .model_provider, .base_url, .wire_api, .reasoning_effort or .context_window",
                    ));
                }
            },
        ))
    }
    pub(crate) fn value_with_original(
        self,
        body: &EventBody<se_store::StoredText>,
        original: Option<&se_store::StoredEvent>,
    ) -> Result<Value> {
        let role_json = |role: &str| {
            if role.is_empty() {
                Value::Null
            } else {
                Value::String(role.to_owned())
            }
        };
        match (self, body) {
            (Self::Model, EventBody::ProfileSaved { profile, .. }) => {
                Ok(serde_json::json!(profile.model))
            }
            (Self::ProviderSetting(field), EventBody::ProfileSaved { profile, .. }) => {
                let settings = serde_json::to_value(&profile.provider_settings)
                    .map_err(|error| scope::unreadable("provider settings", &error.to_string()))?;
                Ok(settings.get(field).cloned().unwrap_or_else(|| {
                    if field == "reasoning_effort" {
                        serde_json::json!(profile.effort)
                    } else {
                        Value::Null
                    }
                }))
            }
            (Self::Profile, EventBody::ProfileSaved { profile, .. }) => {
                Ok(Value::String(profile.named_profile.clone()))
            }
            (Self::External, EventBody::ProfileSaved { profile, .. }) => {
                Ok(Value::Bool(profile.external))
            }
            (
                Self::Role,
                EventBody::PrincipalRegistered { role, .. }
                | EventBody::PrincipalRoleUpdated { role, .. },
            ) => Ok(role_json(role)),
            (
                Self::Role,
                EventBody::PrincipalRenamed {
                    role: Some(role), ..
                },
            ) => Ok(role_json(role)),
            (Self::Role, EventBody::PrincipalRenamed { role: None, .. }) => {
                let fallback = original.and_then(|event| match &event.body {
                    EventBody::PrincipalRegistered { role, .. } => Some(role.as_str()),
                    _ => None,
                });
                Ok(fallback.map(role_json).unwrap_or(Value::Null))
            }
            (Self::CanCreate, EventBody::GrantRecorded { active, .. }) => Ok(Value::Bool(*active)),
            _ => Err(scope::unreadable(
                "saved agent setting",
                "immutable event kind differs from setting",
            )),
        }
    }
    pub(crate) fn record<R: Snapshot>(
        self,
        agent: &AgentId,
        cx: &mut Cx<'_, R>,
    ) -> Result<Read<ProjectionRecord>> {
        match self {
            Self::Model | Self::Profile | Self::External | Self::ProviderSetting(_) => {
                cx.read.profile(agent.clone())
            }
            Self::Role => cx.read.principal(Actor::Agent(agent.clone())),
            Self::CanCreate => cx.read.grant(
                Actor::Agent(agent.clone()),
                GrantKey::AgentCanCreate(agent.clone()),
            ),
        }
        .map_err(|error| store_error(&error))
    }
}
pub struct AgentConfigThen {
    pub(crate) request: IdempotencyKey,
    pub(crate) key: String,
    pub(crate) field: Field,
    pub(crate) human_only: bool,
}
fn agent<R: Snapshot>(selector: &str, cx: &mut Cx<'_, R>) -> Result<AgentId> {
    match scope::selected_actor(cx, selector)? {
        Actor::Agent(agent) => Ok(agent),
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => Err(
            SeError::invalid("agent selector", "a saved agent, not the owner"),
        ),
    }
}
pub fn get<R: Snapshot>(input: ConfigGet, cx: &mut Cx<'_, R>) -> Result<super::ConfigValueOutput> {
    input.validate()?;
    let (selector, field) = Field::parse(&input.key)?;
    let agent = agent(selector, cx)?;
    let mut origin = format!("agent record {agent}");
    let value = match field.record(&agent, cx)? {
        Read::Present { value } => Read::Present {
            value: field.value_with_original(&value.current.body, value.original.as_deref())?,
        },
        Read::Absent { checked } => match field.default_value() {
            Some(value) => {
                origin = format!("default for agent {agent}; {checked}");
                Read::Present { value }
            }
            None => Read::Absent { checked },
        },
        other => other.map(|_| Value::Null),
    };
    Ok(super::ConfigValueOutput {
        key: input.key,
        value,
        origin: input.origin.then_some(origin),
    })
}
fn replay_target<R: Snapshot>(key: &IdempotencyKey, cx: &mut Cx<'_, R>) -> Result<Option<AgentId>> {
    let receipt = cx
        .read
        .operation_receipt(cx.admission.actor.clone(), key.clone())
        .map_err(|error| store_error(&error))?;
    match receipt {
        Read::Present { value } => {
            let event = super::receipt::committed_event(cx.read, &value)?;
            match event.body {
                EventBody::ProfileSaved { agent, .. } => Ok(Some(agent)),
                EventBody::GrantRecorded {
                    principal: Actor::Agent(agent),
                    ..
                }
                | EventBody::PrincipalRoleUpdated {
                    principal: Actor::Agent(agent),
                    ..
                } => Ok(Some(agent)),
                _ => Err(SeError::new(se_types::Detail::IdempotencyKeyReused(
                    se_types::details::IdempotencyKeyReused {
                        key: key.to_string(),
                        original_event: value.primary_event,
                    },
                ))),
            }
        }
        Read::Absent { .. } => Ok(None),
        other => {
            scope::require_present(
                other,
                "agent setting request identity",
                "Read the original agent setting request in this project and retry with the same --key; do not allocate a new key.",
            )?;
            Ok(None)
        }
    }
}
/// The agent whose settings `selector` may still change here.
fn changeable<R: Snapshot>(selector: &str, cx: &mut Cx<'_, R>) -> Result<AgentId> {
    let agent = agent(selector, cx)?;
    super::agent_transfer::refuse_moved("config.set", &agent, cx.read)?;
    Ok(agent)
}

pub fn set<R: Snapshot>(
    kernel: &Kernel,
    input: ConfigSet,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<(AtomicBatch, AgentConfigThen)> {
    input.validate()?;
    admitted(cx)?;
    let (selector, field) = Field::parse(&input.key)?;
    let key = se_config::config_policy::key_metadata(&input.key)?;
    let human_only = key.human_only() || selects_bypass(&input, Some(configuration));
    if cx
        .read
        .coordination_home_owner()
        .map_err(|error| store_error(&error))?
        .is_some()
    {
        return Err(SeError::invalid(
            "project",
            "a repository project, not the Chief of Staff's coordination home. Select a repository project with --project; Chief of Staff settings are chosen at `se chief init` and cannot be changed here",
        ));
    }
    let agent = match replay_target(&input.idempotency_key, cx)? {
        Some(agent) => agent,
        None => changeable(selector, cx)?,
    };
    // A managed agent changes only its own settings that any caller may.
    match &cx.admission.actor {
        Actor::Human(_) => {}
        Actor::Agent(caller)
            if caller == &agent
                && key.authority == se_config::config_policy::ConfigKeyAuthority::AnyCaller => {}
        Actor::Agent(_) | Actor::Guest | Actor::Remote(_) | Actor::Chief(_) => {
            return Err(SeError::new(se_types::Detail::OwnerRequired(
                se_types::details::OwnerRequired {
                    op: "config.set".into(),
                },
            )));
        }
    }
    let record = field.record(&agent, cx)?;
    let (expected, cause) = match &record {
        Read::Present { value } => (
            Expected::Revision(value.revision),
            Some(value.current.header.event.clone()),
        ),
        Read::Absent { .. } => (Expected::Absent, None),
        _ => {
            scope::require_present(
                record.clone(),
                "saved agent setting",
                "Read this agent setting in the same project before retrying with the original --key.",
            )?;
            return Err(scope::unreadable(
                "saved agent setting",
                "unavailable record",
            ));
        }
    };
    if matches!(field, Field::External)
        && input.value == "false"
        && super::tenure::Tenure::read(&agent, cx)? == Some(super::tenure::Tenure::IdleExternal)
    {
        return Err(SeError::invalid(
            "external",
            "true for a temporary external agent; retire it with delegate.cancel, or add a saved agent instead",
        ));
    }
    let body = match field {
        Field::CanCreate => EventBody::GrantRecorded {
            principal: Actor::Agent(agent.clone()),
            key: GrantKey::AgentCanCreate(agent),
            active: match input.value.as_str() {
                "true" => true,
                "false" => false,
                _ => return Err(SeError::invalid("can-create", "true or false")),
            },
            expected,
        },
        Field::Role => role_body(record, agent, &input.value, expected)?,
        Field::Model | Field::Profile | Field::External | Field::ProviderSetting(_) => {
            profile_body(field, record, agent, &input.value, expected, configuration)?
        }
    };
    let mut event = kernel.event(body, cx)?;
    event.header.cause = cause;
    let intent = serde_json::to_value(&input)
        .map_err(|error| scope::unreadable("agent setting intent", &error.to_string()))?;
    let batch = kernel.batch(
        "config.set",
        input.idempotency_key.clone(),
        intent,
        event,
        cx,
    )?;
    Ok((
        batch,
        AgentConfigThen {
            request: input.idempotency_key,
            key: input.key,
            field,
            human_only,
        },
    ))
}

/// Whether `name` refers to a custom non-preset sandbox-bypassing profile,
/// which needs the owner at a human terminal.
pub fn profile_is_custom_bypass(name: &str, configuration: Option<&ConfigFile>) -> bool {
    configuration.is_none_or(|c| {
        c.profiles.get(name).is_some_and(|p| {
            p.bypass
                && !(name == "full" && p.preset == Some(se_config::config_policy::Preset::Full))
        })
    })
}

/// Whether this call saves a custom non-preset sandbox-bypassing profile,
/// which needs the owner at a human terminal whichever caller the key itself admits.
pub(crate) fn selects_bypass(input: &ConfigSet, configuration: Option<&ConfigFile>) -> bool {
    input.key.ends_with(".profile") && profile_is_custom_bypass(&input.value, configuration)
}

fn role_body(
    record: Read<ProjectionRecord>,
    agent: AgentId,
    value: &str,
    expected: Expected,
) -> Result<EventBody<InputText>> {
    let saved = scope::require_present(
        record,
        "saved agent identity",
        "Read the saved agent in the same project before retrying with the original --key.",
    )?;
    let (name, _) = super::agent::principal_name_role(&saved)?;
    let role = if value == "null" || value.trim().is_empty() {
        String::new()
    } else {
        super::inputs::role("role", value, false)?;
        value.trim().to_owned()
    };
    Ok(EventBody::PrincipalRoleUpdated {
        principal: Actor::Agent(agent),
        name,
        role,
        expected,
    })
}

fn profile_body(
    field: Field,
    record: Read<ProjectionRecord>,
    agent: AgentId,
    value: &str,
    expected: Expected,
    configuration: &ConfigFile,
) -> Result<EventBody<InputText>> {
    let saved = scope::require_present(
        record,
        "saved agent profile",
        "Read the saved profile of this exact agent in the same project before retrying with the original --key.",
    )?;
    let EventBody::ProfileSaved { mut profile, .. } = saved.current.body else {
        return Err(scope::unreadable(
            "saved agent profile",
            "current event is not ProfileSaved",
        ));
    };
    if matches!(field, Field::Model) {
        profile.model = if value == "null" {
            None
        } else {
            super::inputs::bounded("model", value, 256, false)?;
            Some(value.to_owned())
        }
    } else if matches!(field, Field::External) {
        profile.external = match value {
            "true" => true,
            "false" => false,
            _ => return Err(SeError::invalid("external", "true or false")),
        };
    } else if let Field::ProviderSetting(field) = field {
        // An explicit update supersedes the legacy saved effort, including null.
        if field == "reasoning_effort" {
            profile.effort = None;
        }
        let mut settings = serde_json::to_value(&profile.provider_settings)
            .map_err(|error| scope::unreadable("provider settings", &error.to_string()))?;
        settings[field] = if value == "null" {
            Value::Null
        } else if field == "context_window" {
            serde_json::json!(value.parse::<u64>().map_err(|_| SeError::invalid(
                "context_window",
                "a positive token count or null"
            ))?)
        } else {
            Value::String(value.to_owned())
        };
        profile.provider_settings = serde_json::from_value(settings)
            .map_err(|_| SeError::invalid("provider settings", "valid typed provider settings"))?;
    } else {
        let provider = match profile.provider {
            se_store::Provider::Claude => se_config::config_policy::Provider::Claude,
            se_store::Provider::Codex => se_config::config_policy::Provider::Codex,
            se_store::Provider::Grapt => se_config::config_policy::Provider::Grapt,
            se_store::Provider::Acp => se_config::config_policy::Provider::Acp,
        };
        let resolved = configuration.resolve_profile(value, provider, false)?;
        profile.permission = match resolved.sandbox {
            EffectiveSandbox::ReadOnly => PermissionProfile::ReadOnly,
            EffectiveSandbox::WorkspaceWrite => PermissionProfile::WorkspaceWrite,
            EffectiveSandbox::Bypass => PermissionProfile::NamedFullBypass,
        };
        profile.named_profile = value.to_owned();
    }
    profile
        .provider_settings
        .validate(profile.provider.into())?;
    Ok(EventBody::ProfileSaved {
        agent,
        profile,
        expected,
    })
}
