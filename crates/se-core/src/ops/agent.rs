//! Atomic durable identity/profile creation; starting a process is a separate
//! custody operation. Configuration here is an already resolved adapter fact.
mod configure;
mod rename;
pub use configure::{AgentConfigureThen, configure, configure_committed};
pub use rename::{AgentRenameThen, rename, rename_committed};

/// Return `(agent_id, display_name)` when `body` is a project agent principal event.
pub fn principal_agent_name(body: &EventBody<se_store::StoredText>) -> Option<(&AgentId, &str)> {
    match body {
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent),
            name,
            ..
        }
        | EventBody::PrincipalRenamed {
            principal: Actor::Agent(agent),
            name,
            ..
        }
        | EventBody::PrincipalRoleUpdated {
            principal: Actor::Agent(agent),
            name,
            ..
        } => Some((agent, name.as_str())),
        _ => None,
    }
}

/// Authoritative `(display_name, optional_role)` from a principal projection.
/// Preserves updated roles across renames and falls back to the original
/// registration role for legacy renames recorded without a carried role.
pub fn principal_name_role(
    principal: &se_store::ProjectionRecord,
) -> Result<(String, Option<String>)> {
    let non_empty = |value: &str| (!value.is_empty()).then(|| value.to_owned());
    match &principal.current.body {
        EventBody::PrincipalRegistered { name, role, .. }
        | EventBody::PrincipalRoleUpdated { name, role, .. } => Ok((name.clone(), non_empty(role))),
        EventBody::PrincipalRenamed { name, role, .. } => {
            let resolved = match role {
                Some(role) => non_empty(role),
                None => principal
                    .original
                    .as_deref()
                    .and_then(|original| match &original.body {
                        EventBody::PrincipalRegistered { role, .. } => non_empty(role),
                        _ => None,
                    }),
            };
            Ok((name.clone(), resolved))
        }
        _ => Err(scope::unreadable(
            "saved agent identity",
            "current registration/name unavailable",
        )),
    }
}

/// Read a saved agent's optional role from `read`, returning `Ok(None)` only
/// when the principal record is genuinely absent. `Unknown` and `Unreadable`
/// reads fail honestly instead of collapsing to `None`.
pub fn read_agent_role<R: Snapshot>(read: &mut R, agent: AgentId) -> Result<Option<String>> {
    let principal = read
        .principal(Actor::Agent(agent))
        .map_err(|error| store_error(&error))?;
    role_from_principal_read(principal)
}

/// Extract an optional saved role from a principal read without collapsing
/// `Unknown` or `Unreadable` reads to `None`.
pub fn role_from_principal_read(
    read: se_types::Read<se_store::ProjectionRecord>,
) -> Result<Option<String>> {
    match read {
        se_types::Read::Absent { .. } => Ok(None),
        other => {
            let principal = scope::require_present(
                other,
                "saved agent role",
                "Restore access to this agent's principal record before retrying.",
            )?;
            principal_name_role(&principal).map(|(_, role)| role)
        }
    }
}

use super::{administration::AgentCreate, inputs::Validate};
use crate::{
    commit::Cx,
    dispatch::{Kernel, admitted},
    scope,
    store_error::store_error,
};
use se_config::config_policy::{ConfigFile, EffectiveSandbox, Preset, Provider, ResolvedProfile};
use se_store::{
    Actor, AtomicBatch, EphemeralSpec, EventBody, Expected, PermissionProfile, PrincipalKind,
    Profile, Snapshot,
};
use se_types::{AgentId, Detail, IdempotencyKey, Result, SeError, details};

pub struct AgentCreateThen {
    pub(crate) request: IdempotencyKey,
}
impl AgentCreateThen {
    pub fn request(&self) -> &IdempotencyKey {
        &self.request
    }
}
pub fn create<R: Snapshot>(
    kernel: &Kernel,
    input: AgentCreate,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<(AtomicBatch, AgentCreateThen)> {
    input.validate()?;
    configuration.validate()?;
    admitted(cx)?;
    let project = scope::require_present(
        cx.read
            .project(scope::project(cx.admission)?)
            .map_err(|error| store_error(&error))?,
        "agent creation project",
        "Select an initialized project in this data home before adding an agent.",
    )?;
    let original = project.original.as_deref().unwrap_or(&project.current);
    let EventBody::ProjectRegistered { owner, .. } = &original.body else {
        return Err(scope::unreadable(
            "agent creation project",
            "original owner registration is unavailable",
        ));
    };
    let (delegated, parent) = authorize_agent_creator(owner, &input, configuration, cx)?;
    let idle_lifetime = input.idle_lifetime()?;
    let normalized = serde_json::to_value(&input)
        .map_err(|error| scope::unreadable("agent creation intent", &error.to_string()))?;
    let profile = new_profile_for(configuration, &input, parent.as_ref())?;
    if parent.is_some() {
        require_delegated_profile(configuration, &profile, false)?;
    }
    let facts = kernel.facts()?;
    let agent = facts.agent.clone();
    let identity = kernel.event(
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent.clone()),
            kind: PrincipalKind::Agent,
            owner: owner.clone(),
            created_by: Some(cx.admission.actor.clone()),
            name: input.name,
            role: input
                .role
                .as_deref()
                .map(|value| value.trim().to_owned())
                .unwrap_or_default(),
            ephemeral: match delegated {
                Some(policy) => Some(EphemeralSpec {
                    one_shot: false,
                    ttl_seconds: policy.ttl_seconds,
                    idle_ttl: false,
                    worktree: None,
                }),
                None => idle_lifetime,
            },
            expected: Expected::Absent,
        },
        cx,
    )?;
    let mut profile = kernel.event(
        EventBody::ProfileSaved {
            agent: agent.clone(),
            profile,
            expected: Expected::Absent,
        },
        cx,
    )?;
    profile.header.event = facts.profile_event.clone();
    let key = input.idempotency_key;
    let mut batch = kernel.batch("agent.create", key.clone(), normalized, identity, cx)?;
    batch.events.push(profile);
    if input.can_create {
        let mut grant = kernel.event(
            EventBody::GrantRecorded {
                principal: Actor::Agent(agent.clone()),
                key: se_store::GrantKey::AgentCanCreate(agent),
                active: true,
                expected: Expected::Absent,
            },
            cx,
        )?;
        grant.header.event = super::process_commit::derived_event(kernel, 1)?;
        batch.events.push(grant);
    }
    batch.delegated = delegated;
    Ok((batch, AgentCreateThen { request: key }))
}

fn authorize_agent_creator<R: Snapshot>(
    owner: &se_types::HumanId,
    input: &AgentCreate,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<(Option<se_store::DelegatedWrite>, Option<Profile>)> {
    match &cx.admission.actor {
        Actor::Human(human) if human == owner => Ok((None, None)),
        Actor::Agent(caller) => {
            let caller = caller.clone();
            if input.temporary || input.can_create {
                return Err(SeError::new(Detail::OwnerRequired(
                    details::OwnerRequired {
                        op: "agent.create with temporary or can_create".into(),
                    },
                )));
            }
            super::delegate::require_delegate_authority("agent.create", cx)?;
            let (parent, parent_rev) = caller_profile(&caller, cx)?;
            Ok((
                Some(delegated_write(configuration, None, Some(parent_rev))),
                Some(parent),
            ))
        }
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => Err(SeError::new(
            Detail::OwnerRequired(details::OwnerRequired {
                op: "agent.create".into(),
            }),
        )),
    }
}

pub(crate) fn permission_of(resolved: &ResolvedProfile) -> PermissionProfile {
    match resolved.sandbox {
        EffectiveSandbox::ReadOnly => PermissionProfile::ReadOnly,
        EffectiveSandbox::WorkspaceWrite => PermissionProfile::WorkspaceWrite,
        EffectiveSandbox::Bypass => PermissionProfile::NamedFullBypass,
    }
}

/// The saved launch profile for a new agent: its provider or harness, the
/// named permission profile resolved against this machine's configuration
/// (inheriting from `parent` when an agent creates a child), and the
/// configured default model when none is named.
pub(crate) fn new_profile(configuration: &ConfigFile, input: &AgentCreate) -> Result<Profile> {
    new_profile_for(configuration, input, None)
}

fn new_profile_for(
    configuration: &ConfigFile,
    input: &AgentCreate,
    parent: Option<&Profile>,
) -> Result<Profile> {
    let binding =
        crate::harness_selection::resolve(configuration, input.provider, input.harness.as_deref())?;
    let provider = binding.provider;
    input.provider_settings.validate(provider)?;
    let defaults = configuration.provider(provider);
    let max_preset = if parent.is_some() {
        MaxPresetPolicy::Enforced
    } else {
        MaxPresetPolicy::UncappedOwner
    };
    let (named_profile, resolved) = resolve_child_profile(
        configuration,
        parent,
        max_preset,
        provider,
        binding.harness.as_deref(),
        input.profile.as_deref(),
        "agent.create",
    )?;
    Ok(Profile {
        provider_settings: *input.provider_settings.clone(),
        provider: provider.into(),
        model: input
            .model
            .clone()
            .or_else(|| (!defaults.model.is_empty()).then(|| defaults.model.clone())),
        permission: permission_of(&resolved),
        harness: binding.harness,
        named_profile,
        effort: None,
        external: input.external,
    })
}

pub fn require_delegated_profile(
    configuration: &ConfigFile,
    profile: &Profile,
    remote: bool,
) -> Result<()> {
    if profile.external {
        return Err(SeError::invalid(
            "delegated profile",
            "a non-external profile",
        ));
    }
    if !profile.provider_settings.is_empty() {
        return Err(SeError::invalid(
            "provider_settings",
            "delegated agents cannot use custom provider settings or base_url",
        ));
    }
    let provider: Provider = profile.provider.into();
    let resolved = configuration.resolve_profile(&profile.named_profile, provider, true)?;
    if permission_of(&resolved) < profile.permission {
        return Err(SeError::invalid(
            "delegated profile",
            "a profile whose saved permission does not exceed its resolved config profile",
        ));
    }
    configuration.require_within_max_preset(resolved.preset, "delegation")?;
    configuration.require_delegation_allowed(
        provider,
        profile.harness.as_deref(),
        &profile.named_profile,
        remote,
    )
}

/// Load the calling agent's current saved profile and its revision.
pub(crate) fn caller_profile<R: Snapshot>(
    caller: &AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<(Profile, se_store::Revision)> {
    let saved = scope::require_present(
        cx.read
            .profile(caller.clone())
            .map_err(|error| store_error(&error))?,
        "calling agent profile",
        "Save a profile for the calling agent before delegating.",
    )?;
    let revision = saved.revision;
    let EventBody::ProfileSaved { profile, .. } = saved.current.body else {
        return Err(scope::unreadable(
            "calling agent profile",
            "profile projection has the wrong event kind",
        ));
    };
    Ok((profile, revision))
}

pub(crate) fn parent_preset(configuration: &ConfigFile, parent: &Profile) -> Result<Preset> {
    match parent.permission {
        PermissionProfile::ReadOnly => Ok(Preset::Locked),
        PermissionProfile::NamedFullBypass => Ok(Preset::Full),
        PermissionProfile::WorkspaceWrite => {
            let resolved = configuration.resolve_profile(
                &parent.named_profile,
                parent.provider.into(),
                true,
            )?;
            if permission_of(&resolved) > parent.permission {
                return Err(SeError::invalid(
                    "calling agent profile",
                    "the calling agent's named profile was widened in configuration; re-save it as Owner before delegating",
                ));
            }
            Ok(resolved.preset)
        }
    }
}

/// Fail closed: a delegated agent may never receive a wider preset or
/// permission level than its parent.
pub fn require_within_parent_preset(
    configuration: &ConfigFile,
    parent: &Profile,
    child_provider: Provider,
    child_named_profile: &str,
) -> Result<()> {
    let ceiling = parent_preset(configuration, parent)?;
    let child = configuration.resolve_profile(child_named_profile, child_provider, true)?;
    if child.preset > ceiling {
        return Err(SeError::new(Detail::CapabilityInvalid(
            details::CapabilityInvalid {
                subject: "delegation".into(),
                reason: format!(
                    "delegated agent cannot use preset '{}' because parent agent is limited to preset '{}'",
                    child.preset.name(),
                    ceiling.name()
                ),
                next_step: format!(
                    "Choose a --profile at or below '{}', or widen the parent's profile as Owner.",
                    ceiling.name()
                ),
            },
        )));
    }
    if permission_of(&child) > parent.permission {
        return Err(SeError::new(Detail::CapabilityInvalid(
            details::CapabilityInvalid {
                subject: "delegation".into(),
                reason: format!(
                    "delegated agent profile '{}' exceeds parent agent's permission level",
                    child_named_profile
                ),
                next_step:
                    "Choose a --profile no broader than the parent's, or widen the parent as Owner."
                        .into(),
            },
        )));
    }
    let (parent_network, parent_git) = parent_network_and_git(configuration, parent);
    let child_git = configuration
        .profiles
        .get(child_named_profile)
        .is_some_and(|p| p.git_write);
    if (child.network && !parent_network) || (child_git && !parent_git) {
        return Err(SeError::new(Detail::CapabilityInvalid(
            details::CapabilityInvalid {
                subject: "delegation".into(),
                reason: format!(
                    "delegated agent profile '{}' enables network or git write beyond parent agent's profile",
                    child_named_profile
                ),
                next_step:
                    "Choose a --profile no broader than the parent's, or widen the parent as Owner."
                        .into(),
            },
        )));
    }
    Ok(())
}

/// Whether `parent` may give a delegated child network access and Git
/// metadata writes: a full-bypass parent may, any other only as far as its own
/// resolved profile grants them.
pub(crate) fn parent_network_and_git(configuration: &ConfigFile, parent: &Profile) -> (bool, bool) {
    if parent.permission == PermissionProfile::NamedFullBypass {
        return (true, true);
    }
    let parent_resolved = configuration
        .resolve_profile(&parent.named_profile, parent.provider.into(), true)
        .ok()
        .filter(|resolved| permission_of(resolved) <= parent.permission);
    let network = parent_resolved.as_ref().is_some_and(|p| p.network);
    let git = parent_resolved.is_some()
        && configuration
            .profiles
            .get(&parent.named_profile)
            .is_some_and(|p| p.git_write);
    (network, git)
}

/// Whether `[delegation].max_preset` caps profile selection for this caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaxPresetPolicy {
    /// Local Owner operations stay uncapped by `[delegation].max_preset`.
    UncappedOwner,
    /// Agent-initiated and remote delegation operations enforce `[delegation].max_preset`.
    Enforced,
}

/// Resolve the launch profile for a new or delegated agent.
/// - Explicit `requested` profiles refuse if above `max_preset` (when enforced),
///   above `parent`, or unmapped on the selected ACP harness (no silent step-down).
/// - Omitted profiles inherit from `parent` when present, stepping down to the
///   closest lower preset supported by the ACP harness and failing closed when
///   no safe lower level exists (for example Antigravity, Gemini, Grok, Hermes, Muse Code, or Oh My Pi on `locked`).
pub fn resolve_child_profile(
    configuration: &ConfigFile,
    parent: Option<&Profile>,
    max_preset: MaxPresetPolicy,
    child_provider: Provider,
    child_harness: Option<&str>,
    requested: Option<&str>,
    subject: &str,
) -> Result<(String, ResolvedProfile)> {
    let effective_harness = child_harness.or(configuration.acp.harness.as_deref());
    if let Some(name) = requested {
        let resolved = match configuration.resolve_profile(name, child_provider, true) {
            Ok(resolved) => resolved,
            Err(err) => {
                if max_preset == MaxPresetPolicy::Enforced
                    && let Some(preset) = match name {
                        "locked" => Some(Preset::Locked),
                        "default" => Some(Preset::Default),
                        "full" => Some(Preset::Full),
                        _ => None,
                    }
                {
                    configuration.require_within_max_preset(preset, subject)?;
                }
                return Err(err);
            }
        };
        if max_preset == MaxPresetPolicy::Enforced {
            configuration.require_within_max_preset(resolved.preset, subject)?;
        }
        if let Some(parent) = parent {
            require_within_parent_preset(configuration, parent, child_provider, name)?;
            if child_provider == Provider::Acp && effective_harness.is_some() {
                configuration.acp_settings(effective_harness, name)?;
            }
        }
        return Ok((name.to_owned(), resolved));
    }
    let Some(parent) = parent else {
        let name = configuration.provider(child_provider).profile.clone();
        let resolved = configuration.resolve_profile(&name, child_provider, true)?;
        if max_preset == MaxPresetPolicy::Enforced {
            configuration.require_within_max_preset(resolved.preset, subject)?;
        }
        return Ok((name, resolved));
    };
    inherit_from_parent(
        configuration,
        parent,
        child_provider,
        effective_harness,
        subject,
    )
}

/// Build a temporary config with an unconfigured catalog ACP harness inserted,
/// or `None` if `harness` is already configured or not in the built-in catalog.
pub fn preview_catalog_harness(
    configuration: &ConfigFile,
    harness: &str,
) -> Result<Option<ConfigFile>> {
    if configuration.harnesses.contains_key(harness) {
        return Ok(None);
    }
    let Some(entry) = crate::harness_selection::catalog::presets()?.get(harness) else {
        return Ok(None);
    };
    let mut preview = configuration.clone();
    preview
        .harnesses
        .insert(harness.to_owned(), entry.descriptor.clone());
    Ok(Some(preview))
}

/// Resolve and authorize the child profile an agent may use to prepare an
/// unconfigured catalog ACP harness. Returns `None` if refused.
pub fn authorized_agent_catalog_profile(
    configuration: &ConfigFile,
    parent: &Profile,
    harness: &str,
    requested: Option<&str>,
) -> Result<Option<String>> {
    let Some(preview) = preview_catalog_harness(configuration, harness)? else {
        return Ok(None);
    };
    let Ok((profile, resolved)) = resolve_child_profile(
        &preview,
        Some(parent),
        MaxPresetPolicy::Enforced,
        Provider::Acp,
        Some(harness),
        requested,
        "delegate.start",
    ) else {
        return Ok(None);
    };
    let allows_bypass = parent.permission == PermissionProfile::NamedFullBypass;
    if !preview.is_delegation_allowed(Provider::Acp, Some(harness), &profile, false)
        || (!allows_bypass && resolved.sandbox == EffectiveSandbox::Bypass)
    {
        return Ok(None);
    }
    Ok(Some(profile))
}

fn inherit_from_parent(
    configuration: &ConfigFile,
    parent: &Profile,
    child_provider: Provider,
    effective_harness: Option<&str>,
    subject: &str,
) -> Result<(String, ResolvedProfile)> {
    let cap = configuration.delegation.max_preset.unwrap_or(Preset::Full);
    let start = parent_preset(configuration, parent)?.min(cap);
    let mut first_err = None;
    let mut level = Some(start);
    while let Some(cur) = level {
        let mut candidates: Vec<&str> = Vec::with_capacity(3);
        if cur == start && !parent.named_profile.is_empty() {
            candidates.push(parent.named_profile.as_str());
        }
        if !candidates.contains(&cur.name()) {
            candidates.push(cur.name());
        }
        if child_provider == Provider::Acp {
            let acp_default = configuration.providers.acp.profile.as_str();
            if !candidates.contains(&acp_default) {
                candidates.push(acp_default);
            }
        }
        for candidate in candidates {
            let Ok(resolved) = configuration.resolve_profile(candidate, child_provider, true)
            else {
                continue;
            };
            if resolved.preset != cur
                || require_within_parent_preset(configuration, parent, child_provider, candidate)
                    .is_err()
            {
                continue;
            }
            configuration.require_within_max_preset(resolved.preset, subject)?;
            if child_provider == Provider::Acp && effective_harness.is_some() {
                match configuration.acp_settings(effective_harness, candidate) {
                    Ok(_) => return Ok((candidate.to_owned(), resolved)),
                    Err(err) => {
                        first_err = first_err.or(Some(err));
                        continue;
                    }
                }
            }
            return Ok((candidate.to_owned(), resolved));
        }
        level = cur.lower();
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Err(SeError::new(Detail::CapabilityInvalid(
        details::CapabilityInvalid {
            subject: subject.into(),
            reason: format!(
                "no configured profile matches parent agent's permission level (preset '{}' or lower)",
                start.name()
            ),
            next_step: "Save a matching profile in config.toml or specify an explicit --profile within the parent's level.".into(),
        },
    )))
}

pub(crate) fn delegated_write(
    configuration: &ConfigFile,
    launch_profile: Option<se_store::Revision>,
    parent_profile: Option<se_store::Revision>,
) -> se_store::DelegatedWrite {
    se_store::DelegatedWrite {
        max_active_children: configuration.delegation.max_active_per_parent(),
        ttl_seconds: configuration.delegation.ttl_seconds(),
        max_depth: configuration.delegation.max_depth(),
        launch_profile,
        parent_profile,
        allow_captain_owner_profiles: configuration.delegation.allow_captain_owner_profiles,
    }
}

pub fn committed<R: Snapshot>(
    then: AgentCreateThen,
    receipt: se_store::CommitReceipt,
    cx: &mut Cx<'_, R>,
) -> Result<super::AgentReceipt> {
    super::receipt::receipt_key(&receipt, &then.request, "agent creation receipt")?;
    let event = super::receipt::committed_event(cx.read, &receipt)?;
    if event.header.scope != cx.admission.scope || event.header.actor != cx.admission.actor {
        return Err(scope::unreadable(
            "agent creation receipt",
            "committed scope/actor differs",
        ));
    }
    let commit = super::receipt::write_fields(&receipt, &event)?;
    let EventBody::PrincipalRegistered {
        principal: Actor::Agent(agent),
        name,
        role,
        ephemeral,
        ..
    } = event.body
    else {
        return Err(scope::unreadable(
            "agent creation receipt",
            "primary event is not an agent registration",
        ));
    };
    let mut profile = None;
    for id in &receipt.events {
        let member = scope::require_present(
            cx.read
                .event(id.clone())
                .map_err(|error| store_error(&error))?,
            "agent receipt member",
            scope::COMMITTED_READ_RECOVERY,
        )?;
        if let EventBody::ProfileSaved {
            agent: target,
            profile: saved,
            ..
        } = member.body
        {
            if target != agent
                || profile.is_some()
                || member.header.scope != cx.admission.scope
                || member.header.actor != cx.admission.actor
            {
                return Err(scope::unreadable(
                    "agent profile receipt",
                    "member does not match its original creation",
                ));
            }
            profile = Some(saved);
        }
    }
    let profile = profile.ok_or_else(|| {
        scope::unreadable(
            "agent creation receipt",
            "atomic original profile event is absent",
        )
    })?;
    let provider = Provider::from(profile.provider);
    Ok(super::AgentReceipt {
        commit,
        action: super::AgentAction::Create,
        outcome: if receipt.state == se_store::CommitState::Committed {
            super::AgentOutcome::Created
        } else {
            super::AgentOutcome::Existing
        },
        agent: super::AgentReceiptValue {
            harness: profile.harness,
            id: agent,
            name,
            provider,
            model: profile.model,
            reasoning_effort: profile
                .provider_settings
                .reasoning_effort
                .or(profile.effort),
            profile: profile.named_profile,
            role: (!role.is_empty()).then_some(role),
            idle_ttl_seconds: super::tenure::idle_ttl(ephemeral.as_ref()),
        },
        previous_name: None,
        process_started: super::NoProcessStarted,
    })
}
