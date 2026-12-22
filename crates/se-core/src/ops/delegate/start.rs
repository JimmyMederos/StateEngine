//! Planning and atomic principal/profile creation for `delegate.start`.
use super::{
    DEFAULT_HANDOFF_BYTES, DelegateStart, DelegateStartPlan, MAX_TASK_BYTES, RemoteDelegation,
};
use crate::{
    commit::Cx,
    dispatch::{Kernel, admitted},
    ops::{
        continuity::handoff::{HandoffExport, export as export_handoff},
        inputs::Validate,
        process_commit, receipt,
    },
    scope,
    store_error::store_error,
};
use se_config::config_policy::ConfigFile;
use se_store::{
    Actor, AtomicBatch, EphemeralSpec, EventBody, Expected, GrantKey, PermissionProfile,
    PrincipalKind, Profile, Snapshot,
};
use se_types::{
    AgentId, Detail, IdempotencyKey, Named, NativePath, ProjectId, Read, Result, SeError, details,
};

pub fn plan_start<R: Snapshot>(
    kernel: &Kernel,
    input: DelegateStart,
    configuration: Option<&ConfigFile>,
    cx: &mut Cx<'_, R>,
) -> Result<DelegateStartPlan> {
    let configuration =
        configuration.ok_or_else(|| scope::missing_configuration("delegation configuration"))?;
    input.validate()?;
    configuration.validate()?;
    admitted(cx)?;
    // A saved caller still needs its own grant; a temporary caller's whole
    // creator chain is checked with its tree below.
    if let Actor::Agent(creator) = cx.admission.actor.clone()
        && principal_is_ephemeral(cx, &creator)? != Some(true)
    {
        require_create_grant("delegate.start", &creator, cx)?;
    }
    let requester = match cx.admission.actor {
        Actor::Agent(_) => Requester::Agent,
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => Requester::Owner,
    };
    plan_worker(kernel, input, configuration, requester, cx)
}

/// Who asks for a worker; it decides the allowed pairs and the request identity.
pub(crate) enum Requester {
    /// The local Owner may choose any configured pair.
    Owner,
    /// A local agent may choose only a `[delegation].allow` pair.
    Agent,
    /// A paired machine may choose only a `[delegation].remote_allow` pair; its
    /// worker is created by the anchor.
    Remote(Box<RemoteRequest>),
}

/// A paired machine's request as it arrived, before this machine filled any
/// default from the anchor's saved profile, so a byte-identical retry keeps
/// its key even after the Owner edits that profile.
pub(crate) struct RemoteRequest {
    pub origin: RemoteDelegation,
    pub supplied: serde_json::Value,
}

#[derive(Clone, Copy)]
enum AllowScope {
    Owner,
    Agent,
    Remote,
}

impl AllowScope {
    fn max_preset_policy(self) -> crate::ops::agent::MaxPresetPolicy {
        match self {
            Self::Owner => crate::ops::agent::MaxPresetPolicy::UncappedOwner,
            Self::Agent | Self::Remote => crate::ops::agent::MaxPresetPolicy::Enforced,
        }
    }

    fn check(
        self,
        configuration: &ConfigFile,
        provider: se_config::config_policy::Provider,
        profile: &str,
    ) -> Result<()> {
        match self {
            Self::Owner => Ok(()),
            Self::Agent => configuration.require_delegation_allowed(provider, profile, false),
            Self::Remote => configuration.require_delegation_allowed(provider, profile, true),
        }
    }
}

/// Plan one temporary worker once its caller's authority is checked.
pub(crate) fn plan_worker<R: Snapshot>(
    kernel: &Kernel,
    input: DelegateStart,
    configuration: &ConfigFile,
    requester: Requester,
    cx: &mut Cx<'_, R>,
) -> Result<DelegateStartPlan> {
    let (project_id, owner, project_name, cwd) = project_facts(cx)?;
    let allow_scope = match &requester {
        Requester::Owner => AllowScope::Owner,
        Requester::Agent => AllowScope::Agent,
        Requester::Remote(_) => AllowScope::Remote,
    };
    // The exact earlier request is found first: a retry continues its committed
    // worker, whose pair the first launch rechecks, even if the defaults this
    // request would now fill in have changed.
    let (remote, normalized_intent) = match requester {
        Requester::Remote(request) => {
            let RemoteRequest { origin, supplied } = *request;
            let intent = serde_json::json!({ "anchor": origin.anchor, "request": supplied });
            (Some(origin), intent)
        }
        Requester::Owner | Requester::Agent => (
            None,
            serde_json::to_value(&input)
                .map_err(|error| scope::unreadable("delegate intent", &error.to_string()))?,
        ),
    };
    let existing_agent = find_replayed_agent(
        kernel,
        operation(remote.as_ref()),
        &input.idempotency_key,
        &normalized_intent,
        cx,
    )?;
    let parent = if remote.is_none()
        && let Actor::Agent(caller) = cx.admission.actor.clone()
    {
        Some(crate::ops::agent::caller_profile(&caller, cx)?)
    } else {
        None
    };
    // A retry continues from what its worker committed; only a new worker
    // takes this machine's current defaults and allowlist.
    let mut launch = match &existing_agent {
        Some((agent, _)) => committed_launch(agent, cx)?,
        None => new_launch(
            &input,
            configuration,
            allow_scope,
            parent.as_ref().map(|(p, _)| p),
        )?,
    };
    let parent_profile = parent.map(|(_, rev)| rev);
    let max_active_per_parent = configuration.delegation.max_active_per_parent();
    let max_depth = configuration.delegation.max_depth();
    if existing_agent.is_none()
        && let Some(lineage) =
            enforce_active_child_cap(kernel, max_active_per_parent, max_depth, cx)?
    {
        launch.ttl_seconds = within_ancestors(launch.ttl_seconds, &lineage)?;
    }
    let (composed_task, handoff_included) = compose_task(&input, cx)?;
    let role = input
        .role
        .clone()
        .unwrap_or_else(|| "helper".to_owned())
        .to_ascii_lowercase();
    let agent_id = kernel.facts()?.agent.clone();
    let suffix = short_hex(&agent_id);
    let name = format!("tmp-{role}-{suffix}");
    Ok(DelegateStartPlan {
        project: Named {
            id: project_id,
            name: project_name,
        },
        owner,
        creator: match &remote {
            Some(origin) => Actor::Agent(origin.anchor.agent.clone()),
            None => cx.admission.actor.clone(),
        },
        cwd,
        agent_id,
        name,
        role,
        provider: launch.provider,
        stored_provider: launch.provider.into(),
        harness: launch.harness,
        model: launch.model,
        named_profile: launch.named_profile,
        permission: launch.permission,
        ephemeral: EphemeralSpec {
            one_shot: true,
            ttl_seconds: launch.ttl_seconds,
            worktree: launch.worktree,
        },
        worktree: input.worktree,
        max_active_per_parent,
        max_depth,
        parent_profile,
        composed_task,
        handoff_included,
        idempotency_key: input.idempotency_key,
        normalized_intent,
        existing_agent,
        remote,
    })
}

/// What a worker is started with.
struct Launch {
    provider: se_types::Provider,
    harness: Option<String>,
    model: Option<String>,
    named_profile: String,
    permission: PermissionProfile,
    ttl_seconds: u32,
    worktree: Option<se_store::DelegateWorktree>,
}

/// A new worker's launch from this machine's current configuration.
fn new_launch(
    input: &DelegateStart,
    configuration: &ConfigFile,
    allow_scope: AllowScope,
    parent: Option<&Profile>,
) -> Result<Launch> {
    let binding = match crate::harness_selection::resolve(
        configuration,
        input.provider,
        input.harness.as_deref(),
    ) {
        Ok(binding) => binding,
        Err(err) => {
            if !matches!(allow_scope, AllowScope::Owner)
                && let Some(harness) = input.harness.as_deref()
                && input
                    .provider
                    .is_none_or(|explicit| explicit == se_types::Provider::Acp)
                && let Some(preview) =
                    crate::ops::agent::preview_catalog_harness(configuration, harness)?
            {
                let (named_profile, _) = crate::ops::agent::resolve_child_profile(
                    &preview,
                    parent,
                    allow_scope.max_preset_policy(),
                    se_config::config_policy::Provider::Acp,
                    Some(harness),
                    input.profile.as_deref(),
                    "delegate.start",
                )?;
                allow_scope.check(
                    &preview,
                    se_config::config_policy::Provider::Acp,
                    &named_profile,
                )?;
            }
            return Err(err);
        }
    };
    let provider = binding.provider;
    let defaults = configuration.provider(provider);
    let (named_profile, resolved) = crate::ops::agent::resolve_child_profile(
        configuration,
        parent,
        allow_scope.max_preset_policy(),
        provider,
        binding.harness.as_deref(),
        input.profile.as_deref(),
        "delegate.start",
    )?;
    allow_scope.check(configuration, provider, &named_profile)?;
    if input.worktree {
        require_worktree_profile(configuration, &named_profile)?;
    }
    let configured_ttl = configuration.delegation.ttl_seconds();
    Ok(Launch {
        provider,
        harness: binding.harness,
        model: input
            .model
            .clone()
            .or_else(|| (!defaults.model.is_empty()).then(|| defaults.model.clone())),
        named_profile,
        permission: crate::ops::agent::permission_of(&resolved),
        ttl_seconds: input
            .ttl_seconds
            .map_or(configured_ttl, |requested| requested.min(configured_ttl)),
        worktree: None,
    })
}

/// A linked worktree keeps its Git metadata in the primary repository, so a
/// sandboxed profile that may write `.git` would reach every other worktree's
/// metadata too. The host never grants that; it refuses before anything exists.
/// Full bypass has no sandbox to widen, and configuration never pairs the two.
pub fn require_worktree_profile(configuration: &ConfigFile, named_profile: &str) -> Result<()> {
    let git_write = configuration
        .profiles
        .get(named_profile)
        .is_some_and(|profile| profile.git_write);
    if !git_write {
        return Ok(());
    }
    Err(SeError::new(Detail::ConfigurationInvalid(
        details::ConfigurationInvalid {
            subject: "delegate worktree profile".into(),
            reason: format!(
                "'{named_profile}' grants Git writes (git_write = true), but an isolated worktree shares its .git metadata with the project, and that shared access is never granted"
            ),
            next_step: "Use --worktree with a profile that writes only its workspace, such as --profile default, or omit --worktree and delegate in a dedicated clone.".into(),
        },
    )))
}

/// An existing worker's launch, exactly as its store saved it. It is read
/// through the creator-authorized control view, which admits a parent's own
/// worker without widening ordinary profile visibility.
fn committed_launch<R: Snapshot>(agent: &AgentId, cx: &mut Cx<'_, R>) -> Result<Launch> {
    let control = scope::require_present(
        cx.read
            .control_target(agent.clone())
            .map_err(|error| store_error(&error))?,
        "delegated worker",
        scope::COMMITTED_READ_RECOVERY,
    )?;
    let saved = scope::require_present(
        control.profile,
        "delegated worker profile",
        scope::COMMITTED_READ_RECOVERY,
    )?;
    let EventBody::ProfileSaved { profile, .. } = saved.current.body else {
        return Err(scope::unreadable(
            "delegated worker profile",
            "the profile projection has the wrong event kind",
        ));
    };
    let record = &control.principal;
    let EventBody::PrincipalRegistered {
        ephemeral: Some(spec),
        ..
    } = &record.original.as_deref().unwrap_or(&record.current).body
    else {
        return Err(scope::unreadable(
            "delegated worker",
            "the original registration is not a temporary agent",
        ));
    };
    Ok(Launch {
        provider: profile.provider.into(),
        harness: profile.harness,
        model: profile.model,
        named_profile: profile.named_profile,
        permission: profile.permission,
        ttl_seconds: spec.ttl_seconds,
        worktree: spec.worktree.clone(),
    })
}

fn operation(remote: Option<&RemoteDelegation>) -> &'static str {
    match remote {
        Some(_) => "remote.delegate",
        None => "delegate.start",
    }
}

/// Build the atomic `PrincipalRegistered { ephemeral: Some(..) } + ProfileSaved`
/// batch for a qualified `DelegateStartPlan`, rechecking the active-child cap
/// on the fresh commit snapshot so concurrent requests cannot race past it.
pub fn create_ephemeral_batch<R: Snapshot>(
    kernel: &Kernel,
    plan: &DelegateStartPlan,
    cx: &mut Cx<'_, R>,
) -> Result<AtomicBatch> {
    let operation = operation(plan.remote.as_ref());
    if find_replayed_agent(
        kernel,
        operation,
        &plan.idempotency_key,
        &plan.normalized_intent,
        cx,
    )?
    .is_none()
    {
        enforce_active_child_cap(kernel, plan.max_active_per_parent, plan.max_depth, cx)?;
    }
    let identity = EventBody::PrincipalRegistered {
        principal: Actor::Agent(plan.agent_id.clone()),
        kind: PrincipalKind::Agent,
        owner: plan.owner.clone(),
        created_by: Some(plan.creator.clone()),
        name: plan.name.clone(),
        role: plan.role.clone(),
        ephemeral: Some(plan.ephemeral.clone()),
        expected: Expected::Absent,
    };
    let profile = EventBody::ProfileSaved {
        agent: plan.agent_id.clone(),
        profile: Profile {
            provider_settings: Default::default(),
            provider: plan.stored_provider,
            model: plan.model.clone(),
            permission: plan.permission,
            harness: plan.harness.clone(),
            named_profile: plan.named_profile.clone(),
            effort: None,
            external: false,
        },
        expected: Expected::Absent,
    };
    let mut bodies = vec![identity, profile];
    if let Some(origin) = &plan.remote {
        bodies.push(EventBody::RemoteDelegateAttributed {
            record: se_store::remote::DelegateAttribution {
                anchor: origin.anchor.clone(),
                worker: plan.agent_id.clone(),
                attribution: origin.attribution.clone(),
                review: Some(origin.review.clone()),
                worker_access: origin.worker_access,
            },
        });
    }
    let mut batch = process_commit::batch(
        kernel,
        operation,
        plan.idempotency_key.clone(),
        plan.normalized_intent.clone(),
        bodies,
        cx,
    )?;
    if matches!(cx.admission.actor, Actor::Agent(_)) {
        batch.delegated = Some(se_store::DelegatedWrite {
            max_active_children: plan.max_active_per_parent,
            ttl_seconds: plan.ephemeral.ttl_seconds,
            max_depth: plan.max_depth,
            launch_profile: None,
            parent_profile: plan.parent_profile,
            // Creation never takes the captain launch exception.
            allow_captain_owner_profiles: false,
        });
    }
    Ok(batch)
}

/// Refuse when this caller already has `cap` active agents: a local caller's
/// whole delegation tree in its project, counted at every level and read with
/// the same lineage checks the writer repeats, or a remote machine's workers
/// across this whole store. A local caller's lineage is returned.
pub fn enforce_active_child_cap<R: Snapshot>(
    kernel: &Kernel,
    cap: u32,
    max_depth: u32,
    cx: &mut Cx<'_, R>,
) -> Result<Option<se_store::DelegationLineage>> {
    let (active, lineage) = match &cx.admission.actor {
        Actor::Remote(_) => (
            cx.read
                .remote_active_workers()
                .map_err(|error| store_error(&error))?,
            None,
        ),
        Actor::Agent(_) | Actor::Human(_) | Actor::Guest | Actor::Chief(_) => {
            let lineage = cx
                .read
                .delegation_lineage(max_depth, kernel.facts()?.occurred_at_us)
                .map_err(|error| store_error(&error))?;
            (lineage.tree_active, Some(lineage))
        }
    };
    if active >= cap {
        return Err(over_cap(active, cap, &cx.admission.actor));
    }
    Ok(lineage)
}

/// Seconds a new child's lifetime keeps clear of its shortest-lived temporary
/// ancestor's, so the writer, which rechecks a moment later, still finds the
/// child inside that lifetime.
const ANCESTOR_MARGIN_SECONDS: u32 = 5;

/// A new child's lifetime, lowered so it never outlives a temporary ancestor.
fn within_ancestors(ttl_seconds: u32, lineage: &se_store::DelegationLineage) -> Result<u32> {
    let Some(left) = lineage.remaining_seconds else {
        return Ok(ttl_seconds);
    };
    match left.saturating_sub(ANCESTOR_MARGIN_SECONDS) {
        0 => Err(SeError::new(Detail::StateConflict(
            details::StateConflict {
                subject: "delegate.start".into(),
                reason: format!(
                    "a temporary agent above this one has {left}s left, too little for a new helper"
                ),
                next_step: "Return your result to the parent agent instead of delegating further."
                    .into(),
            },
        ))),
        limit => Ok(ttl_seconds.min(limit)),
    }
}

/// The cap refusal, with a step the caller can actually take.
fn over_cap(active: u32, cap: u32, actor: &Actor) -> SeError {
    let (subject, reason, next_step) = match actor {
        Actor::Remote(_) => (
            "remote.delegate",
            format!(
                "this paired machine already has {active} of its {cap} allowed active workers here"
            ),
            "Wait for one of its workers to finish its turn; the destination Owner can cancel one with se delegate cancel <agent>.",
        ),
        Actor::Agent(_) | Actor::Human(_) | Actor::Guest | Actor::Chief(_) => (
            "delegate.start",
            format!(
                "this delegation tree already has {active} active agents across all its levels (cap is {cap})"
            ),
            "Wait for an active temporary agent to finish or cancel one with se delegate cancel <agent>.",
        ),
    };
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: subject.into(),
        reason,
        next_step: next_step.into(),
    }))
}

/// `Some(true)` if ephemeral, `Some(false)` if saved, `None` if absent/unreadable.
pub(crate) fn principal_is_ephemeral<R: Snapshot>(
    cx: &mut Cx<'_, R>,
    agent: &AgentId,
) -> Result<Option<bool>> {
    match cx
        .read
        .principal(Actor::Agent(agent.clone()))
        .map_err(|e| store_error(&e))?
    {
        Read::Present { value } => {
            let original = value.original.as_deref().unwrap_or(&value.current);
            Ok(Some(matches!(
                original.body,
                EventBody::PrincipalRegistered {
                    ephemeral: Some(_),
                    ..
                }
            )))
        }
        _ => Ok(None),
    }
}

/// An agent caller is a saved agent holding its create grant: `agent.create`
/// and remote delegation never take a temporary caller, which may only start
/// nested helpers through `delegate.start`.
pub(crate) fn require_delegate_authority<R: Snapshot>(op: &str, cx: &mut Cx<'_, R>) -> Result<()> {
    let Actor::Agent(creator) = cx.admission.actor.clone() else {
        return Ok(());
    };
    if principal_is_ephemeral(cx, &creator)? == Some(true) {
        return Err(SeError::new(Detail::StateConflict(
            details::StateConflict {
                subject: op.into(),
                reason: format!("temporary agents cannot use {op}; it needs a saved agent"),
                next_step: "Return your result to the parent agent, or start a temporary helper with delegate.start if your delegation tree allows another level."
                    .into(),
            },
        )));
    }
    require_create_grant(op, &creator, cx)
}

/// A saved agent caller holds its own active create grant.
fn require_create_grant<R: Snapshot>(
    op: &str,
    creator: &AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<()> {
    let grant = cx
        .read
        .grant(
            Actor::Agent(creator.clone()),
            GrantKey::AgentCanCreate(creator.clone()),
        )
        .map_err(|error| store_error(&error))?;
    match grant {
        Read::Present { value }
            if matches!(
                value.current.body,
                EventBody::GrantRecorded { active: true, .. }
            ) =>
        {
            Ok(())
        }
        Read::Absent { .. } | Read::Present { .. } => Err(SeError::new(Detail::OwnerRequired(
            details::OwnerRequired {
                op: format!(
                    "{op} without an active agent create grant (set via se config set agent.<name>.can-create true)"
                ),
            },
        ))),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("delegate create grant", &what)),
    }
}

/// The worker an earlier request with this key created. The key is resolved
/// with its whole intent, so a different request reusing it is refused.
fn find_replayed_agent<R: Snapshot>(
    kernel: &Kernel,
    operation: &'static str,
    key: &IdempotencyKey,
    intent: &serde_json::Value,
    cx: &mut Cx<'_, R>,
) -> Result<Option<(AgentId, String)>> {
    let request = kernel.request_identity(operation, key.clone(), intent)?;
    match cx
        .read
        .resolve_request(&request)
        .map_err(|error| store_error(&error))?
    {
        Read::Present { value } => committed_worker(&value, cx).map(Some),
        Read::Absent { .. } => Ok(None),
        Read::Unreadable { source, reason, .. } => Err(scope::unreadable(&source, &reason)),
        Read::Unknown { what } => Err(scope::unreadable("delegate idempotency", &what)),
    }
}

/// The worker a creation receipt committed, whichever request won the write.
pub fn committed_worker<R: Snapshot>(
    receipt: &se_store::CommitReceipt,
    cx: &mut Cx<'_, R>,
) -> Result<(AgentId, String)> {
    match receipt::committed_event(cx.read, receipt)?.body {
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent),
            name,
            ..
        } => Ok((agent, name)),
        _ => Err(scope::unreadable(
            "delegated agent registration",
            "idempotency record does not point to a principal registration",
        )),
    }
}

fn compose_task<R: Snapshot>(input: &DelegateStart, cx: &mut Cx<'_, R>) -> Result<(String, bool)> {
    let Some(handoff) = &input.handoff else {
        return Ok((input.task.clone(), false));
    };
    let exported = export_handoff(
        HandoffExport {
            from: handoff.from.clone(),
            budget: handoff.budget.unwrap_or(DEFAULT_HANDOFF_BYTES),
            since: handoff.since.clone(),
        },
        cx,
    )?;
    let composed = format!("{}\n\n---\n\n{}", exported.text, input.task);
    if composed.len() > MAX_TASK_BYTES {
        return Err(SeError::too_large(
            "delegate task with handoff",
            MAX_TASK_BYTES,
            composed.len(),
        ));
    }
    Ok((composed, true))
}

fn project_facts<R: Snapshot>(
    cx: &mut Cx<'_, R>,
) -> Result<(ProjectId, se_types::HumanId, String, NativePath)> {
    let id = scope::project(cx.admission)?;
    let project = scope::require_present(
        cx.read
            .project(id.clone())
            .map_err(|error| store_error(&error))?,
        "delegation project",
        "Select an initialized project in this data home before delegating.",
    )?;
    let owner = match &project.original.as_deref().unwrap_or(&project.current).body {
        EventBody::ProjectRegistered { owner, .. } => owner.clone(),
        _ => {
            return Err(scope::unreadable(
                "delegation project",
                "original owner registration is unavailable",
            ));
        }
    };
    let (name, roots) = match project.current.body {
        EventBody::ProjectRegistered { name, roots, .. }
        | EventBody::ProjectUpdated { name, roots, .. } => (name, roots),
        EventBody::ProjectMoved { name, to, .. } => (name, vec![to]),
        _ => {
            return Err(scope::unreadable(
                "delegation project",
                "project projection has the wrong event kind",
            ));
        }
    };
    let cwd = roots
        .first()
        .ok_or_else(|| scope::missing_project_root("delegation project"))?
        .path
        .clone();
    Ok((id, owner, name, cwd))
}

fn short_hex(agent: &AgentId) -> String {
    let raw = agent.as_str();
    let hex: String = raw
        .chars()
        .rev()
        .filter(char::is_ascii_hexdigit)
        .take(8)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if hex.len() == 8 {
        hex.to_ascii_lowercase()
    } else {
        "00000000".to_owned()
    }
}
