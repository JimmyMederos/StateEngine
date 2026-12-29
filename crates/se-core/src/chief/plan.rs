//! Plans and receipts for the Owner's coordination writes and reads.
use super::*;
use crate::{
    commit::{Cx, OpStep},
    dispatch::Kernel,
    ops::{AnyOutput, inputs::Validate},
    ports::{CustodyPlan, Then},
    scope,
    store_error::store_error,
};
use se_config::config_policy::ConfigFile;
use se_store::{
    Actor, Admission, AtomicBatch, CommitReceipt, Coordination, CoordinationHome, EventBody,
    Expected, PrincipalKind, Revision, Scope, Snapshot,
};
use se_types::{Detail, EventId, HumanId, Read, SeError, details};

type PlanStep = OpStep<AnyOutput, Then, CustodyPlan>;

/// The coordination home's own name; it never appears in project lists.
const HOME_NAME: &str = "coordination";
const RETRY: &str = "Run se up or restore access to this data home's store, then retry.";

/// The verified Owner, without a session: the only caller of these writes.
fn owner<R: Snapshot>(cx: &Cx<'_, R>, op: &str) -> Result<HumanId> {
    match (&cx.admission.actor, &cx.admission.session) {
        (Actor::Human(owner), None) => Ok(owner.clone()),
        (Actor::Human(_), Some(_))
        | (Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_), _) => {
            Err(SeError::new(Detail::OwnerRequired(
                details::OwnerRequired { op: op.into() },
            )))
        }
    }
}

fn coordination<R: Snapshot>(cx: &mut Cx<'_, R>) -> Result<Coordination> {
    let read = cx.read.coordination().map_err(|e| store_error(&e))?;
    scope::require_present(read, "coordination home", RETRY)
}

/// The home's view; `command_home` is the data home its commands name.
fn home_view(home: &CoordinationHome, command_home: Option<&std::path::Path>) -> ChiefHomeView {
    // A data home no command can name gets no command rather than one that
    // would reach a different home.
    let named = match command_home {
        Some(path) => crate::ops::AgentCommand::home_argument(path).map(Some),
        None => Some(None),
    };
    ChiefHomeView {
        project: home.project.clone(),
        name: home.name.clone(),
        chief: home.chief.as_ref().map(|chief| ChiefAgentView {
            id: chief.agent.clone(),
            name: chief.name.clone(),
        }),
        connect: home.chief.as_ref().zip(named).map(|(chief, named)| {
            crate::ops::AgentCommand::external_bridge(&chief.agent, named, None)
        }),
    }
}

/// A project's current registered name, as an honest read.
fn project_name<R: Snapshot>(cx: &mut Cx<'_, R>, project: &ProjectId) -> Read<String> {
    match cx.read.project(project.clone()) {
        Ok(Read::Present { value }) => match value.current.body {
            EventBody::ProjectRegistered { name, .. }
            | EventBody::ProjectUpdated { name, .. }
            | EventBody::ProjectMoved { name, .. } => Read::Present { value: name },
            // A removed project keeps its revoked or stale attachment row.
            EventBody::ProjectRemoved { .. } => Read::Absent {
                checked: "the project was removed".into(),
            },
            _ => Read::Unknown {
                what: "the project record has no name".into(),
            },
        },
        Ok(Read::Absent { checked }) => Read::Absent { checked },
        Ok(Read::Unknown { what }) => Read::Unknown { what },
        Ok(Read::Unreadable { source, reason, .. }) => Read::Unreadable {
            source,
            reason,
            error: None,
        },
        Err(error) => Read::Unreadable {
            source: "project name".into(),
            reason: error.to_string(),
            error: None,
        },
    }
}

pub fn show<R: Snapshot>(
    command_home: Option<&std::path::Path>,
    cx: &mut Cx<'_, R>,
) -> Result<ChiefShowOutput> {
    owner(cx, "chief.show")?;
    let coordination = coordination(cx)?;
    let mut attachments = Vec::with_capacity(coordination.attachments.len());
    for attachment in coordination.attachments {
        attachments.push(ChiefAttachmentView {
            name: project_name(cx, &attachment.project),
            project: attachment.project,
            state: match attachment.state {
                se_store::AttachmentState::Attached => AttachmentStateView::Attached,
                se_store::AttachmentState::Revoked => AttachmentStateView::Revoked,
            },
        });
    }
    Ok(ChiefShowOutput {
        home: coordination
            .home
            .as_ref()
            .map(|home| home_view(home, command_home)),
        attachments,
    })
}

/// The identities `chief init` creates beyond the call's own event and agent:
/// the home project and three more events. Each is derived from this call's
/// fresh event ID with its own label, so nothing is borrowed from the slots
/// other operations allocate and no two of them can coincide.
struct InitIds {
    home: ProjectId,
    principal: EventId,
    profile: EventId,
    designation: EventId,
}
fn init_ids(kernel: &Kernel) -> Result<InitIds> {
    use sha2::{Digest, Sha256};
    let facts = kernel.facts()?;
    let millis = u64::try_from(facts.occurred_at_us / 1000)
        .map_err(|_| scope::unreadable("write allocation", "a nonnegative call time"))?;
    let random = |label: &str| {
        let digest = Sha256::digest(format!("{}\0{label}", facts.event.as_str()).as_bytes());
        let mut bytes = [0; 10];
        bytes.copy_from_slice(&digest[..10]);
        bytes
    };
    Ok(InitIds {
        home: ProjectId::from_parts(millis, random("chief.home"))?,
        principal: EventId::from_parts(millis, random("chief.principal"))?,
        profile: EventId::from_parts(millis, random("chief.profile"))?,
        designation: EventId::from_parts(millis, random("chief.designation"))?,
    })
}

fn conflict(subject: &str, reason: String, next_step: &str) -> SeError {
    SeError::new(Detail::StateConflict(details::StateConflict {
        subject: subject.into(),
        reason,
        next_step: next_step.into(),
        stop_conflict: None,
    }))
    .with_committed(se_types::ErrorCommitted::No)
}

/// An existing home is reported and nothing is written; naming a different
/// Chief of Staff than the one it has is refused rather than ignored.
fn existing(
    input: &ChiefInit,
    home: &CoordinationHome,
    command_home: Option<&std::path::Path>,
) -> Result<PlanStep> {
    if let Some(chief) = &home.chief {
        let name = input.name.as_ref().filter(|name| **name != chief.name);
        let provider = input
            .provider
            .filter(|provider| chief.provider != Some((*provider).into()));
        if name.is_some() || provider.is_some() {
            let saved = chief
                .provider
                .map(|provider| format!("{provider:?}").to_lowercase())
                .unwrap_or_else(|| "no saved provider".into());
            return Err(conflict(
                "Chief of Staff",
                format!(
                    "this data home already has Chief of Staff `{}` ({saved}); the requested name or provider differs",
                    chief.name
                ),
                "Run se chief init without --name or --provider to keep it, and see se chief show.",
            ));
        }
    }
    Ok(OpStep::Complete(
        ChiefInitOutput {
            created: false,
            home: home_view(home, command_home),
            commit: None,
        }
        .into(),
    ))
}

/// Create the coordination home and its Chief of Staff in one batch, in the
/// home's own scope. An existing home is reported and nothing is written.
pub fn init<R: Snapshot>(
    kernel: &Kernel,
    input: ChiefInit,
    configuration: &ConfigFile,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    input.validate()?;
    let owner = owner(cx, "chief.init")?;
    let chief_name = input.name.clone().unwrap_or_else(|| DEFAULT_NAME.into());
    // A retry of the request that created the home plans the same request
    // again; the store recognises its key and intent and returns the
    // original receipt, so the retry reports that write rather than none.
    let replay = match coordination(cx)?.home {
        Some(home) if home.created_key.as_ref() == Some(&input.idempotency_key) => {
            Some(home.project)
        }
        Some(home) => return existing(&input, &home, kernel.command_home()),
        None => None,
    };
    let profile = crate::ops::agent::new_profile(
        configuration,
        &crate::ops::AgentCreate {
            provider_settings: Box::default(),
            harness: None,
            name: chief_name.clone(),
            provider: input.provider,
            model: None,
            profile: None,
            role: None,
            external: false,
            temporary: false,
            idle_ttl_seconds: None,
            can_create: false,
            idempotency_key: input.idempotency_key.clone(),
        },
    )?;
    let facts = kernel.facts()?;
    let agent = facts.agent.clone();
    let ids = init_ids(kernel)?;
    // The replay must name the same home: the store finds the original
    // request by its key within that home's scope.
    let home = replay.unwrap_or_else(|| ids.home.clone());
    let admission = Admission {
        scope: Scope::Project(home.clone()),
        actor: cx.admission.actor.clone(),
        session: None,
        generation: cx.admission.generation,
    };
    let hx = Cx {
        read: &mut *cx.read,
        admission: &admission,
    };
    let created = kernel.event(
        EventBody::CoordinationHomeCreated {
            home: home.clone(),
            name: HOME_NAME.into(),
            owner: owner.clone(),
            expected: Expected::Absent,
        },
        &hx,
    )?;
    let mut principal = kernel.event(
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent.clone()),
            kind: PrincipalKind::Agent,
            owner,
            created_by: None,
            name: chief_name.clone(),
            role: "chief of staff".into(),
            ephemeral: None,
            expected: Expected::Absent,
        },
        &hx,
    )?;
    principal.header.event = ids.principal;
    let mut saved = kernel.event(
        EventBody::ProfileSaved {
            agent: agent.clone(),
            profile,
            expected: Expected::Absent,
        },
        &hx,
    )?;
    saved.header.event = ids.profile;
    let mut designated = kernel.event(
        EventBody::ChiefDesignated {
            home,
            chief: agent,
            expected: Expected::Revision(Revision {
                value: std::num::NonZeroU64::MIN,
            }),
        },
        &hx,
    )?;
    designated.header.event = ids.designation;
    let intent = serde_json::json!({"name": chief_name, "provider": input.provider});
    let key = input.idempotency_key;
    let mut batch = kernel.batch("chief.init", key.clone(), intent, created, &hx)?;
    batch.events.extend([principal, saved, designated]);
    Ok(OpStep::Commit {
        batch,
        then: Then::Chief(ChiefThen::Init { key }),
    })
}

/// Attach (or revoke) the selected project for the Chief of Staff. A replay
/// of a committed request key returns its original receipt from the store.
pub fn attachment<R: Snapshot>(
    kernel: &Kernel,
    key: IdempotencyKey,
    revoke: bool,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    let op = if revoke {
        "chief.revoke"
    } else {
        "chief.attach"
    };
    owner(cx, op)?;
    let project = scope::project(cx.admission)?;
    let coordination = coordination(cx)?;
    let Some(home) = coordination.home else {
        return Err(SeError::invalid(
            "coordination home",
            "a set-up Chief of Staff; run se chief init first",
        ));
    };
    if home.project == project {
        return Err(SeError::invalid(
            "project",
            "a repository project; the coordination home cannot be attached to itself",
        ));
    }
    let replay = matches!(
        cx.read
            .operation_receipt(cx.admission.actor.clone(), key.clone())
            .map_err(|e| store_error(&e))?,
        Read::Present { .. }
    );
    let current = coordination
        .attachments
        .iter()
        .find(|attachment| attachment.project == project);
    let attached = |state| state == se_store::AttachmentState::Attached;
    let expected = match (revoke, current) {
        (false, None) => Expected::Absent,
        (false, Some(row)) if !attached(row.state) || replay => Expected::Revision(row.revision),
        (true, Some(row)) if attached(row.state) || replay => Expected::Revision(row.revision),
        (false, Some(_)) => {
            return Err(conflict(
                &format!("project {project}"),
                "it is already attached to the Chief of Staff; nothing changed".into(),
                "See se chief show; end it with se chief revoke <project>.",
            ));
        }
        (true, _) if replay => Expected::Absent,
        (true, _) => {
            return Err(conflict(
                &format!("project {project}"),
                "it is not attached to the Chief of Staff; nothing changed".into(),
                "See se chief show; attach it with se chief attach <project>.",
            ));
        }
    };
    let body = if revoke {
        EventBody::ProjectAttachmentRevoked {
            project: project.clone(),
            home: home.project.clone(),
            expected,
        }
    } else {
        EventBody::ProjectAttached {
            project: project.clone(),
            home: home.project.clone(),
            expected,
        }
    };
    let event = kernel.event(body, cx)?;
    let intent = serde_json::json!({"project": project, "home": home.project});
    let batch: AtomicBatch = kernel.batch(op, key.clone(), intent, event, cx)?;
    Ok(OpStep::Commit {
        batch,
        then: Then::Chief(if revoke {
            ChiefThen::Revoke { key }
        } else {
            ChiefThen::Attach { key }
        }),
    })
}

/// The home's events live in its own scope, which the Owner's machine-wide
/// admission does not read; the coordination read names the event that
/// created the home, and it must be this receipt's primary event.
fn init_committed<R: Snapshot>(
    receipt: &CommitReceipt,
    command_home: Option<&std::path::Path>,
    cx: &mut Cx<'_, R>,
) -> Result<AnyOutput> {
    let home = coordination(cx)?
        .home
        .filter(|home| home.created == receipt.primary_event && home.chief.is_some())
        .ok_or_else(|| {
            scope::unreadable(
                "chief receipt",
                "the committed coordination home is not this receipt's write",
            )
        })?;
    Ok(ChiefInitOutput {
        created: true,
        home: home_view(&home, command_home),
        commit: Some(crate::ops::receipt::write_fields_at(
            receipt,
            home.created_at_us,
        )?),
    }
    .into())
}

/// The committed write, read back from the store under the caller's own
/// admission before it is reported.
pub fn committed<R: Snapshot>(
    then: ChiefThen,
    receipt: CommitReceipt,
    command_home: Option<&std::path::Path>,
    cx: &mut Cx<'_, R>,
) -> Result<AnyOutput> {
    let key = match &then {
        ChiefThen::Init { key } | ChiefThen::Attach { key } | ChiefThen::Revoke { key } => key,
    };
    crate::ops::receipt::receipt_key(&receipt, key, "chief receipt")?;
    if let ChiefThen::Init { .. } = then {
        return init_committed(&receipt, command_home, cx);
    }
    let event = crate::ops::receipt::committed_event(cx.read, &receipt)?;
    if event.header.actor != cx.admission.actor {
        return Err(scope::unreadable(
            "chief receipt",
            "committed authority differs from continuation",
        ));
    }
    let commit = crate::ops::receipt::write_fields(&receipt, &event)?;
    match (then, event.body) {
        (ChiefThen::Attach { .. }, EventBody::ProjectAttached { project, .. })
            if event.header.scope == cx.admission.scope =>
        {
            let name = scope::require_present(project_name(cx, &project), "project name", RETRY)?;
            Ok(ChiefAttachOutput {
                project,
                name,
                commit,
            }
            .into())
        }
        (ChiefThen::Revoke { .. }, EventBody::ProjectAttachmentRevoked { project, .. })
            if event.header.scope == cx.admission.scope =>
        {
            let name = scope::require_present(project_name(cx, &project), "project name", RETRY)?;
            Ok(ChiefRevokeOutput {
                project,
                name,
                commit,
            }
            .into())
        }
        _ => Err(scope::unreadable(
            "chief receipt",
            "committed event has the wrong kind or scope",
        )),
    }
}
