//! The Chief of Staff's directives and a captain's escalations. The caller's
//! verified admission decides who may direct; the host then admits the one
//! attached project named, as the Chief of Staff or as the Owner, and runs
//! the ordinary plan there, where the store re-checks the attachment and the
//! captain inside the write.
use super::read;
use crate::client::lease::Deadline;
use crate::runtime::{ExecutedCall, ExecutionContext, HostedCall, HostedInput};
use se_core::{chief::rollup, ops::AnyOp, scope, store_error::store_error};
use se_store::{Actor, Admission, ChiefSnapshot, ChiefTargets, Scope};
use se_types::{AgentId, Detail, ProjectId, Result, SeError, details};

fn refused(reason: &str, next_step: &str) -> SeError {
    SeError::new(Detail::CapabilityInvalid(details::CapabilityInvalid {
        subject: "Chief of Staff".into(),
        reason: reason.into(),
        next_step: next_step.into(),
    }))
}

/// Who may direct and which projects: the Owner without a session, or the
/// Chief of Staff in its home; anyone else is refused by the store read.
pub(super) fn targets(context: &ExecutionContext, caller: &Admission) -> Result<ChiefTargets> {
    read(context, caller, rollup::targets)
        .map_err(|error| match error.body.detail() {
            Detail::CapabilityInvalid(detail) => refused(
                &detail.reason,
                "Only the Chief of Staff, from its own session, and the Owner use this. Inside your own project use se msg send; a project's active captain escalates with se chief escalate.",
            ),
            _ => error,
        })?
        .ok_or_else(|| {
        refused(
            "this data home has no Chief of Staff",
            "Ask the Owner to run se chief init from their own terminal.",
        )
    })
}

/// The attached project `selector` names, by exact ID or by its current
/// name, with the read-only Chief of Staff admission it is read under. A
/// name that two attached projects share, or that an unreadable project
/// might share, is refused rather than guessed.
pub(super) fn resolve(
    context: &ExecutionContext,
    caller: &Admission,
    targets: &ChiefTargets,
    selector: &str,
) -> Result<(ProjectId, Admission)> {
    let admission =
        |project: &ProjectId| rollup::project_admission(caller, &targets.chief, project.clone());
    if let Some(project) = targets.attached.iter().find(|p| p.as_str() == selector) {
        return Ok((project.clone(), admission(project)));
    }
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    for project in &targets.attached {
        match read(context, &admission(project), name) {
            Ok(name) if name == selector => found.push(project.clone()),
            Ok(_) => (),
            Err(error) => unreadable.push(format!("{project}: {}", error.body.message())),
        }
    }
    match (found.as_slice(), unreadable.is_empty()) {
        ([project], true) => Ok((project.clone(), admission(project))),
        ([], true) => Err(refused(
            &format!("no project named {selector} is attached to the Chief of Staff"),
            "Ask the Owner to run se chief attach <project> from their own terminal; se chief status lists the attached projects.",
        )),
        ([], false) | ([_], false) => Err(scope::unreadable_with(
            "attached project names",
            &unreadable.join("; "),
            "Name the project by its exact ID from se chief status.",
        )),
        _ => Err(refused(
            &format!(
                "several attached projects are named {selector}: {}",
                found
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "Name the project by its exact ID.",
        )),
    }
}

fn name(cx: &mut se_core::commit::Cx<'_, se_store::SqliteSnapshot>) -> Result<String> {
    use se_store::Snapshot;
    let project = scope::project(cx.admission)?;
    let record = cx.read.project(project).map_err(|e| store_error(&e))?;
    let record = scope::require_present(
        record,
        "attached project",
        "Ask the Owner to check se chief show.",
    )?;
    scope::project_name(&record)
        .ok_or_else(|| scope::unreadable("attached project", "the project record has no name"))
}

/// The attached project's running agent captain, which a wake targets.
fn running_captain(cx: &mut se_core::commit::Cx<'_, se_store::SqliteSnapshot>) -> Result<AgentId> {
    let project = scope::project(cx.admission)?;
    let facts = cx.read.chief_rollup().map_err(|e| store_error(&e))?;
    match facts.captain {
        None => Err(refused(
            "this project has no active agent captain to wake",
            "Ask the Owner to choose one with se captain set <agent> -p <project>.",
        )),
        Some(captain) if captain.session.is_none() => Err(refused(
            &format!(
                "the captain {} is not running, so there is nothing to wake",
                captain.name
            ),
            &format!(
                "Queue mail with se chief send (stateengine_chief_send); the captain reads it when it next starts. The Owner can start it with se launch {} -p {project} --detach.",
                captain.agent
            ),
        )),
        Some(captain) => Ok(captain.agent),
    }
}

fn selector(op: &AnyOp) -> Result<String> {
    Ok(match op {
        AnyOp::ChiefSend(input) => input.project.clone(),
        AnyOp::ChiefAssign(input) => input.project.clone(),
        AnyOp::ChiefWake(input) => input.project.clone(),
        AnyOp::ChiefRead(input) => input.project.clone(),
        AnyOp::ChiefDismiss(input) => input.project.clone(),
        other => {
            return Err(SeError::invalid(
                other.meta().name,
                "a Chief of Staff directive that names an attached project",
            ));
        }
    })
}

/// Send, assign, read, dismiss or wake on the one attached project named.
pub(super) async fn direct(
    context: &ExecutionContext,
    mut call: HostedCall,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    let HostedInput::Operation(op) = &call.input else {
        return Err(SeError::invalid("Chief of Staff directive", "an operation"));
    };
    let selector = selector(op)?;
    let wake = matches!(op, AnyOp::ChiefWake(_));
    let caller = call.admission.clone();
    let (admission, captain, attached) = context
        .run_foreground(deadline, move |context| {
            let targets = targets(context, &caller)?;
            let (project, chief) = resolve(context, &caller, &targets, &selector)?;
            let captain = if wake {
                Some(read(context, &chief, running_captain)?)
            } else {
                None
            };
            // The Owner acts as itself; the Chief of Staff acts under its own
            // admission on the attached project, never as a principal there.
            let admission = match caller.actor {
                Actor::Human(_) => Admission {
                    scope: Scope::Project(project),
                    actor: caller.actor.clone(),
                    session: None,
                    generation: caller.generation,
                },
                Actor::Agent(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => chief,
            };
            Ok((admission, captain, targets.chief))
        })
        .await?;
    call.admission = admission;
    call.selections = None;
    match (&mut call.input, captain) {
        (_, Some(captain)) => {
            // A wake only offers the captain its own pending mail: the host
            // runs it as its Owner, re-checks the attachment and the captain
            // just before the offer, and writes no fact for the Chief of Staff.
            call.admission.actor = Actor::Human(context.owner.clone());
            call.input = HostedInput::Operation(AnyOp::AgentWake(se_core::ops::AgentWake {
                target_agent_id: Some(captain),
                owner_agent: None,
                directive: Some(attached),
            }));
        }
        // The Owner writes as itself; the store re-checks this attachment.
        (HostedInput::Operation(AnyOp::ChiefSend(input)), None) => input.chief = Some(attached),
        (HostedInput::Operation(AnyOp::ChiefAssign(input)), None) => input.chief = Some(attached),
        _ => (),
    }
    crate::runtime::executor::run(context.clone(), call, deadline.clone()).await
}

/// A captain's escalation: the host reads which Chief of Staff the project
/// is attached to, records the mail there, then wakes the Chief of Staff.
pub(super) async fn escalate(
    context: &ExecutionContext,
    mut call: HostedCall,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    let caller = call.admission.clone();
    let chief = context
        .run_foreground(deadline, move |context| {
            read(context, &caller, |cx| {
                cx.read.project_chief().map_err(|e| store_error(&e))
            })
        })
        .await?;
    let HostedInput::Operation(AnyOp::ChiefEscalate(input)) = &mut call.input else {
        return Err(SeError::invalid("chief.escalate", "an escalation"));
    };
    input.chief = chief.clone();
    let quiet = input.quiet;
    let project = scope::project(&call.admission)?;
    let executed = crate::runtime::executor::run(context.clone(), call, deadline.clone()).await?;
    let Some(chief) = chief.filter(|_| !quiet) else {
        return Ok(executed);
    };
    let se_core::ops::AnyOutput::MessageSend(receipt) = &executed.output else {
        return Err(scope::unreadable(
            "Chief of Staff escalation",
            "the escalation did not return a message receipt",
        ));
    };
    let message = receipt.value.message_id.clone();
    let custody = context.custody.get().cloned().ok_or_else(|| {
        scope::unreadable(
            "Chief of Staff wake",
            "the host's process coordinator is not running",
        )
    });
    let woken = match custody {
        Ok(custody) => {
            custody
                .notify_chief(&chief, &project, &message, deadline)
                .await
        }
        Err(error) => Err(error),
    };
    woken.map_err(|error| {
            scope::unreadable_with(
                "Chief of Staff wake",
                &format!(
                    "escalation {message} is recorded, but the Chief of Staff was not woken: {}",
                    error.body.message()
                ),
                "Retry with the same request key to wake it; se chief status counts the escalation as unread meanwhile.",
            )
        })?;
    Ok(executed)
}
