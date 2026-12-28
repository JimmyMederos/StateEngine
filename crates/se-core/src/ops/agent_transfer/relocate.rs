//! Closing an agent here because it now lives in another home. The Owner's
//! command writes the bundle first; this records where it went, and refuses
//! when the agent is live or changed since.
use super::{
    AgentMove, AgentMoveOutput, AgentMovedView, admit, conflict,
    export::{moved, saved_agent},
    require_schema,
};
use crate::{
    commit::{Cx, OpStep},
    dispatch::{Kernel, PlanStep},
    ops,
    ops::inputs::Validate,
    scope,
    store_error::store_error,
};
use se_store::{EventBody, PositionPurpose, Snapshot};
use se_types::{AgentId, Detail, IdempotencyKey, Read, Result, SeError, details};

const OP: &str = "agent.move";

pub struct AgentMoveThen {
    request: IdempotencyKey,
    agent: AgentId,
}

/// Whether this request already committed, so its agent is closed and its
/// file was written then.
pub fn already_moved<R: Snapshot>(input: &AgentMove, cx: &mut Cx<'_, R>) -> Result<bool> {
    admit(OP, cx)?;
    let agent = saved_agent(cx, &input.agent)?;
    Ok(replayed(&input.idempotency_key, &agent, cx)?.is_some())
}

/// The change the already committed move of `agent` with this key was based
/// on. The same key for anything else, another agent's move included, refuses.
fn replayed<R: Snapshot>(
    key: &IdempotencyKey,
    agent: &AgentId,
    cx: &mut Cx<'_, R>,
) -> Result<Option<u64>> {
    let receipt = cx
        .read
        .operation_receipt(cx.admission.actor.clone(), key.clone())
        .map_err(|error| store_error(&error))?;
    if matches!(receipt, Read::Absent { .. }) {
        return Ok(None);
    }
    let receipt = scope::require_present(
        receipt,
        "agent move request identity",
        "Retry the original agent move in this project with the same --key; do not allocate a new key.",
    )?;
    let event = ops::receipt::committed_event(cx.read, &receipt)?;
    match event.body.agent_moved() {
        Some((moved, _, through)) if moved == agent => Ok(Some(through)),
        Some(_) | None => Err(SeError::new(Detail::IdempotencyKeyReused(
            details::IdempotencyKeyReused {
                key: key.to_string(),
                original_event: receipt.primary_event,
            },
        ))),
    }
}

/// Refuses while the agent is closed, live or holding work. The write checks
/// all of it again in its own transaction; asking first keeps a file from
/// being written for a move that cannot happen.
pub fn require_movable<R: Snapshot>(selector: &str, cx: &mut Cx<'_, R>) -> Result<AgentId> {
    admit(OP, cx)?;
    require_schema(OP, cx.read)?;
    let agent = saved_agent(cx, selector)?;
    if cx
        .read
        .principal_retired(agent.clone())
        .map_err(|error| store_error(&error))?
    {
        return Err(closed_refusal(OP, &agent, cx.read));
    }
    let control = scope::require_present(
        cx.read
            .control_target(agent.clone())
            .map_err(|error| store_error(&error))?,
        "agent to move",
        "Select an existing saved agent in this project, using its exact agent ID or registered name.",
    )?;
    if !control.sessions.is_empty() || !control.processes.is_empty() {
        let named = se_types::terminal::line(selector);
        return Err(conflict(
            OP,
            "this agent is still running or has an active session".into(),
            format!(
                "Stop it with `se stop {named}`, or end an external seat with `se external revoke {named}`, then move it."
            ),
        ));
    }
    let held = cx
        .read
        .held_assignments(
            &agent,
            se_store::read_budget(None, 1, 64 * 1024, std::time::Duration::from_secs(2)),
        )
        .map_err(|error| store_error(&error))?;
    if !held.items().is_empty() {
        return Err(conflict(
            OP,
            "this agent holds open assignments, which stay in this home".into(),
            "Find them with `se assignment list`, record each outcome with `se assignment write --action done` or `--action hand-back`, then move the agent.".into(),
        ));
    }
    Ok(agent)
}

pub fn plan<R: Snapshot>(
    kernel: &Kernel,
    input: AgentMove,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    input.validate()?;
    admit(OP, cx)?;
    let agent = saved_agent(cx, &input.agent)?;
    let to = input.to;
    let through = match replayed(&input.idempotency_key, &agent, cx)? {
        // The store compares this request with the original before it applies
        // anything; the original's own position keeps the retry well formed.
        Some(through) => through,
        None => {
            require_movable(&input.agent, cx)?;
            let cursor = input.through.as_ref().ok_or_else(|| {
                SeError::invalid(
                    "through",
                    "the `through` of this agent's export. Move an agent with `se agent export <agent> --move-to <home> --output <file>`",
                )
            })?;
            cx.read
                .cursor_position(cursor, PositionPurpose::Continuity(agent.clone()))
                .map_err(|error| store_error(&error))?
                .sequence()
        }
    };
    let intent = serde_json::json!({"agent": agent, "to": to});
    let event = kernel.event(
        EventBody::AgentMoved {
            agent: agent.clone(),
            to,
            through,
        },
        cx,
    )?;
    let batch = kernel.batch(OP, input.idempotency_key.clone(), intent, event, cx)?;
    Ok(OpStep::Commit {
        batch,
        then: crate::ports::Then::AgentMove(AgentMoveThen {
            request: input.idempotency_key,
            agent,
        }),
    })
}

pub fn committed<R: Snapshot>(
    then: AgentMoveThen,
    receipt: se_store::CommitReceipt,
    cx: &mut Cx<'_, R>,
) -> Result<AgentMoveOutput> {
    ops::receipt::receipt_key(&receipt, &then.request, "agent move receipt")?;
    let event = ops::receipt::committed_event(cx.read, &receipt)?;
    let commit = ops::receipt::write_fields(&receipt, &event)?;
    let recorded_at_us = event.recorded_at_us;
    let EventBody::AgentMoved { agent, to, .. } = event.body else {
        return Err(scope::unreadable(
            "agent move receipt",
            "primary event is not an agent move",
        ));
    };
    if agent != then.agent
        || event.header.scope != cx.admission.scope
        || event.header.actor != cx.admission.actor
    {
        return Err(scope::unreadable(
            "agent move receipt",
            "committed agent, scope or actor differs from the request",
        ));
    }
    Ok(AgentMoveOutput {
        commit,
        agent: ops::receipt::named_agent(cx.read, &agent)?,
        to,
        moved_at: ops::receipt::timestamp(recorded_at_us)?,
        export: None,
    })
}

/// Why a closed agent refuses `op`: a moved one names its new home, a retired
/// temporary one how to keep its context.
pub(crate) fn closed_refusal<R: Snapshot>(op: &str, agent: &AgentId, read: &mut R) -> SeError {
    match moved(agent, read) {
        Ok(Some(moved)) => moved_refusal(op, &moved),
        Ok(None) => ops::process_plan::retired_agent_refusal(op),
        Err(error) => error,
    }
}

/// Refuses `op` when `agent` was moved to another home.
pub(crate) fn refuse_moved<R: Snapshot>(op: &str, agent: &AgentId, read: &mut R) -> Result<()> {
    match moved(agent, read)? {
        Some(moved) => Err(moved_refusal(op, &moved)),
        None => Ok(()),
    }
}

/// [`refuse_moved`] for a keyed write the agent may have made before it moved:
/// that request still gets its receipt, which the store finds by its key.
pub(crate) fn refuse_moved_write<R: Snapshot>(
    op: &str,
    agent: &AgentId,
    key: &IdempotencyKey,
    cx: &mut Cx<'_, R>,
) -> Result<()> {
    let Some(moved) = moved(agent, cx.read)? else {
        return Ok(());
    };
    let receipt = cx
        .read
        .operation_receipt(cx.admission.actor.clone(), key.clone())
        .map_err(|error| store_error(&error))?;
    if matches!(receipt, Read::Absent { .. }) {
        return Err(moved_refusal(op, &moved));
    }
    Ok(())
}

fn moved_refusal(op: &str, moved: &AgentMovedView) -> SeError {
    conflict(
        op,
        format!("this agent was moved to {} at {}", moved.to, moved.moved_at),
        format!(
            "Continue with it in {}. Its history stays readable here with `se history`; to work here again, export it there and bring it back with `se agent import`, or add another agent with `se agent add`.",
            moved.to
        ),
    )
}
