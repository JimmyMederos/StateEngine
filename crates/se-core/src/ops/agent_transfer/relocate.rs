//! Closing an agent here because it now lives in another home. The Owner's
//! command writes the bundle first; this records where it went, and refuses
//! when the agent is live or changed since.
use super::{
    AgentMove, AgentMoveOutput, AgentMovedView, admit, conflict,
    export::{moved, saved_agent},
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
pub fn already_moved<R: Snapshot>(key: &IdempotencyKey, cx: &mut Cx<'_, R>) -> Result<bool> {
    Ok(replayed(key, cx)?.is_some())
}

/// The agent an already committed move with this key closed, and where to.
fn replayed<R: Snapshot>(
    key: &IdempotencyKey,
    cx: &mut Cx<'_, R>,
) -> Result<Option<(AgentId, String, u64)>> {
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
    match event.body {
        EventBody::AgentMoved { agent, to, through } => Ok(Some((agent, to, through))),
        _ => Err(SeError::new(Detail::IdempotencyKeyReused(
            details::IdempotencyKeyReused {
                key: key.to_string(),
                original_event: receipt.primary_event,
            },
        ))),
    }
}

/// Refuses while the agent is closed or live. The write checks both again in
/// its own transaction; asking first keeps a file from being written for a
/// move that cannot happen.
pub fn require_movable<R: Snapshot>(selector: &str, cx: &mut Cx<'_, R>) -> Result<AgentId> {
    admit(OP, cx)?;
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
    Ok(agent)
}

pub fn plan<R: Snapshot>(
    kernel: &Kernel,
    input: AgentMove,
    cx: &mut Cx<'_, R>,
) -> Result<PlanStep> {
    input.validate()?;
    admit(OP, cx)?;
    let (agent, to, through) = match replayed(&input.idempotency_key, cx)? {
        // The store compares this request with the original before it applies
        // anything; the original's own position keeps the retry well formed.
        Some((agent, _, through)) => (agent, input.to, through),
        None => {
            let agent = require_movable(&input.agent, cx)?;
            let cursor = input.through.as_ref().ok_or_else(|| {
                SeError::invalid(
                    "through",
                    "the `through` of this agent's export. Move an agent with `se agent export <agent> --move-to <home> --output <file>`",
                )
            })?;
            let through = cx
                .read
                .cursor_position(cursor, PositionPurpose::Continuity(agent.clone()))
                .map_err(|error| store_error(&error))?;
            (agent, input.to, through.sequence())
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
