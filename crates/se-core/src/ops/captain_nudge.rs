//! Whether the engine should nudge a quiet agent, decided from stored facts
//! only, so attempts and the stuck alert survive a host restart.
//!
//! A nudge is a task message from the owner through the host door that refers
//! to the agent's open assignments. Attempts are the nudges since the agent's
//! last outward progress: a message it sent, its working note, or a change to
//! one of its assignments. A turn that does none of these is not progress.
//!
//! Under an agent captain, crew are nudged and the captain hears when one is
//! stuck. On a project attached to a Chief of Staff, the captain itself, and
//! crew of a project with no agent captain, are nudged too, and the Chief of
//! Staff hears when they are stuck.
use crate::{
    commit::{Cx, MessageKind, MessageSend, OpStep},
    scope,
    store_error::store_error,
};
use se_store::{Actor, ChiefRef, Door, MailDirection, MessageQuery, ReadBudget, Snapshot};
use se_types::{AgentId, EventId, IdempotencyKey, PageRequest, Read, Result, SeError};
use std::{num::NonZeroU32, time::Duration};

/// Nudges and alerts are stored under the owner, so their words open by
/// saying the engine wrote them; the assignment ids travel as refs.
const AUTOMATED: &str = "[StateEngine automated ";
const NUDGE_TEXT: &str = "[StateEngine automated nudge] You have an open assignment and have been idle. Continue it, or tell your captain why you stopped.";
const CAPTAIN_NUDGE_TEXT: &str = "[StateEngine automated nudge] You have an open assignment and have been idle. Continue it, or tell the Chief of Staff why you stopped with stateengine_chief_escalate (se chief escalate).";
const UNLED_NUDGE_TEXT: &str = "[StateEngine automated nudge] You have an open assignment and have been idle. Continue it, or reply to this message with why you stopped.";
/// How many of the owner's newest messages to this agent are read for nudges.
const NUDGE_SCAN: u32 = 50;

/// Who hears that an agent is stuck.
#[derive(Clone, Debug)]
pub enum Alerted {
    /// The nudged agent itself, or its agent captain, in this project.
    Agent(AgentId),
    /// The Chief of Staff this project is attached to.
    Chief(ChiefRef),
}

/// A planned nudge or alert; the host's continuation returns who heard it
/// and the message it was sent.
pub type NudgeStep = OpStep<Option<(Alerted, se_types::MessageId)>, (crate::ports::Then, Alerted)>;

/// Plan the one message the stored facts call for now, if any: a nudge to the
/// agent about its open assignments, or, once the attempts are spent, one
/// stuck alert to its captain or the Chief of Staff. `chief` is the Chief of
/// Staff this project is attached to, read in this same snapshot. The
/// commit's continuation names its recipient.
pub fn plan<R: Snapshot>(
    kernel: &crate::dispatch::Kernel,
    agent: &AgentId,
    attempts: u32,
    chief: Option<&ChiefRef>,
    cx: &mut Cx<'_, R>,
) -> Result<NudgeStep> {
    let terminal = crate::admission::HumanTerminal::Refused {
        reason: "the engine sends this nudge".into(),
    };
    let owner = cx.admission.actor.clone();
    let (to, message) = match decide(agent, attempts, &owner, chief, cx)? {
        None => return Ok(OpStep::Complete(None)),
        Some(Decision::Rewake(chief, message)) => {
            return Ok(OpStep::Complete(Some((Alerted::Chief(chief), message))));
        }
        Some(Decision::Send(to, message)) => (to, message),
    };
    let step = match &to {
        Alerted::Agent(_) => kernel.plan(super::AnyOp::MessageSend(message), cx, &terminal)?,
        // No selector names the Chief of Staff, so its alert is planned
        // straight to it; the store checks the attachment as it commits.
        Alerted::Chief(chief) => {
            let recipient = Actor::Chief(Box::new(chief.clone()));
            let OpStep::Commit { batch, then } =
                super::message_send_plan::send_direct(kernel, message, recipient, cx)?
            else {
                return Err(scope::unreadable(
                    "stuck alert",
                    "the alert to the Chief of Staff did not plan a commit",
                ));
            };
            OpStep::Commit {
                batch,
                then: crate::ports::Then::MessageSend(then),
            }
        }
    };
    match step {
        OpStep::Commit { batch, then } => Ok(OpStep::Commit {
            batch,
            then: (then, to),
        }),
        _ => Err(scope::unreadable(
            "captain nudge",
            "the nudge message did not plan a commit",
        )),
    }
}

/// What the stored facts call for now.
enum Decision {
    /// Send this nudge or stuck alert.
    Send(Alerted, MessageSend),
    /// The stuck alert to the Chief of Staff is recorded; its wake may not
    /// be, so wake it again for that alert, which writes nothing new.
    Rewake(ChiefRef, se_types::MessageId),
}

fn decide<R: Snapshot>(
    agent: &AgentId,
    attempts: u32,
    owner: &Actor,
    chief: Option<&ChiefRef>,
    cx: &mut Cx<'_, R>,
) -> Result<Option<Decision>> {
    let captain = super::captain::active_captain(cx, scope::COMMITTED_READ_RECOVERY)?;
    let me = Actor::Agent(agent.clone());
    let Some((alert, nudge_text)) = route(captain.as_ref(), chief, agent) else {
        return Ok(None);
    };
    if cx
        .read
        .principal_retired(agent.clone())
        .map_err(|e| store_error(&e))?
    {
        return Ok(None);
    }
    let assignments = open_work(agent, cx)?;
    if assignments.is_empty() || super::agent_state::open_question(agent, cx)?.is_some() {
        return Ok(None);
    }
    let progress = progress(agent, &assignments, cx)?;
    // A nudge refers only to this agent's open assignments. That keeps other
    // host-door owner mail out of the count, and closing an assignment retires
    // the nudges that named it.
    let open: Vec<_> = assignments.iter().map(|(id, _)| id).collect();
    let mut nudges = Vec::new();
    for message in newest(cx, Some(me), owner.clone(), NUDGE_SCAN)? {
        let event = event(cx, &message.event)?;
        if event.header.occurred_at_us <= progress {
            break;
        }
        if event.header.door == Door::Host
            && message.kind == "task"
            && !message.refs.is_empty()
            && message.refs.iter().all(|id| open.contains(&id))
        {
            nudges.push(message.event);
        }
    }
    let refs = assignments.iter().map(|(id, _)| id.to_string());
    let Some(last) = nudges
        .first()
        .filter(|_| nudges.len() as u64 >= u64::from(attempts))
    else {
        let key = key("nudge", agent, progress, nudges.len())?;
        return Ok(Some(Decision::Send(
            Alerted::Agent(agent.clone()),
            MessageSend {
                refs: refs.collect(),
                ..message(agent, nudge_text.into(), key)
            },
        )));
    };
    let Some(alert) = alert else {
        return Ok(None);
    };
    let (recipient, to) = match &alert {
        Alerted::Agent(captain) => (Actor::Agent(captain.clone()), captain.clone()),
        Alerted::Chief(chief) => (Actor::Chief(Box::new(chief.clone())), chief.agent.clone()),
    };
    // One alert per stall: the newest nudge it names is already on record.
    if let Some(alerted) = newest(cx, Some(recipient), owner.clone(), NUDGE_SCAN)?
        .into_iter()
        .find(|message| message.refs.contains(last))
    {
        return Ok(match alert {
            Alerted::Chief(chief) => Some(Decision::Rewake(chief, alerted.message)),
            Alerted::Agent(_) => None,
        });
    }
    let name = super::receipt::actor_ref(cx.read, &Actor::Agent(agent.clone()))?.name;
    let role = if matches!(&captain, Some(captain) if *captain == Actor::Agent(agent.clone())) {
        ", the project captain,"
    } else {
        ""
    };
    let text = format!(
        "[StateEngine automated stuck alert] {name}{role} is stuck: it stayed idle on its open assignment after {} nudges with no message, working note or assignment update. Check on it or reassign the work.",
        nudges.len()
    );
    let key = key("stuck", agent, progress, nudges.len())?;
    Ok(Some(Decision::Send(
        alert,
        MessageSend {
            kind: MessageKind::Blocker,
            refs: refs.chain([last.to_string()]).collect(),
            ..message(&to, text, key)
        },
    )))
}

/// Who hears that `agent` is stuck, and what its nudge asks of it; none when
/// it is not nudged at all. Under an agent captain crew are nudged and the
/// captain alerted. On a project attached to a Chief of Staff, the captain
/// itself and crew with no agent captain are nudged and the Chief alerted.
/// Otherwise the captain is never nudged, and crew under a captain that is
/// not an agent are nudged without an alert.
fn route(
    captain: Option<&Actor>,
    chief: Option<&ChiefRef>,
    agent: &AgentId,
) -> Option<(Option<Alerted>, &'static str)> {
    let me = Actor::Agent(agent.clone());
    Some(match (captain, chief) {
        (None, None) => return None,
        (Some(captain), None) if *captain == me => return None,
        (Some(Actor::Agent(captain)), _) if captain != agent => {
            (Some(Alerted::Agent(captain.clone())), NUDGE_TEXT)
        }
        (Some(_), None) => (None, NUDGE_TEXT),
        (Some(captain), Some(chief)) if *captain == me => {
            (Some(Alerted::Chief(chief.clone())), CAPTAIN_NUDGE_TEXT)
        }
        (_, Some(chief)) => (Some(Alerted::Chief(chief.clone())), UNLED_NUDGE_TEXT),
    })
}

/// When `agent` last made outward progress: a message it sent, its working
/// note, or a change to one of its open assignments.
fn progress<R: Snapshot>(
    agent: &AgentId,
    assignments: &[(EventId, EventId)],
    cx: &mut Cx<'_, R>,
) -> Result<i64> {
    let mut progress = newest(cx, None, Actor::Agent(agent.clone()), 1)?
        .first()
        .map(|message| occurred_at(cx, &message.event))
        .transpose()?
        .unwrap_or(i64::MIN);
    // An unreadable note is never taken as no note: that could miscount attempts.
    match cx
        .read
        .working_state(agent.clone())
        .map_err(|e| store_error(&e))?
    {
        Read::Present { value } => {
            progress = progress.max(super::receipt::event_time(&value.current))
        }
        Read::Absent { .. } => {}
        other => {
            scope::require_present(other, "working note", scope::COMMITTED_READ_RECOVERY)?;
        }
    }
    for (_, latest) in assignments {
        progress = progress.max(occurred_at(cx, latest)?);
    }
    Ok(progress)
}

/// Whether a stored message is one of these engine nudges or alerts: owner
/// mail the host itself recorded, opening with the automated marker.
pub fn is_automated<R: Snapshot>(
    cx: &mut Cx<'_, R>,
    message: &se_store::MessageRecord,
) -> Result<bool> {
    let se_store::StoredText::Present(body) = &message.body else {
        return Ok(false);
    };
    if !matches!(message.sender, Actor::Human(_)) || !body.starts_with(AUTOMATED) {
        return Ok(false);
    }
    Ok(event(cx, &message.event)?.header.door == Door::Host)
}

fn message(to: &AgentId, body: String, idempotency_key: IdempotencyKey) -> MessageSend {
    MessageSend {
        to: Some(to.to_string()),
        body,
        quiet: false,
        kind: MessageKind::Task,
        refs: Vec::new(),
        reply_to: None,
        supersedes: None,
        work: None,
        idempotency_key,
    }
}

/// One key per stall and attempt, so a retried commit never sends twice.
fn key(what: &str, agent: &AgentId, progress: i64, attempt: usize) -> Result<IdempotencyKey> {
    IdempotencyKey::new(format!(
        "captain-{what}-{agent}-{}-{attempt}",
        progress.max(0)
    ))
}

/// This agent's open and working assignments with each one's latest event.
/// Blocked work has already said why it stopped, so it is never nudged.
fn open_work<R: Snapshot>(agent: &AgentId, cx: &mut Cx<'_, R>) -> Result<Vec<(EventId, EventId)>> {
    let mut work = Vec::new();
    let mut cursor = None;
    loop {
        let page = super::assignment::list(
            super::assignment::AssignmentList {
                limit: 100,
                cursor,
                status: super::assignment::AssignmentFilter::Open,
            },
            cx,
        )?;
        cursor = page.page.next().cloned();
        work.extend(
            page.page
                .into_items()
                .into_iter()
                .filter(|row| &row.assignee == agent && row.state != "blocked")
                .map(|row| (row.id, row.latest_event)),
        );
        if cursor.is_none() {
            return Ok(work);
        }
    }
}

fn newest<R: Snapshot>(
    cx: &mut Cx<'_, R>,
    recipient: Option<Actor>,
    sender: Actor,
    limit: u32,
) -> Result<Vec<se_store::MessageRecord>> {
    let query = MessageQuery {
        recipient,
        sender: Some(sender),
        kind: None,
        unread_only: false,
        full_body: false,
        direction: MailDirection::NewestFirst,
    };
    let budget = ReadBudget {
        page: PageRequest {
            after: None,
            limit: NonZeroU32::new(limit)
                .ok_or_else(|| SeError::invalid("nudge scan", "positive"))?,
            max_bytes: NonZeroU32::new(256 * 1024)
                .ok_or_else(|| SeError::invalid("nudge bytes", "positive"))?,
        },
        deadline: Duration::from_secs(2),
    };
    Ok(cx
        .read
        .messages(query, budget)
        .map_err(|e| store_error(&e))?
        .into_items())
}

fn event<R: Snapshot>(cx: &mut Cx<'_, R>, id: &EventId) -> Result<se_store::StoredEvent> {
    scope::require_present(
        cx.read.event(id.clone()).map_err(|e| store_error(&e))?,
        "nudge event",
        scope::COMMITTED_READ_RECOVERY,
    )
}

fn occurred_at<R: Snapshot>(cx: &mut Cx<'_, R>, id: &EventId) -> Result<i64> {
    Ok(event(cx, id)?.header.occurred_at_us)
}
