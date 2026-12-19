//! The Chief of Staff's directives down to an attached project's active
//! captain, and a captain's escalations up to the Chief of Staff. The host
//! checks who called and mints the admission each plan runs under; the store
//! re-checks the attachment and the captain inside every write.
use crate::{
    commit::{Cx, MessageKind, MessageSend, MessageSendOutput, MessageSendThen, OpStep},
    ops::inputs::{Validate, bounded},
    scope,
};
use schemars::JsonSchema;
use se_store::{Actor, ChiefRef, Snapshot};
use se_types::{AgentId, Detail, IdempotencyKey, MessageId, ProjectId, Result, SeError, details};
use serde::{Deserialize, Serialize};

/// Operations the host runs under a minted Chief of Staff admission.
pub fn directs(op: &str) -> bool {
    matches!(
        op,
        "chief.send" | "chief.assign" | "chief.read" | "chief.dismiss"
    )
}

fn project_selector(value: &str) -> Result<()> {
    bounded("target_project", value, 256, false)
}

fn note() -> MessageKind {
    MessageKind::Note
}
fn blocker() -> MessageKind {
    MessageKind::Blocker
}
fn read_budget() -> u32 {
    262144
}

/// Mail to one attached project's active captain.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefSend {
    /// Attached project name or ID; `project` names the caller in MCP.
    #[serde(rename = "target_project")]
    pub project: String,
    pub body: String,
    #[serde(default = "note")]
    pub kind: MessageKind,
    #[serde(default)]
    pub refs: Vec<String>,
    #[serde(default)]
    pub reply_to: Option<MessageId>,
    /// Keep it unread without waking the captain.
    #[serde(default)]
    pub quiet: bool,
    pub idempotency_key: IdempotencyKey,
    /// The Chief of Staff the host resolved the project through; the Owner's
    /// write carries it so the store re-checks the attachment.
    #[serde(skip)]
    #[schemars(skip)]
    pub chief: Option<ChiefRef>,
}
impl Validate for ChiefSend {
    fn validate(&self) -> Result<()> {
        project_selector(&self.project)
    }
}

/// An assignment for one attached project's active captain.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefAssign {
    /// Attached project name or ID; `project` names the caller in MCP.
    #[serde(rename = "target_project")]
    pub project: String,
    pub body: String,
    pub idempotency_key: IdempotencyKey,
    /// The Chief of Staff the host resolved the project through; the Owner's
    /// write carries it so the store re-checks the attachment.
    #[serde(skip)]
    #[schemars(skip)]
    pub chief: Option<ChiefRef>,
}
impl Validate for ChiefAssign {
    fn validate(&self) -> Result<()> {
        project_selector(&self.project)
    }
}

/// Wake one attached project's running captain for its pending mail.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefWake {
    /// Attached project name or ID; `project` names the caller in MCP.
    #[serde(rename = "target_project")]
    pub project: String,
}
impl Validate for ChiefWake {
    fn validate(&self) -> Result<()> {
        project_selector(&self.project)
    }
}

/// Read one message in an attached project; mail to the Chief of Staff is
/// marked read, anything else the caller may see is only inspected.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefRead {
    /// Attached project name or ID; `project` names the caller in MCP.
    #[serde(rename = "target_project")]
    pub project: String,
    /// Message ID from se chief inbox; msg_id is also accepted.
    #[serde(rename = "message_id", alias = "msg_id")]
    pub msg_id: MessageId,
    #[serde(default = "read_budget")]
    pub budget: u32,
}
impl Validate for ChiefRead {
    fn validate(&self) -> Result<()> {
        project_selector(&self.project)?;
        crate::ops::MessageRead {
            msg_id: self.msg_id.clone(),
            budget: self.budget,
        }
        .validate()
    }
}

/// Dismiss one message to the Chief of Staff without marking it read.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefDismiss {
    /// Attached project name or ID; `project` names the caller in MCP.
    #[serde(rename = "target_project")]
    pub project: String,
    /// Message ID from se chief inbox; msg_id is also accepted.
    #[serde(rename = "message_id", alias = "msg_id")]
    pub msg_id: MessageId,
}
impl Validate for ChiefDismiss {
    fn validate(&self) -> Result<()> {
        project_selector(&self.project)
    }
}

/// A captain's mail up to the Chief of Staff its project is attached to.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChiefEscalate {
    pub body: String,
    #[serde(default = "blocker")]
    pub kind: MessageKind,
    #[serde(default)]
    pub refs: Vec<String>,
    #[serde(default)]
    pub reply_to: Option<MessageId>,
    /// Keep it unread without waking the Chief of Staff.
    #[serde(default)]
    pub quiet: bool,
    pub idempotency_key: IdempotencyKey,
    /// The Chief of Staff the host read this project is attached to.
    #[serde(skip)]
    #[schemars(skip)]
    pub chief: Option<ChiefRef>,
}
impl Validate for ChiefEscalate {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

fn refused(subject: &str, reason: &str, next_step: &str) -> SeError {
    SeError::new(Detail::CapabilityInvalid(details::CapabilityInvalid {
        subject: subject.into(),
        reason: reason.into(),
        next_step: next_step.into(),
    }))
}

/// The admissions directives run under: the host's Chief of Staff admission
/// on the attached project, or the Owner without a session there.
fn director<R: Snapshot>(cx: &Cx<'_, R>) -> Result<()> {
    scope::project(cx.admission)?;
    match (&cx.admission.actor, &cx.admission.session) {
        (Actor::Chief(_), None) | (Actor::Human(_), None) => Ok(()),
        (Actor::Chief(_) | Actor::Human(_), Some(_))
        | (Actor::Agent(_) | Actor::Remote(_) | Actor::Guest, _) => Err(refused(
            "Chief of Staff directive",
            "only the Chief of Staff and the Owner direct a project's captain this way",
            "Use se msg send or se assignment write inside your own project.",
        )),
    }
}

/// The project's active agent captain, which every directive targets.
pub fn captain<R: Snapshot>(cx: &mut Cx<'_, R>) -> Result<AgentId> {
    match crate::ops::captain::active_captain(cx, scope::COMMITTED_READ_RECOVERY)? {
        Some(Actor::Agent(agent)) => Ok(agent),
        None | Some(Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_)) => {
            Err(refused(
                "Chief of Staff directive",
                "this project has no active agent captain to receive it",
                "Ask the Owner to choose one with se captain set <agent> -p <project>, then retry.",
            ))
        }
    }
}

fn message(
    to: &AgentId,
    body: String,
    kind: MessageKind,
    refs: Vec<String>,
    reply_to: Option<MessageId>,
    quiet: bool,
    idempotency_key: IdempotencyKey,
) -> MessageSend {
    MessageSend {
        to: Some(to.to_string()),
        body,
        quiet,
        kind,
        refs,
        reply_to,
        supersedes: None,
        work: None,
        idempotency_key,
    }
}

pub fn send<R: Snapshot>(
    kernel: &crate::dispatch::Kernel,
    input: ChiefSend,
    cx: &mut Cx<'_, R>,
) -> Result<OpStep<MessageSendOutput, MessageSendThen>> {
    director(cx)?;
    let captain = captain(cx)?;
    let mail = message(
        &captain,
        input.body,
        input.kind,
        input.refs,
        input.reply_to,
        input.quiet,
        input.idempotency_key,
    );
    let mut step = crate::ops::message_send_plan::send_direct(
        kernel,
        mail,
        Actor::Agent(captain.clone()),
        cx,
    )?;
    if let OpStep::Commit { batch, .. } = &mut step {
        let guard = kernel.facts()?.profile_event.clone();
        route(kernel, batch, input.chief, captain, guard, cx)?;
    }
    Ok(step)
}

/// The Owner writes as itself, so its batch carries the directive's
/// preconditions for the store to check in the same transaction: the project
/// is still attached to that Chief of Staff and `captain` still leads it. The
/// Chief of Staff's own writes are checked through its actor instead.
fn route<R: Snapshot>(
    kernel: &crate::dispatch::Kernel,
    batch: &mut se_store::AtomicBatch,
    chief: Option<ChiefRef>,
    captain: AgentId,
    guard: se_types::EventId,
    cx: &Cx<'_, R>,
) -> Result<()> {
    if !matches!(cx.admission.actor, Actor::Human(_)) {
        return Ok(());
    }
    let chief = chief.ok_or_else(|| {
        scope::unreadable(
            "Chief of Staff directive",
            "the host did not name the Chief of Staff this project is attached to",
        )
    })?;
    let mut event = kernel.event(
        se_store::EventBody::ChiefDirectiveRouted {
            message_event: kernel.facts()?.event.clone(),
            chief,
            captain,
        },
        cx,
    )?;
    event.header.event = guard;
    batch.events.push(event);
    Ok(())
}

pub fn assign<R: Snapshot>(
    kernel: &crate::dispatch::Kernel,
    input: ChiefAssign,
    cx: &mut Cx<'_, R>,
) -> Result<crate::dispatch::PlanStep> {
    director(cx)?;
    let captain = captain(cx)?;
    let mut step = crate::ops::assignment::write(
        kernel,
        crate::ops::AssignmentWrite {
            action: crate::ops::AssignmentAction::Open,
            assignment: None,
            assignee: Some(captain.to_string()),
            body: input.body,
            idempotency_key: input.idempotency_key,
        },
        cx,
    )?;
    if let OpStep::Commit { batch, .. } = &mut step {
        // Only a done, blocker or handoff report uses this ID; an open never does.
        let guard = kernel.facts()?.notification_event.clone();
        route(kernel, batch, input.chief, captain, guard, cx)?;
    }
    Ok(step)
}

pub fn read<R: Snapshot>(
    kernel: &crate::dispatch::Kernel,
    input: ChiefRead,
    cx: &mut Cx<'_, R>,
) -> Result<crate::dispatch::PlanStep> {
    director(cx)?;
    let read = crate::ops::MessageRead {
        msg_id: input.msg_id,
        budget: input.budget,
    };
    crate::ops::message_mark::map_mark(crate::ops::message_mark::read(kernel, cx, read)?)
}

pub fn dismiss<R: Snapshot>(
    kernel: &crate::dispatch::Kernel,
    input: ChiefDismiss,
    cx: &mut Cx<'_, R>,
) -> Result<crate::dispatch::PlanStep> {
    director(cx)?;
    if !matches!(cx.admission.actor, Actor::Chief(_)) {
        return Err(refused(
            "Chief of Staff dismissal",
            "only the Chief of Staff dismisses mail addressed to it",
            "Dismiss your own mail with se msg dismiss <message> -p <project>.",
        ));
    }
    crate::ops::message_mark::map_mark(crate::ops::message_mark::plan(
        kernel,
        cx,
        input.msg_id,
        crate::ops::message_mark::Mark::Dismiss,
        None,
    )?)
}

/// Mail from the project's active captain, in its own session, to the
/// Chief of Staff its project is attached to.
pub fn escalate<R: Snapshot>(
    kernel: &crate::dispatch::Kernel,
    input: ChiefEscalate,
    cx: &mut Cx<'_, R>,
) -> Result<OpStep<MessageSendOutput, MessageSendThen>> {
    crate::dispatch::admitted(cx)?;
    let me = cx.admission.actor.clone();
    let active = crate::ops::captain::active_captain(cx, scope::COMMITTED_READ_RECOVERY)?;
    if !matches!(me, Actor::Agent(_)) || active.as_ref() != Some(&me) {
        // Mail with no recipient goes to the captain, so it works only when
        // there is one; otherwise the Owner is the one to tell.
        let next_step = if active.is_some() {
            "Tell your captain instead: se msg send --kind blocker with no recipient (stateengine_msg_send with kind \"blocker\" and no to)."
        } else {
            "This project has no active captain, so tell the Owner instead: se msg send owner --kind blocker (stateengine_msg_send with to \"owner\" and kind \"blocker\"), or ask the Owner to choose a captain with se captain set <agent>."
        };
        return Err(refused(
            "Chief of Staff escalation",
            "only the project's active captain escalates to the Chief of Staff",
            next_step,
        ));
    }
    let chief = input.chief.ok_or_else(|| {
        refused(
            "Chief of Staff escalation",
            "this project is not attached to a Chief of Staff",
            "Ask the Owner to run se chief attach <project> from their own terminal.",
        )
    })?;
    let mail = message(
        &chief.agent,
        input.body,
        input.kind,
        input.refs,
        input.reply_to,
        input.quiet,
        input.idempotency_key,
    );
    crate::ops::message_send_plan::send_direct(kernel, mail, Actor::Chief(Box::new(chief)), cx)
}

/// The note the host writes in the coordination home when mail to the
/// Chief of Staff lands in an attached project, so its running session
/// wakes through its own inbox. One per message, so a retry never repeats it.
pub fn arrival_notice(
    chief: &ChiefRef,
    project: &ProjectId,
    message: &MessageId,
) -> Result<MessageSend> {
    Ok(MessageSend {
        to: Some(chief.agent.to_string()),
        body: format!(
            "[StateEngine automated escalation] New mail for you in attached project {project}: message {message}. Read it with stateengine_chief_read (se chief read {project} {message}); list it with stateengine_chief_inbox."
        ),
        quiet: false,
        kind: MessageKind::Note,
        refs: Vec::new(),
        reply_to: None,
        supersedes: None,
        work: None,
        idempotency_key: IdempotencyKey::new(format!("chief-arrival-{message}"))?,
    })
}
