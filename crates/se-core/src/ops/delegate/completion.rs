//! Single atomic `Door::Host` / owner batch committing both the automated
//! completion notice (`MessageSent`) and terminal retirement (`AgentRetired`).
use super::proof::{self, DelegateWorktreeReport};
use crate::{commit::Cx, dispatch::Kernel, ops::process_commit, store_error::store_error};
use se_store::{
    Actor, AtomicBatch, EventBody, InputText, RetirementReason, Role, Snapshot, StoredEvent,
    StoredText,
};
use se_types::{AgentId, IdempotencyKey, Named, Result, SessionId};

const MAX_EXCERPT_BYTES: usize = 1_500;

/// Honest capture outcome reported in the automated completion notice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureOutcome {
    Verified,
    Incomplete,
    Disabled,
}

/// Metadata required to build the single atomic post-`SessionEnded` batch
/// containing both the automated completion notice (`MessageSent`) and
/// terminal retirement (`AgentRetired`).
pub struct CompletionNoticeInput {
    pub agent: Named<AgentId>,
    pub owner: se_types::HumanId,
    pub created_by: Option<Actor>,
    pub child_session: SessionId,
    pub provider: Option<se_store::Provider>,
    pub model: Option<String>,
    pub outcome: String,
    pub capture: CaptureOutcome,
    pub reason: RetirementReason,
    /// What the host saw of the agent's worktree, and how it left it.
    pub worktree: Option<DelegateWorktreeReport>,
}

/// What marks a notice as the host's own.
pub const NOTICE_PREFIX: &str = "[StateEngine automated notice]";

/// The first line of every notice about how a temporary agent ended, here or
/// on a paired machine. No reason means nobody could say.
pub fn notice_headline(name: &str, id: &AgentId, reason: Option<RetirementReason>) -> String {
    let ending = match reason {
        Some(RetirementReason::Completed) => "finished",
        Some(RetirementReason::ParentEnded) => "stopped because its parent session ended",
        Some(RetirementReason::Cancelled) => "was cancelled",
        Some(RetirementReason::Expired) => "expired after reaching its TTL",
        None => "is no longer followed, and how it ended is unknown",
    };
    format!("{NOTICE_PREFIX} Temporary agent {name} ({id}) {ending}.")
}

/// Build one atomic `Door::Host` / owner batch committing both `MessageSent`
/// (automated completion notice) and `AgentRetired { reason }`, keyed
/// deterministically on `child_session`. Returns `(batch, notify_agent)`.
pub fn completion_notice_batch<R: Snapshot>(
    kernel: &Kernel,
    input: CompletionNoticeInput,
    cx: &mut Cx<'_, R>,
) -> Result<(AtomicBatch, Option<AgentId>)> {
    let recipient = match input.created_by {
        Some(Actor::Agent(parent)) => {
            if cx
                .read
                .principal_retired(parent.clone())
                .map_err(|error| store_error(&error))?
            {
                Actor::Human(input.owner.clone())
            } else {
                Actor::Agent(parent)
            }
        }
        Some(Actor::Human(human)) => Actor::Human(human),
        None | Some(Actor::Remote(_) | Actor::Guest | Actor::Chief(_)) => {
            Actor::Human(input.owner.clone())
        }
    };
    let notify_agent = match &recipient {
        Actor::Agent(agent) => Some(agent.clone()),
        Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => None,
    };
    let turns = match input.capture {
        CaptureOutcome::Verified => Some(crate::ops::last_reply::latest_chat_turns(
            &input.child_session,
            64,
            256 * 1024,
            cx,
        )?),
        CaptureOutcome::Incomplete | CaptureOutcome::Disabled => None,
    };
    let excerpt = turns
        .as_ref()
        .and_then(|page| latest_assistant_excerpt(page.items()));
    let activity = proof::activity(input.capture, &input.child_session, turns.as_ref(), cx);
    let capture_label = match input.capture {
        CaptureOutcome::Verified => "verified",
        CaptureOutcome::Incomplete => "incomplete",
        CaptureOutcome::Disabled => "not captured (capture disabled)",
    };
    let provider_label = input.provider.map_or("unknown", se_store::Provider::id);
    let model_label = input.model.as_deref().unwrap_or("default");
    let headline = notice_headline(&input.agent.name, &input.agent.id, Some(input.reason));
    let reason_key = match input.reason {
        RetirementReason::Completed => "completed",
        RetirementReason::ParentEnded => "parent-ended",
        RetirementReason::Cancelled => "cancelled",
        RetirementReason::Expired => "expired",
    };
    let worktree = input
        .worktree
        .as_ref()
        .map_or_else(String::new, |worktree| format!("{}\n", worktree.text()));
    let mut text = format!(
        "{headline}\nProvider: {} ({})\nOutcome: {}\nCapture: {}\n{activity}\n{worktree}History: se history --agent {}",
        provider_label, model_label, input.outcome, capture_label, input.agent.name
    );
    if let Some(excerpt) = excerpt {
        text.push_str("\n\nFinal response excerpt:\n");
        text.push_str(&excerpt);
    } else if input.capture == CaptureOutcome::Verified {
        text.push_str("\n\nNo assistant reply was captured before exit.");
    }
    let key: IdempotencyKey = format!("ephemeral-complete-{}", input.child_session).parse()?;
    let notice = EventBody::MessageSent {
        message: kernel.facts()?.message.clone(),
        recipient,
        kind: "done".into(),
        body: InputText::Inline(text),
        refs: Vec::new(),
        reply_to: None,
        quiet: false,
    };
    let retire = EventBody::AgentRetired {
        agent: input.agent.id.clone(),
        reason: input.reason,
        final_session: Some(input.child_session.clone()),
    };
    let batch = process_commit::batch(
        kernel,
        "delegate.complete",
        key,
        serde_json::json!({
            "agent": input.agent.id,
            "session": input.child_session,
            "reason": reason_key,
        }),
        vec![notice, retire],
        cx,
    )?;
    Ok((batch, notify_agent))
}

/// The first settled turn and a witnessed exit compete for one notice.
#[derive(Clone, Copy)]
pub enum InitialTaskOutcome {
    Idle,
    Failed,
    Exited,
}

pub fn initial_task_notice<R: Snapshot>(
    kernel: &Kernel,
    agent: Named<AgentId>,
    session: SessionId,
    requester: AgentId,
    outcome: InitialTaskOutcome,
    capture: CaptureOutcome,
    cx: &mut Cx<'_, R>,
) -> Result<AtomicBatch> {
    let status = match outcome {
        InitialTaskOutcome::Idle => "is now idle and still running",
        InitialTaskOutcome::Failed => "reported a failed initial turn and is still running",
        InitialTaskOutcome::Exited => "exited before reporting back",
    };
    let name = se_types::terminal::text(&agent.name);
    let mut text = format!("{NOTICE_PREFIX} Agent {name} ({}) {status}.", agent.id);
    match capture {
        CaptureOutcome::Disabled => text.push_str("\nCapture disabled."),
        CaptureOutcome::Incomplete => text.push_str("\nCapture incomplete."),
        CaptureOutcome::Verified => {
            match crate::ops::last_reply::latest_chat_turns(&session, 64, 256 * 1024, cx) {
                Ok(turns) => match latest_assistant_excerpt(turns.items()) {
                    Some(reply) => {
                        text.push_str("\n\nFinal response excerpt:\n");
                        text.push_str(&reply);
                    }
                    None => text.push_str("\nNo assistant reply found in recent captured turns."),
                },
                Err(error) => text.push_str(&format!(
                    "\nCaptured reply unavailable ({}).",
                    error.code().as_str()
                )),
            }
        }
    }
    process_commit::batch(
        kernel,
        "agent.initial-task",
        format!("staying_initial_turn_idle-{session}").parse()?,
        serde_json::json!({"session": session, "requester": requester}),
        vec![EventBody::MessageSent {
            message: kernel.facts()?.message.clone(),
            recipient: Actor::Agent(requester),
            kind: "done".into(),
            body: InputText::Inline(text),
            refs: Vec::new(),
            reply_to: None,
            quiet: false,
        }],
        cx,
    )
}

fn latest_assistant_excerpt(newest_first: &[StoredEvent]) -> Option<String> {
    newest_first.iter().find_map(|event| match &event.body {
        EventBody::SessionTurn {
            role: Role::Assistant,
            text: StoredText::Present(text),
            ..
        } if !text.trim().is_empty() => Some(clip_utf8(
            &se_types::terminal::text(text.trim()),
            MAX_EXCERPT_BYTES,
        )),
        _ => None,
    })
}

fn clip_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Facts needed to notify the Owner that a running agent needs tool approval.
pub struct ApprovalNoticeInput {
    pub approval_id: String,
    pub agent: Named<AgentId>,
    pub owner: se_types::HumanId,
    pub provider: se_store::Provider,
    pub tool: String,
    pub summary: String,
    /// Whether `summary` shows the whole request.
    pub summary_complete: bool,
    /// Whether the request is a form, which only the Owner's answers complete.
    pub form: bool,
    pub home: std::path::PathBuf,
}

/// Build one `Door::Host` mail batch notifying the Owner of a pending approval,
/// keyed deterministically on `approval_id`.
pub fn approval_notice_batch<R: Snapshot>(
    kernel: &Kernel,
    input: ApprovalNoticeInput,
    cx: &mut Cx<'_, R>,
) -> Result<AtomicBatch> {
    let key: IdempotencyKey = format!("approval-request-{}", input.approval_id).parse()?;
    let se = super::super::AgentCommand::se_prefix(Some(&input.home));
    let shortened = if input.summary_complete {
        String::new()
    } else {
        format!("\nThe action line leaves something out. See the full request: {se} approve")
    };
    let answers = if input.form {
        " --form '{\"FIELD\": ANSWER}'"
    } else {
        ""
    };
    let text = format!(
        "[StateEngine approval needed] Agent {} ({}, {}) paused awaiting your approval.\nAction: {} — {}{shortened}\nApprove: {se} approve {}{answers}\nDeny:    {se} deny {}",
        input.agent.name,
        input.agent.id,
        input.provider.id(),
        input.tool,
        input.summary,
        input.approval_id,
        input.approval_id
    );
    let notice = EventBody::MessageSent {
        message: kernel.facts()?.message.clone(),
        recipient: Actor::Human(input.owner),
        kind: "blocker".into(),
        body: InputText::Inline(text),
        refs: Vec::new(),
        reply_to: None,
        quiet: false,
    };
    process_commit::batch(
        kernel,
        "approval.notify",
        key,
        serde_json::json!({
            "approval_id": input.approval_id,
            "agent": input.agent.id,
        }),
        vec![notice],
        cx,
    )
}
