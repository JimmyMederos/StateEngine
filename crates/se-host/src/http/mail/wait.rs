//! Bounded zero-wake MCP `stateengine_msg_wait` execution.
//!
//! Uses `pin!` + `.enable()` on Tokio `Notify::notified()` BEFORE every unread
//! state check so no committed message can slip between the SQLite read and
//! parking. Never holds a `MutexGuard` across `.await` and never runs SQLite
//! reads on Tokio worker threads.
use crate::client::lease::Deadline;
use crate::runtime::{BlockingClass, ExecutedCall, ExecutionContext, MailRecipient};
use se_core::{
    ops::{MessageWait, MessageWaitOutput, inputs::Validate},
    store_error::store_error,
};
use se_store::{Actor, Admission, EventBody, Scope, Snapshot};
use se_types::{AgentId, Cursor, ProjectId, Read, Result, SeError, SessionId};
use std::{sync::atomic::Ordering, time::Duration};

pub(crate) async fn execute(
    context: &ExecutionContext,
    input: MessageWait,
    admission: &Admission,
    deadline: &Deadline,
) -> Result<ExecutedCall> {
    input.validate()?;
    let (project, agent, session) = require_session_recipient(admission)?;
    let bounded_secs = input.bounded_timeout_seconds();
    let bounded_duration = Duration::from_secs(bounded_secs);
    let until = tokio::time::Instant::now() + bounded_duration;
    let recipient = MailRecipient {
        project: project.clone(),
        agent: agent.clone(),
    };
    let wait = context
        .mail_waits
        .register_mcp(session.clone(), recipient)?;
    let after = input.after.clone();

    let output = loop {
        let mut changed = std::pin::pin!(wait.signal.changed.notified());
        changed.as_mut().enable();
        if wait.signal.cancelled.load(Ordering::Acquire) {
            return Err(SeError::invalid(
                "message wait",
                "this session's wait was cancelled by session shutdown, replacement, or host stop",
            ));
        }
        let inbox = read_unread(
            context,
            admission.clone(),
            session.clone(),
            agent.clone(),
            after.clone(),
            deadline,
        )
        .await?;
        if has_fresh_mail(&inbox, after.as_ref()) {
            break to_output(inbox, false);
        }
        if bounded_duration.is_zero() {
            break to_output(inbox, true);
        }
        if tokio::time::timeout_at(until, changed).await.is_err() {
            let final_inbox = read_unread(
                context,
                admission.clone(),
                session,
                agent,
                after.clone(),
                deadline,
            )
            .await?;
            let fresh = has_fresh_mail(&final_inbox, after.as_ref());
            break to_output(final_inbox, !fresh);
        }
    };

    Ok(ExecutedCall {
        host_phases: Default::default(),
        output: output.into(),
        write_timings: None,
        committed: None,
        capture_commits: Vec::new(),
        capture_keys: Vec::new(),
    })
}

fn require_session_recipient(admission: &Admission) -> Result<(ProjectId, AgentId, SessionId)> {
    match (&admission.scope, &admission.actor, &admission.session) {
        (Scope::Project(project), Actor::Agent(agent), Some(session)) => {
            Ok((project.clone(), agent.clone(), session.clone()))
        }
        (Scope::Registry, Actor::Agent(_), _)
        | (_, Actor::Agent(_), None)
        | (_, Actor::Human(_) | Actor::Remote(_) | Actor::Guest | Actor::Chief(_), _) => {
            Err(SeError::new(se_types::Detail::CapabilityInvalid(
                se_types::details::CapabilityInvalid {
                    subject: "message.wait".into(),
                    reason: "waiting for mail requires an active agent session capability".into(),
                    next_step: "Call stateengine_msg_wait from an active agent MCP session.".into(),
                },
            )))
        }
    }
}

fn has_fresh_mail(inbox: &crate::admission::Inbox, after: Option<&Cursor>) -> bool {
    !inbox.ids.is_empty() && (after.is_none() || inbox.sent_after)
}

fn to_output(inbox: crate::admission::Inbox, timed_out: bool) -> MessageWaitOutput {
    MessageWaitOutput {
        status: if timed_out { "timeout" } else { "messages" }.into(),
        timed_out,
        ids: inbox.ids,
        cursor: inbox.cursor,
        complete: inbox.complete,
    }
}

async fn read_unread(
    context: &ExecutionContext,
    admission: Admission,
    session: SessionId,
    agent: AgentId,
    after: Option<Cursor>,
    deadline: &Deadline,
) -> Result<crate::admission::Inbox> {
    let reads = context.reads.clone();
    let generation = context.generation;
    context
        .blocking
        .run(BlockingClass::Foreground, deadline, move || {
            let phase = reads.read_phase().map_err(|e| store_error(&e))?;
            let check_gen = match phase.runtime_owner().map_err(|e| store_error(&e))? {
                Read::Present { value } if value.generation == generation => Ok(()),
                _ => Err(SeError::invalid(
                    "host generation",
                    "the same present committed runtime owner generation",
                )),
            };
            if let Err(error) = check_gen {
                return crate::runtime::executor::close_read(Err(error), phase.close());
            }
            let mut snapshot = phase
                .into_snapshot(se_core::admission::read_scope(&admission))
                .map_err(|e| store_error(&e))?;
            let result = (|| {
                let current = se_core::scope::require_present(
                    snapshot.session(session).map_err(|e| store_error(&e))?,
                    "session",
                    "Relaunch the agent if this session ended.",
                )?;
                if !matches!(current.current.body, EventBody::SessionActivated { .. }) {
                    return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                        se_types::details::CapabilityInvalid {
                            subject: "presented".into(),
                            reason: "launched session is no longer active".into(),
                            next_step: "Relaunch the agent with `se launch AGENT`.".into(),
                        },
                    )));
                }
                crate::runtime::admission::http::read_inbox(&mut snapshot, &agent, after.as_ref())
            })();
            crate::runtime::executor::close_read(result, snapshot.close())
        })
        .await
}
