//! Nudge an agent that sits idle on open work: crew under a captain, and on a
//! project attached to a Chief of Staff the captain too. The idle clock is
//! monotonic and only arms the monitor's existing timed wait; what to send is
//! decided from stored facts by se-core, so attempts survive restart.
use super::supervisor::Job;
use super::*;
use crate::{client::lease::Deadline, runtime::CustodyExecutor};
use se_core::ops::captain_nudge::Alerted;
use std::{sync::atomic::Ordering, time::Duration};

impl LaunchCoordinator {
    /// Send the nudge or stuck alert that is due, if any, then return when the
    /// next one may be due: idle with no mail waiting to wake it, at least one
    /// interval after it went idle and after the engine last considered it.
    pub(super) async fn nudge(
        self: &Arc<Self>,
        state: &mut owned::Work,
        job: &Job,
        deadline: &Deadline,
    ) -> Option<tokio::time::Instant> {
        let now = tokio::time::Instant::now();
        let idle_since = state.mail.idle_since.unwrap_or(now);
        state.mail.idle_since = state.mail.turn.is_idle().then_some(idle_since);
        let (interval, attempts) = self.live_configuration().runtime.captain_nudge().ok()??;
        if job.mail_pending.load(Ordering::Acquire) || state.mail.flight.is_some() {
            return None;
        }
        let since = state.mail.idle_since?;
        let due = since.max(state.mail.last_nudge.unwrap_or(idle_since)) + interval;
        if due > now {
            return Some(due);
        }
        state.mail.last_nudge = Some(now);
        // A process the agent left running is work in progress, not a stall.
        if se_harness::observation::busy(state.meta.provider, &self.native, state.process.clone()) {
            return Some(now + interval);
        }
        if let Err(error) = self.send_nudge(state, attempts, deadline).await
            && !self
                .capability_admission
                .confirm_home_loss(&self.store.pool, deadline)
                .await
        {
            mail::diagnostic::report(state, &error);
        }
        Some(now + interval)
    }

    async fn send_nudge(
        self: &Arc<Self>,
        state: &owned::Work,
        attempts: u32,
        deadline: &Deadline,
    ) -> Result<()> {
        let deadline = &deadline.stage(Duration::from_secs(10))?;
        let admission = se_store::Admission {
            scope: state.admission.scope.clone(),
            actor: se_store::Actor::Human(self.capability_admission.owner.clone()),
            session: None,
            generation: state.admission.generation,
        };
        let agent = state.meta.agent.id.clone();
        let project = state.meta.project.id.clone();
        let sent = mail::commit::step(
            &self.store,
            admission,
            deadline,
            move |kernel, cx| {
                // Read in the same snapshot the nudge is decided in; the store
                // re-checks the attachment when an alert to it commits.
                let chief = se_store::ChiefSnapshot::project_chief(cx.read)
                    .map_err(|e| se_core::store_error::store_error(&e))?;
                se_core::ops::captain_nudge::plan(kernel, &agent, attempts, chief.as_ref(), cx)
            },
            |kernel, cx, (then, to), receipt| {
                let output = kernel.committed(then, receipt, cx)?;
                let message = match &output {
                    se_core::ops::AnyOutput::MessageSend(receipt) => {
                        receipt.value.message_id.clone()
                    }
                    _ => {
                        return Err(se_core::scope::unreadable(
                            "captain nudge",
                            "the nudge did not return a message receipt",
                        ));
                    }
                };
                Ok(Some((to, message)))
            },
        )
        .await?;
        match sent {
            None => Ok(()),
            Some((Alerted::Agent(agent), _)) => CustodyExecutor::notify_mail(
                self,
                &[crate::runtime::MailRecipient { project, agent }],
            ),
            Some((Alerted::Chief(chief), message)) => {
                self.wake_chief(&chief, &project, &message, deadline).await
            }
        }
    }

    /// Wake the Chief of Staff for `message` in `project`: write the one note
    /// for that message in its coordination home, then wake its running
    /// session. The note's key is the message's, so repeating this for the
    /// same message writes nothing more; a replayed note still wakes, since
    /// the attempt that wrote it may have ended before its wake, and a wake
    /// only re-checks unread mail.
    pub(super) async fn wake_chief(
        self: &Arc<Self>,
        chief: &se_store::ChiefRef,
        project: &se_types::ProjectId,
        message: &se_types::MessageId,
        deadline: &Deadline,
    ) -> Result<()> {
        let note = se_core::chief::arrival_notice(chief, project, message)?;
        let admission = se_store::Admission {
            scope: se_store::Scope::Project(chief.home.clone()),
            actor: se_store::Actor::Human(self.capability_admission.owner.clone()),
            session: None,
            generation: self.store.generation.get(),
        };
        let terminal = se_core::admission::HumanTerminal::Refused {
            reason: "the engine writes this note".into(),
        };
        let deadline = &deadline.stage(Duration::from_secs(10))?;
        mail::commit::step(
            &self.store,
            admission,
            deadline,
            move |kernel, cx| match kernel.plan(
                se_core::ops::AnyOp::MessageSend(note),
                cx,
                &terminal,
            )? {
                se_core::commit::OpStep::Commit { batch, then } => {
                    Ok(se_core::commit::OpStep::Commit { batch, then })
                }
                _ => Err(se_core::scope::unreadable(
                    "Chief of Staff note",
                    "the note did not plan a commit",
                )),
            },
            |kernel, cx, then, receipt| match kernel.committed(then, receipt, cx)? {
                se_core::ops::AnyOutput::MessageSend(_) => Ok(()),
                _ => Err(se_core::scope::unreadable(
                    "Chief of Staff note",
                    "the note did not return a message receipt",
                )),
            },
        )
        .await?;
        CustodyExecutor::notify_mail(
            self,
            &[crate::runtime::MailRecipient {
                project: chief.home.clone(),
                agent: chief.agent.clone(),
            }],
        )
    }
}
