//! Wake offers one running agent's pending mail and reports the committed
//! offer. It never launches a process and never claims the mail was read or
//! acted on: stream writes are offers, and only a positive transport or
//! provider report is reported as offered.
use super::*;
use crate::client::lease::Deadline;
use se_core::{
    commit::Cx,
    ops::{
        AgentCommand, WakeResult,
        agent_wake::{WakeLifecycle, WakeOffer, WakeOutcome, WakePlan},
    },
    scope,
    store_error::store_error,
};
use se_store::{
    Actor, EventBody, EventKind, HistoryDirection, HistoryQuery, Scope, Snapshot, StoredEvent,
    TranscriptFilter,
    mail::{MailTransport, OfferEvidence, OfferReport},
};
use se_types::Result;
use std::{sync::atomic::Ordering, time::Duration};

/// Only the newest offer matters. The exclusive floor is a store-owned
/// position, so a stale incarnation cannot masquerade as a new delivery.
fn latest_offer<R: Snapshot>(
    cx: &mut Cx<'_, R>,
    agent: se_types::AgentId,
    session: se_types::SessionId,
    since: Option<se_store::StorePosition>,
) -> Result<Option<StoredEvent>> {
    let page = cx
        .read
        .history(
            HistoryQuery {
                agent: Some(agent),
                session: Some(session),
                kinds: vec![EventKind::EffectOffered],
                families: vec![],
                transcript: TranscriptFilter::All,
                since,
                direction: HistoryDirection::NewestFirst,
            },
            crate::read_budget(None, 1, 2 * 1024 * 1024, Duration::from_secs(1)),
        )
        .map_err(|e| store_error(&e))?;
    match page.items().first() {
        Some(event) if matches!(event.body, EventBody::EffectOffered { .. }) => {
            Ok(Some(event.clone()))
        }
        None if page.window().complete() => Ok(None),
        _ => Err(scope::unreadable(
            "wake offer window",
            "the latest offer could not be established",
        )),
    }
}
impl LaunchCoordinator {
    pub(super) async fn agent_wake(
        &self,
        plan: WakePlan,
        _admission: se_store::Admission,
        deadline: &Deadline,
    ) -> Result<WakeResult> {
        let jobs = self.running_jobs(&plan)?;
        let Some(job) = jobs.first() else {
            return Ok(wake_refused(&plan.agent));
        };
        let lifecycle = WakeLifecycle {
            state: "running".into(),
            session: Some(job.session.clone()),
            lifecycle: Some(job.lifecycle.clone()),
        };
        let admission = se_store::Admission {
            scope: Scope::Project(plan.project.id.clone()),
            actor: Actor::Agent(plan.agent.id.clone()),
            session: Some(job.session.clone()),
            generation: self.store.generation.get(),
        };
        let (base_agent, base_session) = (plan.agent.id.clone(), job.session.clone());
        let baseline = self
            .store
            .read(admission.clone(), deadline, move |cx| {
                latest_offer(cx, base_agent, base_session, None)
            })
            .await?
            .map(|event| event.position);
        if let Some(chief) = &plan.directive {
            self.still_directed(chief, &plan, deadline).await?;
        }
        // The same offer pass msg send would arm: one flag, one nudge, per live job.
        for job in &jobs {
            match &plan.directive {
                // Re-checked again when the offer is reserved, however late.
                Some(chief) => {
                    *job.chief_reoffer.lock().map_err(|_| {
                        error("wake registry", "a Chief of Staff wake slot is poisoned")
                    })? = Some(chief.clone());
                }
                None => job.mail_reoffer.store(true, Ordering::Release),
            }
            job.mail_pending.store(true, Ordering::Release);
            job.wake.event.notify_one();
        }
        let stage = deadline.stage(Duration::from_secs(5))?;
        let notified = std::time::Instant::now();
        self.await_offer(&WakeWait {
            plan: &plan,
            job,
            lifecycle,
            baseline,
            admission,
            stage,
            notified,
        })
        .await
    }
    /// A Chief of Staff wake offers mail only while the project is still
    /// attached to that Chief of Staff and the target still leads it; a
    /// revoke or captain change that landed since the directive refuses it.
    async fn still_directed(
        &self,
        chief: &se_store::ChiefRef,
        plan: &WakePlan,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some(reason) = self
            .undirected(chief, &plan.project.id, &plan.agent.id, deadline)
            .await?
        else {
            return Ok(());
        };
        Err(se_types::SeError::new(se_types::Detail::CapabilityInvalid(
            se_types::details::CapabilityInvalid {
                subject: "Chief of Staff wake".into(),
                reason: reason.into(),
                next_step: "Check se chief status and retry; the Owner attaches projects with se chief attach and chooses captains with se captain set.".into(),
            },
        )))
    }
    /// Why `chief` no longer directs `agent` in `project`, read from the
    /// store now, or `None` while it is attached and `agent` is its captain.
    async fn undirected(
        &self,
        chief: &se_store::ChiefRef,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
        deadline: &Deadline,
    ) -> Result<Option<&'static str>> {
        let admission = se_store::Admission {
            scope: Scope::Project(project.clone()),
            actor: Actor::Human(self.capability_admission.owner.clone()),
            session: None,
            generation: self.store.generation.get(),
        };
        let (attached, captain) = self
            .store
            .read(admission, deadline, |cx| {
                use se_store::ChiefSnapshot;
                let attached = cx.read.project_chief().map_err(|e| store_error(&e))?;
                let raw = cx.read.active_captain().map_err(|e| store_error(&e))?;
                let captain = scope::require_present(
                    raw,
                    "captain",
                    "Run se up or restore access to the project store, then retry.",
                )?;
                Ok((attached, captain))
            })
            .await?;
        Ok(if attached.as_ref() != Some(chief) {
            Some("the project is no longer attached to this Chief of Staff")
        } else if captain != Some(Actor::Agent(agent.clone())) {
            Some("the agent is no longer this project's active captain")
        } else {
            None
        })
    }
    fn running_jobs(&self, plan: &WakePlan) -> Result<Vec<Arc<super::supervisor::Job>>> {
        let registry = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("wake registry", "launch registry is poisoned"))?;
        Ok(registry
            .values()
            .filter(|job| {
                !job.settled.load(Ordering::Acquire)
                    && job.target.0 == plan.project.id
                    && job.target.1 == plan.agent.id
            })
            .cloned()
            .collect())
    }
    /// Wait for a positive mail offer from the admitted target session,
    /// reporting the committed evidence or the elapsed wait window.
    async fn await_offer(&self, wait: &WakeWait<'_>) -> Result<WakeResult> {
        let mut latest_negative: Option<OfferReport> = None;
        let mut commits = self.store.mail_waits.commits.subscribe();
        let mut progress = wait.job.progress.subscribe();
        let grace = (wait.notified + Duration::from_secs(1)).min(wait.stage.at());
        loop {
            commits.borrow_and_update();
            progress.borrow_and_update();
            // Only report settlement from a snapshot opened after the exit.
            let settled = wait.job.settled.load(Ordering::Acquire);
            let since = wait.baseline.clone();
            let (loop_agent, loop_session) = (wait.plan.agent.id.clone(), wait.job.session.clone());
            let newest: Option<StoredEvent> = match self
                .store
                .read(wait.admission.clone(), &wait.stage, move |cx| {
                    latest_offer(cx, loop_agent, loop_session, since)
                })
                .await
            {
                Ok(event) => event,
                // The stage clock ended inside the read: report the elapsed
                // window instead of an error.
                Err(_) if wait.stage.at() <= std::time::Instant::now() => break,
                Err(error) => return Err(error),
            };
            match newest.as_ref().and_then(classify_offer) {
                Some(Ok(offer)) => {
                    return Ok(WakeResult {
                        outcome: WakeOutcome::Offered,
                        agent: wait.plan.agent.clone(),
                        lifecycle: wait.lifecycle.clone(),
                        offer: Some(offer),
                        detail: None,
                        remedy: None,
                    });
                }
                Some(Err(report)) => latest_negative = Some(report),
                None => {}
            }
            // A pass finishing during the snapshot may have committed
            // its offer after our read pin. Check it before reporting absence.
            if progress
                .has_changed()
                .map_err(|e| error("wake delivery", e))?
            {
                continue;
            }
            if settled {
                return Ok(pending(
                    wait.plan.agent.clone(),
                    WakeLifecycle {
                        state: "not_running".into(),
                        session: Some(wait.job.session.clone()),
                        lifecycle: Some(wait.job.lifecycle.clone()),
                    },
                    latest_negative,
                    "the agent process ended before a positive offer was committed; the mail stays queued for its next launch",
                ));
            }
            // The supervisor clears the flag when its delivery pass finishes.
            // A second without a committed offer then proves this window will
            // not produce one.
            let before_grace = std::time::Instant::now() < grace;
            if !before_grace && !wait.job.mail_pending.load(Ordering::Acquire) {
                return Ok(wait.unoffered(&self.options.home, latest_negative));
            }
            // Delivery may finish without a commit. Its notification and
            // the one grace boundary keep that outcome prompt, too.
            let until = if before_grace { grace } else { wait.stage.at() };
            tokio::select! {
                changed = commits.changed() => changed.map_err(|e| error("wake commits", e))?,
                changed = progress.changed() => changed.map_err(|e| error("wake delivery", e))?,
                () = tokio::time::sleep_until(until.into()) => {}
            }
            if wait.stage.remaining().is_err() {
                break;
            }
        }
        Ok(pending(
            wait.plan.agent.clone(),
            wait.lifecycle.clone(),
            latest_negative,
            "no positive mail offer was committed within the wait window; the mail stays queued for the agent's next read",
        ))
    }
}
/// Why the finished delivery pass left headless provider mail unoffered.
pub fn unoffered_wake_hint(
    agent: &se_types::AgentId,
    project: &se_types::ProjectId,
    home: &std::path::Path,
    flight_offered: Option<bool>,
    idle: bool,
    binding_failed: bool,
) -> Option<(String, String)> {
    let status_check = match AgentCommand::home_argument(home) {
        Some("") => "Check `se status` for the failure".to_owned(),
        Some(value) => match AgentCommand::quoted_word(value) {
            Some(quoted) => format!("Check `se --home {quoted} status` for the failure"),
            None => format!(
                "Check status for this home ({}) for the failure",
                AgentCommand::HOME_UNAVAILABLE
            ),
        },
        None => format!(
            "Check status for this home ({}) for the failure",
            AgentCommand::HOME_UNAVAILABLE
        ),
    };
    let (detail, wait_msg, tail) = match flight_offered {
        Some(true) => (
            "an earlier mail notice was offered and neither its receipt nor a read of that mail is recorded yet; newer mail is offered after that",
            "Wait for the agent to read its inbox",
            "to offer all unread mail again.",
        ),
        None if binding_failed => (
            "the running session recorded a failure and cannot receive mail",
            status_check.as_str(),
            "to start a fresh session and offer pending mail.",
        ),
        None if !idle => (
            "the provider is in the middle of a turn; mail is offered when that turn ends",
            "Wait for the turn to end",
            "to end the turn and offer the mail; the stop interrupts its current work.",
        ),
        _ => return None,
    };
    let restart = match (
        AgentCommand::stop_in_home(agent, home, project),
        AgentCommand::launch_in_home(agent, home, project, false),
    ) {
        (Some(stop), Some(launch)) => format!("run `{}` then `{}`", stop.command, launch.command),
        _ => format!(
            "stop and relaunch {agent} for this home ({})",
            AgentCommand::HOME_UNAVAILABLE
        ),
    };
    Some((detail.into(), format!("{wait_msg}, or {restart} {tail}")))
}
struct WakeWait<'a> {
    plan: &'a WakePlan,
    job: &'a Arc<super::supervisor::Job>,
    lifecycle: WakeLifecycle,
    baseline: Option<se_store::StorePosition>,
    admission: se_store::Admission,
    stage: Deadline,
    notified: std::time::Instant,
}
impl WakeWait<'_> {
    fn unoffered(&self, home: &std::path::Path, negative: Option<OfferReport>) -> WakeResult {
        // Committed negative or unknown evidence outranks the
        // supervisor's view of why nothing new was offered.
        let explain = negative.is_none();
        let mut result = pending(
            self.plan.agent.clone(),
            self.lifecycle.clone(),
            negative,
            "no positive mail offer was committed after the delivery pass finished; the mail stays queued for the agent's next read",
        );
        if explain
            && let Ok(guard) = self.job.state.try_lock()
            && let Some(state) = guard.active()
            && state.grapt.is_none()
            && !state
                .binding
                .as_ref()
                .and_then(|b| b.get::<crate::harness::ClaudeBinding>())
                .is_some_and(|b| b.attended)
            && let Some((detail, remedy)) = unoffered_wake_hint(
                &self.plan.agent.id,
                &self.plan.project.id,
                home,
                state.mail.flight.as_ref().map(super::mail::Flight::offered),
                state.mail.turn.is_idle(),
                state.mail.turn.is_failed(),
            )
        {
            result.detail = Some(detail);
            result.remedy = Some(remedy);
        }
        result
    }
}

fn wake_refused(agent: &se_types::Named<se_types::AgentId>) -> WakeResult {
    WakeResult {
        outcome: WakeOutcome::Refused,
        agent: agent.clone(),
        lifecycle: WakeLifecycle {
            state: "not_running".into(),
            session: None,
            lifecycle: None,
        },
        offer: None,
        detail: Some(format!(
            "agent {} has no running process on this host",
            agent.name
        )),
        remedy: Some(format!(
            "Launch {} so it can read its pending mail.",
            agent.name
        )),
    }
}
fn offer(kind: &str, transport: Option<&str>, bytes: Option<u64>, at: Option<i64>) -> WakeOffer {
    WakeOffer {
        kind: kind.into(),
        transport: transport.map(str::to_owned),
        bytes,
        observed_at_us: at,
    }
}
/// A positive report is an accepted offer (`Ok`); held, failed and unknown
/// reports are committed attempts without acceptance (`Err`), reported pending.
fn classify_offer(event: &StoredEvent) -> Option<std::result::Result<WakeOffer, OfferReport>> {
    let EventBody::EffectOffered { evidence, .. } = &event.body else {
        return None;
    };
    Some(match evidence {
        OfferEvidence::Committed(_) => Ok(offer("committed-event", None, None, None)),
        OfferEvidence::Observed(o) => match &o.report {
            OfferReport::TransportWritten { transport, bytes } => Ok(offer(
                "transport-written",
                Some(transport_name(transport)),
                Some(*bytes),
                Some(o.observed_at_us),
            )),
            OfferReport::VendorReported { provider, .. } => Ok(offer(
                "vendor-reported",
                Some(provider.id()),
                None,
                Some(o.observed_at_us),
            )),
            OfferReport::NativeAdmitted { .. } => {
                Ok(offer("native-admitted", None, None, Some(o.observed_at_us)))
            }
            negative => Err(negative.clone()),
        },
    })
}
fn transport_name(transport: &MailTransport) -> &'static str {
    match transport {
        MailTransport::ClaudeMod => "claude_mod",
        MailTransport::CodexAppServer => "codex_app_server",
        MailTransport::LocalHttp => "local_http",
        MailTransport::Stdio => "stdio",
    }
}
fn pending(
    agent: se_types::Named<se_types::AgentId>,
    lifecycle: WakeLifecycle,
    negative: Option<OfferReport>,
    fallback: &str,
) -> WakeResult {
    const QUEUED: &str = "; the mail stays queued for the agent's next read";
    let detail = match negative {
        Some(OfferReport::Held) => format!("the native target explicitly held the offer{QUEUED}"),
        Some(OfferReport::Failed { code }) => {
            format!("the transport proved no bytes were accepted ({code}){QUEUED}")
        }
        Some(OfferReport::Unknown { code }) => {
            format!("the offer acceptance is unknown ({code}){QUEUED}")
        }
        _ => fallback.into(),
    };
    WakeResult {
        outcome: WakeOutcome::Pending,
        agent,
        lifecycle,
        offer: None,
        detail: Some(detail),
        remedy: Some("The agent picks the mail up at its next inbox read.".into()),
    }
}
