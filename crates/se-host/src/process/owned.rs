//! Retained native custody and cleanup obligations for one lifecycle. Recovered
//! records carry metadata, never a fabricated launch authorization.
use super::*;
use se_core::ops::agent_launch::LaunchPlan;
use se_store::Admission;
#[derive(Clone)]
pub(super) struct LifecycleMetadata {
    pub project: se_types::Named<se_types::ProjectId>,
    pub agent: se_types::Named<se_types::AgentId>,
    pub owner: se_types::HumanId,
    pub session: se_types::SessionId,
    pub lifecycle: se_types::LifecycleId,
    pub request: se_types::IdempotencyKey,
    pub conversation: se_types::Read<se_types::ProviderSessionId>,
    pub model: Option<String>,
    pub provider: se_store::Provider,
    pub capture: bool,
    pub attended: bool,
    pub ephemeral_one_shot: bool,
}
impl LifecycleMetadata {
    pub fn from_launch(plan: &LaunchPlan) -> Self {
        Self {
            project: plan.project.clone(),
            agent: plan.agent.clone(),
            owner: plan.owner.clone(),
            session: plan.session.clone(),
            lifecycle: plan.lifecycle.clone(),
            request: plan.input.idempotency_key.clone(),
            conversation: plan.conversation.clone(),
            model: plan.profile.model.clone(),
            provider: plan.profile.provider,
            capture: plan.capture,
            attended: !plan.input.detach,
            ephemeral_one_shot: plan.ephemeral_one_shot,
        }
    }
}
/// Why a one-shot temporary agent's session is ending. Only `Natural` triggers
/// the atomic completion notice + `AgentRetired { Completed }` batch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum OneShotExit {
    #[default]
    Natural,
    Cancelled,
    Expired,
    ParentEnded,
    FailedPreparation,
}

/// Whether this launch's durable reservation is proved committed.
pub(super) enum Commit {
    /// A fresh launch before its reservation commits.
    Pending,
    /// The reservation commit returned no outcome; cleanup must verify it.
    Uncertain(se_proc::LaunchReservation),
    /// The durable launch reservation this launch planned.
    Committed(se_proc::LaunchReservation),
}

/// This lifecycle's launch: plan, timing, takeover, reservation, commit, proof.
pub(super) enum Launch {
    Fresh(Box<Startup>),
    /// Provider control restoration this recovered lifecycle still owes.
    RecoverProvider,
    Recovered,
}
pub(super) struct PendingLaunch {
    pub plan: Arc<LaunchPlan>,
    pub takeover: Option<se_core::ops::agent_launch::TakeoverReport>,
}
pub(super) struct Startup {
    pub request: Arc<PendingLaunch>,
    pub commit: Commit,
    pub startup_timing: Option<crate::startup_timing::Timing>,
    /// The Chief of Staff's coordination folder as checked for this launch.
    pub chief_folder: Option<crate::chief::workdir::PreparedDir>,
    /// Streams opened before a harness binding exists, retained for rollback.
    pub pending_transport: Option<crate::ProviderTransport>,
}
impl Launch {
    pub fn startup(&mut self) -> se_types::Result<&mut Startup> {
        match self {
            Self::Fresh(start) => Ok(start),
            Self::Recovered | Self::RecoverProvider => Err(se_core::scope::unreadable(
                "launch execution",
                "a recovered lifecycle cannot create another provider",
            )),
        }
    }
}
pub(super) enum Execution {
    Unrecorded,
    Recorded(se_proc::ProcessRecord),
    Observed(se_proc::ProcessRecord),
}
/// Session activation, from its prepared credential to its last serving moment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum SessionPhase {
    /// Activation is not proved.
    #[default]
    Prepared,
    AwaitingSetup(i64),
    /// Activation is proved and the session serves.
    Active,
    /// Activation was proved; the session no longer serves.
    Inactive,
    /// The attended setup window closed before activation, retiring the session.
    SetupExpired,
}
/// Session activation and the attended setup window.
impl SessionPhase {
    pub fn active(&self) -> bool {
        *self == Self::Active
    }
    /// Whether activation was ever proved, serving or not.
    pub fn activated(&self) -> bool {
        matches!(self, Self::Active | Self::Inactive)
    }
    pub fn setup_expired(&self) -> bool {
        *self == Self::SetupExpired
    }
    /// Stop serving; an activation proof is kept.
    pub fn deactivate(&mut self) {
        if *self == Self::Active {
            *self = Self::Inactive;
        }
    }
}
/// Durable retirement progress: credentials, native process state, then session.
#[derive(Default)]
pub(super) struct Retirement {
    pub credentials_revoked: bool,
    pub process_retired: bool,
    pub session_retired: bool,
    /// Temporary descendants this end was to stop and could not.
    pub helpers_left: super::ephemeral::HelpersLeft,
}
/// Whether native custody has witnessed an exit and whether that exit was
/// reconciled natively (leaving no live handle to release). Reconciled custody
/// always carries its native witness.
#[derive(Clone, Debug, Default)]
pub(super) enum CustodyExit {
    #[default]
    Live,
    Witnessed(se_proc::StopWitness),
    Reconciled(se_proc::StopWitness),
}

#[derive(Default)]
pub(super) enum Release {
    #[default]
    Held,
    /// Its owner is relinquishing this scope, whose exit may never be proved.
    Releasing,
    Published(Box<se_proc::UnwitnessedRelease>),
    Released,
    ExitedBeforePublication,
    Relinquished(Box<se_proc::UnwitnessedRelease>),
    Restored(Box<se_proc::UnwitnessedRelease>),
}

/// Native custody and this lifecycle's stop attempt, from fence to release.
#[derive(Default)]
pub(super) struct Custody {
    pub release: Release,
    pub exit: CustodyExit,
    pub exit_watch: Option<se_proc::ExitWatch>,
    /// A remote stop's grant fences for its remote-actor commits.
    pub fence: crate::runtime::store::StopFence,
    /// The exact StopRequested transition this attempt committed under its own
    /// fenced admission; never carried in the lifecycle's retained state.
    pub admitted_here: Option<se_types::EventId>,
    pub key: Option<se_types::IdempotencyKey>,
    /// The durable terminal event this stop published.
    pub published: Option<se_types::EventId>,
    pub method: Option<String>,
    pub failure: Option<se_types::ErrorBody>,
    /// Provider-owned cleanup a graceful stop could not confirm.
    pub unconfirmed_cleanup: Option<String>,
}
impl Custody {
    pub fn complete_release(&mut self) {
        use Release::*;
        self.release = match std::mem::take(&mut self.release) {
            Held | Released => Released,
            Releasing | ExitedBeforePublication => ExitedBeforePublication,
            Published(marker) => Relinquished(marker),
            prior @ (Relinquished(_) | Restored(_)) => prior,
        };
    }
    pub fn released(&self) -> bool {
        use Release::*;
        matches!(
            self.release,
            Released | ExitedBeforePublication | Relinquished(_) | Restored(_)
        )
    }
    pub fn releasing(&self) -> bool {
        use Release::*;
        matches!(
            self.release,
            Releasing | Published(_) | ExitedBeforePublication | Relinquished(_)
        )
    }
    pub fn marker(&self) -> Option<&se_proc::UnwitnessedRelease> {
        use Release::*;
        match &self.release {
            Published(m) | Restored(m) | Relinquished(m) => Some(m),
            Held | Releasing | Released | ExitedBeforePublication => None,
        }
    }

    pub fn reconciled(&self) -> bool {
        matches!(self.exit, CustodyExit::Reconciled(_))
    }
    pub fn reconciled_witness(&self) -> Option<&se_proc::StopWitness> {
        match &self.exit {
            CustodyExit::Reconciled(witness) => Some(witness),
            CustodyExit::Live | CustodyExit::Witnessed(_) => None,
        }
    }
    pub fn witness(&self) -> Option<&se_proc::StopWitness> {
        match &self.exit {
            CustodyExit::Live => None,
            CustodyExit::Witnessed(witness) | CustodyExit::Reconciled(witness) => Some(witness),
        }
    }
    pub fn mark_reconciled(&mut self, witness: se_proc::StopWitness) {
        self.exit = CustodyExit::Reconciled(witness);
    }
    pub fn record_witness(&mut self, witness: se_proc::StopWitness) {
        self.exit = match self.exit {
            CustodyExit::Reconciled(_) => CustodyExit::Reconciled(witness),
            CustodyExit::Live | CustodyExit::Witnessed(_) => CustodyExit::Witnessed(witness),
        };
    }
}

/// Durable transcript capture outcome: pending, flushed cleanly, or failed.
/// `acp_crash_resumable` exists only on a failed capture.
#[derive(Clone, Debug, Default)]
pub(super) enum CaptureOutcome {
    #[default]
    Pending,
    Flushed,
    Failed(
        se_types::ErrorBody,
        /// True only when an ACP session lost its live pipe after a witnessed exit
        /// with a durably settled completed turn and no other capture failure.
        bool,
    ),
}

/// Durable transcript capture progress and the source it is proved against.
#[derive(Default)]
pub(super) struct Capture {
    pub outcome: CaptureOutcome,
    /// The original service is gone, so its capture can never be completed.
    pub service_lost: bool,
    pub last_event: Option<se_types::EventId>,
    pub transcript: Option<crate::TranscriptPin>,
    pub source: Option<se_store::RecordId>,
}
impl Capture {
    pub fn flushed(&self) -> bool {
        matches!(self.outcome, CaptureOutcome::Flushed)
    }
    pub fn failure(&self) -> Option<&se_types::ErrorBody> {
        match &self.outcome {
            CaptureOutcome::Failed(error, _) => Some(error),
            CaptureOutcome::Pending | CaptureOutcome::Flushed => None,
        }
    }
    pub fn acp_crash_resumable(&self) -> bool {
        matches!(self.outcome, CaptureOutcome::Failed(_, true))
    }
    pub fn mark_flushed(&mut self) {
        self.outcome = CaptureOutcome::Flushed;
    }
    pub fn clear_failure(&mut self) {
        if matches!(self.outcome, CaptureOutcome::Failed(..)) {
            self.outcome = CaptureOutcome::Pending;
        }
    }
    pub fn set_failure(&mut self, error: se_types::ErrorBody, acp_crash_resumable: bool) {
        self.outcome = CaptureOutcome::Failed(error, acp_crash_resumable);
    }
    pub fn set_acp_crash_resumable(&mut self, resumable: bool) {
        if let CaptureOutcome::Failed(_, current) = &mut self.outcome {
            *current = resumable;
        }
    }
}
/// Provider-owned cleanup obligations, proved only once their inventory is known.
#[derive(Default)]
pub(super) struct Cleanup {
    pub failure: Option<se_types::ErrorBody>,
    pub pin_hash: Option<[u8; 32]>,
    /// Digest of the originally published cleanup file; rebind rotates the grant, not this file.
    pub pin_file_hash: Option<[u8; 32]>,
    pub known: bool,
    pub files: Vec<(PathBuf, [u8; 32])>,
    pub approval_sync_failures: u32,
}

pub(super) struct Work {
    /// Present until a direct reply or the host notice settles this task.
    pub initial_task_requester: Option<se_types::AgentId>,
    pub one_shot_exit: OneShotExit,
    /// The temporary agent's worktree as its committed completion reported it.
    pub worktree: Option<se_core::ops::delegate::DelegateWorktreeReport>,
    pub meta: LifecycleMetadata,
    pub admission: Admission,
    #[cfg(feature = "remote")]
    pub remote_permit: Option<crate::remote::auth::AdmissionPermit>,
    pub cleanup_admission: Admission,
    pub launch: Launch,
    pub session: SessionPhase,
    pub retirement: Retirement,
    pub custody: Custody,
    pub capture: Capture,
    pub cleanup: Cleanup,
    pub process: Option<Arc<se_proc::OwnedProcess>>,
    pub execution: Execution,
    pub process_view: Option<se_core::ops::ProcessView>,
    pub binding: Option<crate::HarnessBinding>,
    #[cfg(unix)]
    pub pty_bridge: Option<super::pty_bridge::PtyBridgeHandle>,
    pub grapt: Option<super::grapt::Prepared>,
    #[cfg(feature = "remote")]
    pub remote_live: Option<crate::remote::publish::LiveSource>,
    pub mail: super::mail::State,
    pub wake: Arc<events::Wake>,
}
impl Work {
    pub(super) fn notice_capture(&self) -> se_core::ops::delegate::CaptureOutcome {
        use se_core::ops::delegate::CaptureOutcome;
        if !self.meta.capture {
            CaptureOutcome::Disabled
        } else if self.capture.failure().is_some() || self.capture.service_lost {
            CaptureOutcome::Incomplete
        } else {
            CaptureOutcome::Verified
        }
    }

    pub(super) fn session_identity(&self) -> crate::SessionIdentity {
        crate::SessionIdentity {
            project: self.meta.project.id.clone(),
            agent: self.meta.agent.id.clone(),
            session: self.meta.session.clone(),
        }
    }
    pub fn new(request: PendingLaunch, admission: Admission) -> Self {
        let plan = &request.plan;
        let mut work = Self::recovered(LifecycleMetadata::from_launch(plan), admission);
        if !plan.ephemeral_one_shot
            && plan.input.task.is_some()
            && let se_store::Actor::Agent(requester) = &work.admission.actor
        {
            work.initial_task_requester = Some(requester.clone());
        }
        work.launch = Launch::Fresh(Box::new(Startup {
            request: Arc::new(request),
            commit: Commit::Pending,
            startup_timing: None,
            chief_folder: None,
            pending_transport: None,
        }));
        work.cleanup.known = true;
        work
    }
    /// Restore a notification obligation, never the original actor's authority.
    /// Only StopRequested proves a deliberate stop. A failed provider
    /// reconnect also records StopUnproved while the helper is still live.
    pub(super) fn restore_initial_task(
        &mut self,
        process: &se_store::ProjectionRecord,
        state: se_store::ProcessState,
    ) {
        use se_store::{Actor, EventBody, ProcessState};
        let original = process.original.as_deref().unwrap_or(&process.current);
        if !self.meta.ephemeral_one_shot
            && self.session.activated()
            && state != ProcessState::StopRequested
            && let EventBody::ProcessRegistered { identity, .. } = &original.body
            && identity.record == self.meta.lifecycle
            && identity.session.as_ref() == Some(&self.meta.session)
            && identity.principal == Actor::Agent(self.meta.agent.id.clone())
            && let Actor::Agent(requester) = &original.header.actor
        {
            self.initial_task_requester = Some(requester.clone());
        }
    }

    pub fn recovered(meta: LifecycleMetadata, admission: Admission) -> Self {
        let mut cleanup_admission = admission.clone();
        cleanup_admission.actor = se_store::Actor::Human(meta.owner.clone());
        cleanup_admission.session = None;
        Self {
            initial_task_requester: None,
            one_shot_exit: OneShotExit::Natural,
            worktree: None,
            meta,
            admission,
            #[cfg(feature = "remote")]
            remote_permit: None,
            cleanup_admission,
            launch: Launch::Recovered,
            session: SessionPhase::default(),
            retirement: Retirement::default(),
            custody: Custody::default(),
            capture: Capture::default(),
            cleanup: Cleanup::default(),
            process: None,
            execution: Execution::Unrecorded,
            process_view: None,
            binding: None,
            #[cfg(unix)]
            pty_bridge: None,
            grapt: None,
            #[cfg(feature = "remote")]
            remote_live: None,
            mail: super::mail::State::default(),
            wake: Arc::new(events::Wake::default()),
        }
    }
}

/// A completed job keeps its reply and join handle. Only a control
/// request needs to reconstruct the original stop and capture context.
pub(super) enum JobState {
    Active(Box<Work>),
    Settled(Box<StopFacts>),
}
pub(super) struct StopFacts {
    meta: LifecycleMetadata,
    admission: Admission,
    custody: Custody,
    retirement: Retirement,
    session: SessionPhase,
    capture: Capture,
    process: Option<se_core::ops::ProcessView>,
    grapt: Option<Box<super::grapt::Prepared>>,
}

impl JobState {
    pub fn active(&self) -> Option<&Work> {
        match self {
            Self::Active(work) => Some(work),
            Self::Settled(_) => None,
        }
    }

    pub fn capture_owed(&self) -> bool {
        match self {
            Self::Active(w) => w.meta.capture && w.session.activated() && !w.capture.flushed(),
            Self::Settled(s) => s.meta.capture && s.session.activated() && !s.capture.flushed(),
        }
    }
}

pub(super) type StateLock = tokio::sync::OwnedMutexGuard<JobState>;
pub(super) struct Locked<'a> {
    pub job: &'a supervisor::Job,
    pub state: StateLock,
}
impl Locked<'_> {
    pub fn active(&mut self) -> Option<&mut Work> {
        match &mut *self.state {
            JobState::Active(work) => Some(work),
            JobState::Settled(_) => None,
        }
    }

    pub fn control(&mut self) -> se_types::Result<&mut Work> {
        if let JobState::Settled(facts) = &mut *self.state {
            let mut work = Work::recovered(facts.meta.clone(), facts.admission.clone());
            work.custody = std::mem::take(&mut facts.custody);
            work.retirement = std::mem::take(&mut facts.retirement);
            work.session = std::mem::take(&mut facts.session);
            work.capture = std::mem::take(&mut facts.capture);
            work.grapt = facts.grapt.take().map(|managed| *managed);
            work.process_view = facts.process.take().or_else(|| {
                let ready = self.job.ready.borrow();
                Some(ready.as_ref()?.as_ref().ok()?.process.clone())
            });
            *self.state = JobState::Active(Box::new(work));
        }
        self.active()
            .ok_or_else(|| error("job control", "missing stop facts"))
    }
}
impl Drop for Locked<'_> {
    fn drop(&mut self) {
        if self.job.settled.load(std::sync::atomic::Ordering::Acquire)
            && let JobState::Active(work) = &mut *self.state
        {
            // Release the work even on cancellation of a stop retry. An
            // incomplete capture still needs its source and exit witness.
            work.custody.exit_watch = None;
            work.custody.fence = None;
            work.capture.transcript = None;
            let replayed = matches!(&*self.job.ready.borrow(), Some(Ok(_)));
            let owed = work.meta.capture && work.session.activated() && !work.capture.flushed();
            *self.state = JobState::Settled(Box::new(StopFacts {
                meta: work.meta.clone(),
                admission: work.cleanup_admission.clone(),
                custody: std::mem::take(&mut work.custody),
                retirement: std::mem::take(&mut work.retirement),
                session: std::mem::take(&mut work.session),
                capture: std::mem::take(&mut work.capture),
                process: work.process_view.take().filter(|_| !replayed),
                grapt: work.grapt.take().filter(|_| owed).map(Box::new),
            }));
        }
    }
}

#[cfg(test)]
mod session_phase_tests {
    use super::SessionPhase::*;

    #[test]
    fn deactivation_keeps_the_activation_proof_only_once_proved() {
        for (from, to) in [
            (Active, Inactive),
            (Prepared, Prepared),
            (AwaitingSetup(7), AwaitingSetup(7)),
            (SetupExpired, SetupExpired),
        ] {
            let mut session = from;
            session.deactivate();
            assert_eq!(session, to);
            assert!(!session.active());
            assert_eq!(session.activated(), from == Active);
        }
    }
}
