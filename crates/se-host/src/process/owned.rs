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

/// This lifecycle's launch: plan, timing, takeover, reservation, commit, proof.
#[derive(Default)]
pub(super) struct Launch {
    pub committed: bool,
    pub exec_observed: bool,
    /// Provider control restoration this recovered lifecycle still owes.
    pub recover_provider: bool,
    pub reservation: Reservation,
    pub plan: Option<Arc<LaunchPlan>>,
    pub startup_timing: Option<crate::startup_timing::Timing>,
    pub takeover: Option<se_core::ops::agent_launch::TakeoverReport>,
    /// The Chief of Staff's coordination folder as checked for this launch.
    pub chief_folder: Option<crate::chief::workdir::PreparedDir>,
}
/// The durable launch reservation and whether its commit outcome is unproved.
#[derive(Default)]
pub(super) struct Reservation {
    pub held: Option<se_proc::LaunchReservation>,
    pub uncertain: bool,
}
/// Session liveness, the activation proof, and the attended setup window.
#[derive(Default)]
pub(super) struct Session {
    pub active: bool,
    pub activated: bool,
    pub setup_expired: bool,
    pub setup_deadline: Option<i64>,
}
/// Durable retirement progress: credentials, native process state, then session.
#[derive(Default)]
pub(super) struct Retirement {
    pub credentials_revoked: bool,
    pub process_retired: bool,
    pub session_retired: bool,
}
/// Native custody and this lifecycle's stop attempt, from fence to release.
#[derive(Default)]
pub(super) struct Custody {
    pub released: bool,
    /// Its owner is relinquishing this scope, whose exit may never be proved.
    pub releasing: bool,
    /// Reconciled natively, leaving no live handle to release.
    pub reconciled: bool,
    pub witness: Option<se_proc::StopWitness>,
    pub exit_watch: Option<se_proc::ExitWatch>,
    pub ownership_release: Option<se_proc::UnwitnessedRelease>,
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
/// Durable transcript capture progress and the source it is proved against.
#[derive(Default)]
pub(super) struct Capture {
    pub flushed: bool,
    /// The original service is gone, so its capture can never be completed.
    pub service_lost: bool,
    /// True only when an ACP session lost its live pipe after a witnessed exit
    /// with a durably settled completed turn and no other capture failure.
    pub acp_crash_resumable: bool,
    pub failure: Option<se_types::ErrorBody>,
    pub last_event: Option<se_types::EventId>,
    pub transcript: Option<crate::TranscriptPin>,
    pub source: Option<se_store::RecordId>,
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
    pub one_shot_exit: OneShotExit,
    pub meta: LifecycleMetadata,
    pub admission: Admission,
    #[cfg(feature = "remote")]
    pub remote_permit: Option<crate::remote::auth::AdmissionPermit>,
    pub cleanup_admission: Admission,
    pub launch: Launch,
    pub session: Session,
    pub retirement: Retirement,
    pub custody: Custody,
    pub capture: Capture,
    pub cleanup: Cleanup,
    pub process: Option<Arc<se_proc::OwnedProcess>>,
    pub record: Option<se_proc::ProcessRecord>,
    pub process_view: Option<se_core::ops::ProcessView>,
    pub binding: Option<crate::HarnessBinding>,
    /// Streams opened before a harness binding exists, retained for rollback.
    pub pending_transport: Option<crate::ProviderTransport>,
    #[cfg(unix)]
    pub pty_bridge: Option<super::pty_bridge::PtyBridgeHandle>,
    pub grapt: Option<super::grapt::Prepared>,
    #[cfg(feature = "remote")]
    pub remote_live: Option<crate::remote::publish::LiveSource>,
    pub mail: super::mail::State,
    pub wake: Arc<events::Wake>,
}
impl Work {
    pub(super) fn session_identity(&self) -> crate::SessionIdentity {
        crate::SessionIdentity {
            project: self.meta.project.id.clone(),
            agent: self.meta.agent.id.clone(),
            session: self.meta.session.clone(),
        }
    }
    pub fn new(plan: Arc<LaunchPlan>, admission: Admission) -> Self {
        let mut work = Self::recovered(LifecycleMetadata::from_launch(&plan), admission);
        work.launch.plan = Some(plan);
        work.launch.committed = false;
        work.cleanup.known = true;
        work
    }
    pub fn recovered(meta: LifecycleMetadata, admission: Admission) -> Self {
        let mut cleanup_admission = admission.clone();
        cleanup_admission.actor = se_store::Actor::Human(meta.owner.clone());
        cleanup_admission.session = None;
        let mut work = Self {
            one_shot_exit: OneShotExit::Natural,
            meta,
            admission,
            #[cfg(feature = "remote")]
            remote_permit: None,
            cleanup_admission,
            launch: Launch::default(),
            session: Session::default(),
            retirement: Retirement::default(),
            custody: Custody::default(),
            capture: Capture::default(),
            cleanup: Cleanup::default(),
            process: None,
            record: None,
            process_view: None,
            binding: None,
            pending_transport: None,
            #[cfg(unix)]
            pty_bridge: None,
            grapt: None,
            #[cfg(feature = "remote")]
            remote_live: None,
            mail: super::mail::State::default(),
            wake: Arc::new(events::Wake::default()),
        };
        work.launch.committed = true;
        work
    }
}
