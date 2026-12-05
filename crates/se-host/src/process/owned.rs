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

#[expect(
    clippy::struct_excessive_bools,
    reason = "pre-existing at guardrail establishment; delete this expect when the lint is fixed"
)]
pub(super) struct Work {
    pub one_shot_exit: OneShotExit,
    pub startup_timing: Option<crate::startup_timing::Timing>,
    pub takeover: Option<se_core::ops::agent_launch::TakeoverReport>,
    pub plan: Option<Arc<LaunchPlan>>,
    pub recover_provider: bool,
    pub meta: LifecycleMetadata,
    pub admission: Admission,
    #[cfg(feature = "remote")]
    pub remote_permit: Option<crate::remote::auth::AdmissionPermit>,
    pub cleanup_admission: Admission,
    /// A remote stop's grant fences for its remote-actor commits.
    pub stop_fence: crate::runtime::store::StopFence,
    /// The exact StopRequested transition this attempt committed under its own
    /// fenced admission; never carried in the lifecycle's retained state.
    pub stop_admitted_here: Option<se_types::EventId>,
    pub process: Option<Arc<se_proc::OwnedProcess>>,
    pub record: Option<se_proc::ProcessRecord>,
    pub exec_observed: bool,
    pub process_view: Option<se_core::ops::ProcessView>,
    pub binding: Option<crate::HarnessBinding>,
    /// Streams opened before a harness binding exists, retained for rollback.
    pub pending_transport: Option<crate::ProviderTransport>,
    #[cfg(unix)]
    pub pty_bridge: Option<super::pty_bridge::PtyBridgeHandle>,
    pub secode: Option<super::secode::Prepared>,
    #[cfg(feature = "remote")]
    pub remote_live: Option<crate::remote::publish::LiveSource>,
    pub mail: super::mail::State,
    pub wake: Arc<events::Wake>,
    pub committed: bool,
    pub reservation_uncertain: bool,
    pub reservation: Option<se_proc::LaunchReservation>,
    pub session_retired: bool,
    pub credentials_revoked: bool,
    pub process_retired: bool,
    pub native_already_reconciled: bool,
    pub exit_watch: Option<se_proc::ExitWatch>,
    pub released: bool,
    pub last_witness: Option<se_proc::StopWitness>,
    pub ownership_release: Option<se_proc::UnwitnessedRelease>,
    pub last_stop_event: Option<se_types::EventId>,
    pub stop_method: Option<String>,
    pub stop_failure: Option<se_types::ErrorBody>,
    /// Provider-owned cleanup a graceful stop could not confirm.
    pub unconfirmed_cleanup: Option<String>,
    pub stop_key: Option<se_types::IdempotencyKey>,
    pub capture_flushed: bool,
    pub capture_failure: Option<se_types::ErrorBody>,
    pub last_capture: Option<se_types::EventId>,
    pub transcript: Option<crate::TranscriptPin>,
    pub capture_source: Option<se_store::RecordId>,
    pub active: bool,
    pub activated: bool,
    pub setup_expired: bool,
    pub attended_setup_deadline: Option<i64>,
    pub cleanup_failure: Option<se_types::ErrorBody>,
    pub pin_hash: Option<[u8; 32]>,
    /// Digest of the originally published cleanup file; rebind rotates the grant, not this file.
    pub pin_file_hash: Option<[u8; 32]>,
    pub cleanup_files_known: bool,
    pub secode_service_lost: bool,
    pub files: Vec<(PathBuf, [u8; 32])>,
    /// The Chief of Staff's coordination folder as checked for this launch.
    pub chief_folder: Option<crate::chief::workdir::PreparedDir>,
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
        work.plan = Some(plan);
        work.committed = false;
        work.cleanup_files_known = true;
        work
    }
    pub fn recovered(meta: LifecycleMetadata, admission: Admission) -> Self {
        let mut cleanup_admission = admission.clone();
        cleanup_admission.actor = se_store::Actor::Human(meta.owner.clone());
        cleanup_admission.session = None;
        Self {
            one_shot_exit: OneShotExit::Natural,
            takeover: None,
            startup_timing: None,
            cleanup_admission,
            meta,
            plan: None,
            recover_provider: false,
            admission,
            #[cfg(feature = "remote")]
            remote_permit: None,
            stop_fence: None,
            stop_admitted_here: None,
            process: None,
            record: None,
            exec_observed: false,
            process_view: None,
            binding: None,
            pending_transport: None,
            #[cfg(unix)]
            pty_bridge: None,
            secode: None,
            #[cfg(feature = "remote")]
            remote_live: None,
            mail: super::mail::State::default(),
            wake: Arc::new(events::Wake::default()),
            committed: true,
            reservation_uncertain: false,
            reservation: None,
            session_retired: false,
            credentials_revoked: false,
            process_retired: false,
            native_already_reconciled: false,
            exit_watch: None,
            released: false,
            last_witness: None,
            ownership_release: None,
            last_stop_event: None,
            stop_method: None,
            stop_failure: None,
            unconfirmed_cleanup: None,
            stop_key: None,
            capture_flushed: false,
            capture_failure: None,
            last_capture: None,
            transcript: None,
            capture_source: None,
            active: false,
            activated: false,
            setup_expired: false,
            attended_setup_deadline: None,
            cleanup_failure: None,
            pin_hash: None,
            pin_file_hash: None,
            cleanup_files_known: false,
            secode_service_lost: false,
            files: Vec::new(),
            chief_folder: None,
        }
    }
}
