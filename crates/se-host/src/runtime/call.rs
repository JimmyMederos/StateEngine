//! Owned handoff to the planner/commit/continuation executor. Native admission
//! precedes construction; no snapshot or SQL handle is carried across an await.
use super::BlockingPool;
use crate::client::lease::Deadline;
use se_core::{
    admission::HumanTerminal,
    dispatch::Kernel,
    ops::{AnyOp, CliSelections},
};
use se_store::{Admission, SqliteClient, SqliteReader};
use std::sync::Arc;

pub enum HostedInput {
    Operation(Box<AnyOp>),
    Capture(Box<TrustedCapture>),
}
impl HostedInput {
    pub fn as_op(&self) -> Option<&AnyOp> {
        match self {
            Self::Operation(op) => Some(op),
            Self::Capture(_) => None,
        }
    }
    pub fn as_op_mut(&mut self) -> Option<&mut AnyOp> {
        match self {
            Self::Operation(op) => Some(op),
            Self::Capture(_) => None,
        }
    }
}
/// Only the host's pinned-source consumer constructs this input; there is no
/// wire Deserialize or public tool argument that can supply its trusted facts.
pub struct TrustedCapture {
    pub request: se_core::ops::hook::CaptureRequest,
    pub facts: se_core::ops::hook::CaptureFacts,
}
pub struct HostedCall {
    /// Exact active credential observed by native/session admission; never wire-selected.
    pub remote_credential: Option<(se_store::RecordId, [u8; 32])>,
    pub input: HostedInput,
    pub kernel: Kernel,
    pub admission: Admission,
    pub terminal: HumanTerminal,
    /// Decoded once by the core DTO. Its project is bound before any snapshot;
    /// remaining selectors are applied in the planning snapshot itself.
    pub selections: Option<CliSelections>,
}
impl HostedCall {
    /// The folder an Atlas question is asked from, when that says what it means.
    pub(super) fn folder(&self) -> Option<&se_types::NativePath> {
        self.selections.as_ref()?.folder.as_ref()
    }
}
#[derive(Clone)]
pub struct ExecutionContext {
    pub atlas: Arc<crate::atlas_runtime::read_port::AtlasOwnerPort>,
    pub(crate) mail_waits: Arc<crate::http::mail::Waits>,
    pub(crate) external: Arc<crate::external::ExternalRegistry>,
    /// What this host tells live subscribers besides stored events.
    pub(crate) live: Arc<crate::events::live::LiveFeed>,
    pub(crate) owner: se_types::HumanId,
    pub(crate) http_proofs: Arc<crate::http::proof::Challenges>,
    pub(crate) state_directory: std::path::PathBuf,
    pub(crate) live_config: crate::harness_setup::live::LiveConfig,
    pub reader: Arc<SqliteReader>,
    pub(crate) reads: se_store::ReadPhasePool,
    pub writer: SqliteClient,
    pub blocking: BlockingPool,
    pub generation: se_types::Generation,
    pub(crate) pending_writes: super::failure::PendingWrites,
    /// The native process coordinator, installed once before serving.
    pub(crate) custody: Arc<std::sync::OnceLock<Arc<dyn CustodyExecutor>>>,
    pub(crate) ownership_fault: Arc<super::tasks::OwnershipFault>,
}
impl ExecutionContext {
    pub(crate) async fn run_foreground<T: Send + 'static>(
        &self,
        deadline: &crate::client::lease::Deadline,
        work: impl FnOnce(&Self) -> se_types::Result<T> + Send + 'static,
    ) -> se_types::Result<T> {
        let copy = self.clone();
        self.blocking
            .run(super::BlockingClass::Foreground, deadline, move || {
                work(&copy)
            })
            .await
    }
}
/// Active launch-time permission profile of an unsettled managed session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActiveSessionProfile {
    None,
    Running(String),
    RunningUnknown,
}

/// The Owner's answer to one pending tool approval.
#[derive(Clone, Copy, Debug)]
pub struct OwnerDecision<'a> {
    pub project: Option<&'a se_types::ProjectId>,
    pub chief_home: Option<&'a se_types::ProjectId>,
    /// The agent an approval ID must belong to, when the caller names one.
    pub agent: Option<&'a se_types::AgentId>,
    /// An approval ID or, unless `exact_id`, an agent with one pending approval.
    pub target: &'a str,
    pub exact_id: bool,
    pub approve: bool,
    /// One of the request's offered `options`, by its listed `id`.
    pub option_id: Option<&'a str>,
    pub reason: Option<&'a str>,
    /// The Owner's answers, when the request is a form.
    pub form_response: Option<&'a serde_json::Map<String, serde_json::Value>>,
}

/// The launch/stop/remove coordinator's entry: it resolves a core custody plan
/// (native effects plus their FULL commits) for one admitted caller. Installed
/// through `HostedRuntime::install_custody`; absent, custody plans refuse.
pub trait CustodyExecutor: Send + Sync {
    /// The registered native process may recover its two session credentials.
    fn rebind<'a>(
        &'a self,
        _peer: &'a crate::PeerProof,
        _project: &'a se_types::ProjectId,
        _agent: &'a se_types::AgentId,
        _control_endpoint: &'a str,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, crate::client::rebind::RebindReply> {
        Box::pin(async {
            Err(se_types::SeError::invalid(
                "rebind",
                "a coordinator with registered service custody",
            ))
        })
    }
    /// Permit the replacement control connection only after the reply was sent.
    fn rebind_replied<'a>(
        &'a self,
        _reply: &'a crate::client::rebind::RebindReply,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    /// Opt into collecting status rows on the existing admission snapshot.
    /// Other adapters keep their ordinary ObserveStatus custody dispatch.
    fn prepares_status(&self) -> bool {
        false
    }
    /// What this coordinator is doing for its agents. With `close`, an answer of
    /// nothing also ends its admission of new work: the caller stops this host.
    fn live_work(&self, _close: bool) -> se_types::Result<Vec<super::LiveWork>> {
        Ok(Vec::new())
    }
    /// Arm the existing TTL timer after a bounded child registration commits.
    fn schedule_ephemeral_expiry(&self, _ttl: std::time::Duration) {}
    /// Stop the temporary helpers of an external agent whose Owner revoked its
    /// seat. The caller holds that agent's seat lock.
    fn external_seat_revoked<'a>(
        &'a self,
        _project: &'a se_types::ProjectId,
        _agent: &'a se_types::AgentId,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    /// A failed native hook leaves its cursor with the existing session monitor.
    /// This wake supplies no transcript, capture authority or completion proof.
    fn notify_capture(&self, _session: &crate::SessionIdentity) -> se_types::Result<()> {
        Ok(())
    }
    /// Complete native facts in the existing finite observation worker, after
    /// admission/planning has released its read pin. This opens no core-store read.
    fn observe_native_output(
        &self,
        _output: &mut se_core::ops::AnyOutput,
        _admission: &Admission,
        _deadline: &Deadline,
    ) -> se_types::Result<()> {
        Ok(())
    }
    /// Peer summaries for an agent caller's project status, read as the owner
    /// of that project by the native coordinator; others add nothing.
    fn observe_peers<'a>(
        &'a self,
        output: se_core::ops::AnyOutput,
        _admission: &'a Admission,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, se_core::ops::AnyOutput> {
        Box::pin(async move { Ok(output) })
    }
    /// Enrich retained provider coordinates with authenticated current reads,
    /// after the store read pin and native observation worker are released.
    fn observe_output<'a>(
        &'a self,
        output: se_core::ops::AnyOutput,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, se_core::ops::AnyOutput> {
        Box::pin(async move { Ok(output) })
    }
    /// Active launch-time permission profile for a running agent in this host.
    fn active_session_profile(
        &self,
        _project: &se_types::ProjectId,
        _agent: &se_types::AgentId,
    ) -> se_types::Result<ActiveSessionProfile> {
        Ok(ActiveSessionProfile::None)
    }
    fn list_approvals(
        &self,
        _project: Option<&se_types::ProjectId>,
        _chief_home: Option<&se_types::ProjectId>,
    ) -> se_types::Result<Vec<se_core::ops::PendingApprovalView>> {
        Ok(Vec::new())
    }
    fn decide_approval<'a>(
        &'a self,
        _decision: OwnerDecision<'a>,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, se_core::ops::PendingApprovalView> {
        Box::pin(async {
            Err(se_types::SeError::invalid(
                "approval",
                "a live host coordinator with an active approval queue",
            ))
        })
    }

    #[cfg(feature = "remote")]
    fn refresh_remote<'a>(&'a self, _deadline: &'a Deadline) -> crate::HostFuture<'a, ()> {
        Box::pin(async {
            Err(se_types::SeError::invalid(
                "remote publisher",
                "a native coordinator supporting attributed provider observations",
            ))
        })
    }

    /// Closed remote launch plans retain their original boundary permit through
    /// native C1 reservation; this does not admit general remote custody plans.
    #[cfg(feature = "remote")]
    fn launch_remote<'a>(
        &'a self,
        _plan: se_core::ops::agent_launch::LaunchPlan,
        _admission: Admission,
        _permit: crate::remote::auth::AdmissionPermit,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, se_core::ops::LaunchReply> {
        Box::pin(async {
            Err(se_core::scope::unreadable(
                "remote launch",
                "the native process coordinator does not support explicitly permitted remote launches",
            ))
        })
    }

    /// A remote stop of one recorded launch; its boundary permit fences each
    /// remote-actor commit. This does not admit general remote custody plans.
    #[cfg(feature = "remote")]
    fn stop_remote<'a>(
        &'a self,
        _plan: se_core::ops::stop_plan::StopPlan,
        _admission: Admission,
        _permit: crate::remote::auth::AdmissionPermit,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, se_core::ops::StopResult> {
        Box::pin(async {
            Err(se_core::scope::unreadable(
                "remote stop",
                "the native process coordinator does not support stops of recorded remote launches",
            ))
        })
    }

    /// A remote delegated worker, created and started under the original
    /// boundary permit of its admitted request.
    #[cfg(feature = "remote")]
    fn delegate_remote<'a>(
        &'a self,
        _plan: se_core::ops::delegate::DelegateStartPlan,
        _admission: Admission,
        _permit: crate::remote::auth::AdmissionPermit,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, se_core::ops::LaunchReply> {
        Box::pin(async {
            Err(se_core::scope::unreadable(
                "remote delegation",
                "the native process coordinator does not support remote delegation",
            ))
        })
    }

    /// One finite live-work sweep, under the host's original timer budget.
    fn catch_up<'a>(&'a self, _deadline: &'a Deadline) -> crate::HostFuture<'a, ()> {
        Box::pin(async {
            Err(se_core::scope::unreadable(
                "live-work catch-up",
                "the active custody coordinator must supply native and capture readback",
            ))
        })
    }
    /// Called by the retained completion observer only after an actual commit.
    /// This is an event hint, never admission, delivery or an inbox read.
    fn notify_mail(&self, _recipients: &[super::MailRecipient]) -> se_types::Result<()> {
        Ok(())
    }
    /// Push a validated live-reloaded configuration (such as a newly added
    /// harness descriptor) into provider harnesses without stopping agents.
    fn reload_configuration(
        &self,
        _configuration: se_config::config_policy::ConfigFile,
    ) -> se_types::Result<()> {
        Ok(())
    }
    /// Wake the Chief of Staff for mail addressed to it in an attached
    /// project: one note per message in its coordination home, which reaches
    /// its running session through its own inbox. Repeating it is harmless.
    fn notify_chief<'a>(
        &'a self,
        _chief: &'a se_store::ChiefRef,
        _project: &'a se_types::ProjectId,
        _message: &'a se_types::MessageId,
        _deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, ()> {
        Box::pin(async {
            Err(se_core::scope::unreadable(
                "Chief of Staff wake",
                "the active custody coordinator must write the coordination-home note",
            ))
        })
    }

    /// Import may adopt an old user model under the current owner's actual
    /// safe default. This port exposes no commands, credentials or old grants.
    fn import_profiles(&self) -> se_types::Result<Vec<se_store::Profile>> {
        Err(se_core::scope::unreadable(
            "import profile defaults",
            "the active process coordinator must supply its validated current-owner defaults",
        ))
    }
    fn execute<'a>(
        &'a self,
        plan: se_core::ports::CustodyPlan,
        admission: Admission,
        deadline: &'a Deadline,
    ) -> crate::HostFuture<'a, se_core::ops::AnyOutput>;
    /// Admission is fenced, but accepted calls have not joined yet. Durably
    /// request interruption of provider readiness without aborting accepted
    /// allocations, writes or active work. Final custody shutdown remains owed.
    fn begin_shutdown<'a>(&'a self, _deadline: &'a Deadline) -> crate::HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    /// At host shutdown, after request admission closed and before capture is
    /// fenced and storage drains: fence new launches, stop native lifecycles
    /// with their final capture, and join monitors. An incomplete report keeps
    /// the host's lease and writer.
    fn shutdown<'a>(&'a self, deadline: &'a Deadline) -> crate::HostFuture<'a, CustodyShutdown>;
}
/// What the coordinator's shutdown proved: `complete` only when every native
/// lifecycle it held stopped or was handed back; `pending` names the rest.
#[derive(Clone, Debug, Default)]
pub struct CustodyShutdown {
    pub complete: bool,
    pub pending: Vec<String>,
}
pub struct ExecutionCall {
    pub admitted: HostedCall,
    pub deadline: Deadline,
}

/// One request's executor result. Timings are moved out of its own awaited
/// store completion before the receipt is consumed by the core continuation.
/// Read-only and unmeasured completions carry None; never consult an aggregate.
#[derive(Clone, Debug)]
pub struct CommittedWrite {
    pub operation: String,
    pub key: Option<se_types::IdempotencyKey>,
    pub natural_events: Vec<se_types::EventId>,
    pub committed_events: Vec<se_types::EventId>,
}
pub struct ExecutedCall {
    pub host_phases: se_core::ops::HostPhaseTimings,
    pub output: se_core::ops::AnyOutput,
    pub write_timings: Option<se_store::WriteTimings>,
    pub committed: Option<CommittedWrite>,
    pub reply_committed: Option<se_types::ErrorCommitted>,
    pub capture_commits: Vec<se_core::ops::CaptureCommitDiagnostics>,
    pub capture_keys: Vec<String>,
}
