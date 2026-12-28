//! Finite planning/submission jobs. A transaction never crosses an await and
//! an accepted FULL commit is observed before the native supervisor proceeds.
use crate::BlockingPool;
use crate::{BlockingClass, client::lease::Deadline};
use se_core::{admission::read_scope, commit::Cx, dispatch::Kernel, store_error::store_error};
use se_store::{Admission, AtomicBatch, CommitReceipt, SqliteSnapshot};
use se_types::{Generation, Read, Result};
use std::sync::Arc;

/// Separates errors guaranteed to happen before handing a batch to the SQLite
/// writer from errors that occur during or after writer submission.
pub(crate) enum FencedCommitError {
    BeforeSubmit(se_types::SeError),
    AfterSubmit(se_types::SeError),
}

impl FencedCommitError {
    pub(crate) fn into_error(self) -> se_types::SeError {
        match self {
            Self::BeforeSubmit(err) | Self::AfterSubmit(err) => err,
        }
    }
}

pub(crate) struct Store {
    pub record_feed: Arc<crate::atlas_runtime::record_fence::RecordFeedFence>,
    pub reader: Arc<se_store::SqliteReader>,
    pub reads: se_store::ReadPhasePool,
    pub writer: se_store::SqliteClient,
    pub pool: BlockingPool,
    pub generation: Generation,
    pub pending: crate::runtime::PendingWrites,
    pub mail_waits: Arc<crate::http::mail::Waits>,
    pub fault: Arc<crate::runtime::tasks::OwnershipFault>,
    /// The data home every planning kernel is bound to.
    pub home: Arc<std::path::Path>,
}
impl Store {
    pub(crate) fn for_execution(context: &crate::runtime::ExecutionContext) -> Self {
        Self {
            record_feed: context.atlas.records.clone(),
            reader: context.reader.clone(),
            reads: context.reads.clone(),
            writer: context.writer.clone(),
            pool: context.blocking.clone(),
            generation: context.generation,
            pending: context.pending_writes.clone(),
            mail_waits: context.mail_waits.clone(),
            fault: context.ownership_fault.clone(),
            home: Arc::from(context.state_directory.as_path()),
        }
    }
    pub async fn read<T: Send + 'static>(
        &self,
        admission: Admission,
        deadline: &Deadline,
        work: impl FnOnce(&mut Cx<'_, SqliteSnapshot>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let reads = self.reads.clone();
        let generation = self.generation;
        self.pool
            .run(BlockingClass::Foreground, deadline, move || {
                let phase = reads.read_phase().map_err(|e| store_error(&e))?;
                let (phase, ()) = super::executor::check_phase(phase, |phase| {
                    match phase.runtime_owner().map_err(|e| store_error(&e))? {
                        Read::Present { value } if value.generation == generation => Ok(()),
                        _ => Err(se_core::scope::unreadable(
                            "process generation",
                            "owner generation differs or is unavailable",
                        )),
                    }
                })?;
                let opened = if matches!(admission.actor, se_store::Actor::Remote(_)) {
                    phase.into_remote_launch_snapshot(admission.clone())
                } else {
                    phase.into_snapshot(read_scope(&admission))
                };
                super::with_open_snapshot(opened, |read| {
                    work(&mut Cx {
                        read,
                        admission: &admission,
                    })
                })
            })
            .await
    }
    pub async fn commit(
        &self,
        admission: Admission,
        deadline: &Deadline,
        seed: Option<se_types::EventId>,
        work: impl FnOnce(&Kernel, &mut Cx<'_, SqliteSnapshot>) -> Result<AtomicBatch> + Send + 'static,
    ) -> Result<CommitReceipt> {
        let batch = self.plan(admission, deadline, seed, work).await?;
        self.submit_unpermitted(batch, deadline).await
    }
    /// Every submission without a boundary permit refuses events that require one.
    async fn submit_unpermitted(
        &self,
        batch: AtomicBatch,
        deadline: &Deadline,
    ) -> Result<CommitReceipt> {
        self.submit_unpermitted_phased(batch, deadline)
            .await
            .map_err(FencedCommitError::into_error)
    }
    async fn submit_unpermitted_phased(
        &self,
        batch: AtomicBatch,
        deadline: &Deadline,
    ) -> std::result::Result<CommitReceipt, FencedCommitError> {
        if batch.events.iter().any(|event| {
            matches!(
                event.body,
                se_store::EventBody::RemoteLaunchAttributed { .. }
                    | se_store::EventBody::RemoteDelegateAttributed { .. }
            )
        }) {
            return Err(FencedCommitError::BeforeSubmit(error(
                "remote launch reservation",
                "the original boundary permit must accompany a remote launch or delegation",
            )));
        }
        self.submit_lifecycle_fenced_phased(batch, deadline, None, None)
            .await
    }
    pub async fn commit_if_needed(
        &self,
        admission: Admission,
        deadline: &Deadline,
        work: impl FnOnce(&Kernel, &mut Cx<'_, SqliteSnapshot>) -> Result<Option<AtomicBatch>>
        + Send
        + 'static,
    ) -> Result<Option<CommitReceipt>> {
        match self.plan(admission, deadline, None, work).await? {
            Some(batch) => self.submit_unpermitted(batch, deadline).await.map(Some),
            None => Ok(None),
        }
    }
    /// A remote stop's remote-actor batches enqueue under its original grant
    /// fences, so a revoked pairing admits no new stop; owner cleanup does not.
    pub async fn commit_fenced(
        &self,
        admission: Admission,
        deadline: &Deadline,
        fence: &StopFence,
        work: impl FnOnce(&Kernel, &mut Cx<'_, SqliteSnapshot>) -> Result<AtomicBatch> + Send + 'static,
    ) -> Result<CommitReceipt> {
        self.commit_fenced_phased(admission, deadline, fence, work)
            .await
            .map_err(FencedCommitError::into_error)
    }
    /// Like `commit_fenced`, preserving whether a failure happened strictly
    /// before writer submission (`BeforeSubmit`) or after (`AfterSubmit`).
    pub(crate) async fn commit_fenced_phased(
        &self,
        admission: Admission,
        deadline: &Deadline,
        fence: &StopFence,
        work: impl FnOnce(&Kernel, &mut Cx<'_, SqliteSnapshot>) -> Result<AtomicBatch> + Send + 'static,
    ) -> std::result::Result<CommitReceipt, FencedCommitError> {
        let batch = self
            .plan(admission, deadline, None, work)
            .await
            .map_err(FencedCommitError::BeforeSubmit)?;
        #[cfg(feature = "remote")]
        if let Some(permit) = fence
            && matches!(batch.admission.actor, se_store::Actor::Remote(_))
        {
            return self
                .submit_lifecycle_fenced_phased(batch, deadline, Some(permit.clone()), None)
                .await;
        }
        #[cfg(not(feature = "remote"))]
        let _ = fence;
        self.submit_unpermitted_phased(batch, deadline).await
    }
    pub(crate) async fn commit_with_policy_fence(
        &self,
        admission: Admission,
        deadline: &Deadline,
        seed: Option<se_types::EventId>,
        fence: LaunchPolicyFence,
        work: impl FnOnce(&Kernel, &mut Cx<'_, SqliteSnapshot>) -> Result<AtomicBatch> + Send + 'static,
    ) -> Result<CommitReceipt> {
        let batch = self.plan(admission, deadline, seed, work).await?;
        self.submit_lifecycle_fenced(batch, deadline, None, Some(fence))
            .await
    }
    #[cfg(feature = "remote")]
    pub(crate) async fn commit_remote_with_policy_fence(
        &self,
        admission: Admission,
        deadline: &Deadline,
        seed: Option<se_types::EventId>,
        permit: crate::remote::auth::AdmissionPermit,
        fence: LaunchPolicyFence,
        work: impl FnOnce(&Kernel, &mut Cx<'_, SqliteSnapshot>) -> Result<AtomicBatch> + Send + 'static,
    ) -> Result<CommitReceipt> {
        let batch = self.plan(admission, deadline, seed, work).await?;
        self.submit_lifecycle_fenced(
            batch,
            deadline,
            Some(std::sync::Arc::new(permit)),
            Some(fence),
        )
        .await
    }
    /// Reads through a planning kernel with fresh facts, bound to this data
    /// home so plans that need it (a Chief of Staff launch) never lack it.
    pub(crate) async fn plan<T: Send + 'static>(
        &self,
        admission: Admission,
        deadline: &Deadline,
        seed: Option<se_types::EventId>,
        work: impl FnOnce(&Kernel, &mut Cx<'_, SqliteSnapshot>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let home = self.home.clone();
        self.read(admission, deadline, move |cx| {
            let mut facts = crate::runtime::start::allocate_facts()?;
            if let Some(seed) = seed {
                facts.event = seed;
            }
            work(&Kernel::new(facts)?.with_command_home(&home), cx)
        })
        .await
    }
    async fn submit_lifecycle_fenced(
        &self,
        batch: AtomicBatch,
        deadline: &Deadline,
        permit: StopFence,
        policy_fence: Option<LaunchPolicyFence>,
    ) -> Result<CommitReceipt> {
        self.submit_lifecycle_fenced_phased(batch, deadline, permit, policy_fence)
            .await
            .map_err(FencedCommitError::into_error)
    }
    async fn submit_lifecycle_fenced_phased(
        &self,
        batch: AtomicBatch,
        deadline: &Deadline,
        permit: StopFence,
        policy_fence: Option<LaunchPolicyFence>,
    ) -> std::result::Result<CommitReceipt, FencedCommitError> {
        let request = batch.request.as_ref().ok_or_else(|| {
            FencedCommitError::BeforeSubmit(se_core::scope::unreadable(
                "lifecycle commit",
                "a retained phase request key is required",
            ))
        })?;
        deadline
            .remaining()
            .map_err(FencedCommitError::BeforeSubmit)?;
        let identity =
            super::WriteIdentity::request(request.intent.operation, Some(request.key.clone()));
        self.writer_env()
            .lifecycle(batch, identity, deadline, permit, policy_fence)
            .await
            .map_err(FencedCommitError::AfterSubmit)
    }
    /// Capture uses the store's immutable session/provider/native-turn identity,
    /// with the original event IDs retained across an uncertain submission.
    pub async fn commit_capture(
        &self,
        batch: AtomicBatch,
        deadline: &Deadline,
    ) -> Result<CommitReceipt> {
        let (session, provider, vendor_ref) = match batch.events.first().map(|event| &event.body) {
            Some(se_store::EventBody::SessionTurn {
                session,
                provider,
                vendor_ref,
                ..
            }) if batch.request.is_none() => (session, provider, vendor_ref),
            _ => {
                return Err(error(
                    "capture commit",
                    "a natural session turn batch is required",
                ));
            }
        };
        let identity = super::WriteIdentity::for_batch(
            &batch,
            "hook.claude",
            Some(format!(
                "session={session}, provider={provider:?}, turn={vendor_ref}"
            )),
        );
        self.writer_env()
            .lifecycle(batch, identity, deadline, None, None)
            .await
    }
    /// Submit a batch via the shared retained submission path, separating
    /// durable commit from any secondary observer warning.
    pub(crate) async fn submit_batch_retained(
        &self,
        batch: AtomicBatch,
        identity: crate::runtime::WriteIdentity,
        deadline: &Deadline,
    ) -> Result<super::submit::RetainedCommit> {
        self.writer_env().retained(batch, &identity, deadline).await
    }
    fn writer_env(&self) -> super::submit::WriterEnv<'_> {
        super::submit::WriterEnv {
            blocking: &self.pool,
            writer: self.writer.clone(),
            record_feed: self.record_feed.clone(),
            pending: self.pending.clone(),
            mail_waits: Arc::clone(&self.mail_waits),
            fault: self.fault.clone(),
            custody: None,
        }
    }
}

fn error(subject: &str, cause: impl std::fmt::Display) -> se_types::SeError {
    se_core::scope::unreadable(subject, &cause.to_string())
}

/// A remote stop's boundary permit, shared by each remote-actor commit of that
/// one stop. Absent for every local or owner-admitted stop.
#[cfg(feature = "remote")]
pub type StopFence = Option<std::sync::Arc<crate::remote::auth::AdmissionPermit>>;
#[cfg(not(feature = "remote"))]
pub type StopFence = Option<NoPermit>;
/// Uninhabited: without the remote feature no stop carries a boundary permit.
/// Clone without Copy keeps the fence handling identical in both builds.
#[cfg(not(feature = "remote"))]
#[derive(Clone)]
pub enum NoPermit {}

pub(crate) type PolicyVerifier =
    Box<dyn FnOnce(&se_config::config_policy::ConfigFile) -> Result<()> + Send>;

/// Serializes a launch or worker-creation policy recheck with live
/// configuration reloads and nonblocking SQLite writer enqueue.
pub(crate) struct LaunchPolicyFence {
    pub(crate) live: crate::harness_setup::config_reload::LiveConfig,
    pub(crate) state_dir: std::path::PathBuf,
    pub(crate) custody: Option<Arc<dyn crate::runtime::CustodyExecutor>>,
    pub(crate) fallback: se_config::config_policy::ConfigFile,
    pub(crate) verify: PolicyVerifier,
}
