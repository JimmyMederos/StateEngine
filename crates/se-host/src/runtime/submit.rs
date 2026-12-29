//! Common bounded submission and retained completion observer for every hosted writer.
use super::timings::{self, Mode};
use super::{ExecutionContext, failure::WriteIdentity};
use crate::client::lease::Deadline;
use se_store::{AtomicBatch, CommitReceipt, WriterClient};
use se_types::Result;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub(crate) enum RetainedCommit {
    /// The writer durably committed the batch. `observer_warning` preserves any
    /// secondary observer failure after commit without hiding the durable fact.
    Committed {
        observer_warning: Option<se_types::SeError>,
    },
    /// The writer itself returned `CommitOutcomeUnknown` after settling its
    /// transaction attempt; caller can reconcile via exact-record snapshot and
    /// retire `identity`.
    OutcomeUnknown(se_types::SeError),
    /// The completion observer task failed to join without a writer settlement
    /// witness. The accepted writer command may still be queued or executing,
    /// so an absent snapshot cannot clear the pending write.
    ObserverLost(se_types::SeError),
}

/// Authoritative writer settlement witness emitted by `CommitObserver`
/// after queuing bell revocations and before record, mail and custody settlement.
enum WriterWitness {
    Committed(Vec<se_types::EventId>),
    OutcomeUnknown(se_types::SeError),
    DefiniteFailure(se_types::SeError),
}

type Completion = <se_store::SqliteClient as WriterClient>::Completion;
type Outcome = (se_store::StoreResult<CommitReceipt>, Result<()>);
type Observer = tokio::task::JoinHandle<Outcome>;

enum Submission {
    Request,
    #[cfg(feature = "remote")]
    Remote(crate::remote::auth::AdmissionPermit),
    Retained(Witness),
    Lifecycle(
        super::store::StopFence,
        Option<Box<super::store::LaunchPolicyFence>>,
    ),
    #[cfg(feature = "import")]
    Import,
}

type Witness = tokio::sync::oneshot::Sender<WriterWitness>;

impl Submission {
    /// A launch policy read lock encloses the grant checks and the actual
    /// nonblocking enqueue. Neither lock is held across the completion wait.
    fn enqueue(
        self,
        writer: &se_store::SqliteClient,
        batch: AtomicBatch,
        map_error: impl Fn(&se_store::StoreError) -> se_types::SeError + Copy,
    ) -> (Result<Completion>, Option<Witness>) {
        let submit = |batch| writer.submit(batch).map_err(|error| map_error(&error));
        match self {
            Submission::Request => (submit(batch), None),
            Submission::Retained(tx) => (submit(batch), Some(tx)),
            #[cfg(feature = "import")]
            Submission::Import => (submit(batch), None),
            #[cfg(feature = "remote")]
            Submission::Remote(permit) => (permit.submit_with(writer, batch, map_error), None),
            Submission::Lifecycle(permit, policy) => {
                let enqueue = || {
                    #[cfg(feature = "remote")]
                    if let Some(permit) = permit {
                        return permit.submit_ref(writer, batch, map_error);
                    }
                    #[cfg(not(feature = "remote"))]
                    let _ = permit;
                    submit(batch)
                };
                let result = match policy {
                    None => enqueue(),
                    Some(fence) => {
                        let fence = *fence;
                        fence.live.with_fresh_read_lock(
                            &fence.state_dir,
                            fence.custody.as_deref(),
                            &fence.fallback,
                            |cfg| {
                                (fence.verify)(cfg)?;
                                enqueue()
                            },
                        )
                    }
                };
                (result, None)
            }
        }
    }
}

fn expiry(batch: &AtomicBatch) -> Option<Duration> {
    batch.events.iter().find_map(|event| match &event.body {
        se_store::EventBody::PrincipalRegistered {
            ephemeral: Some(spec),
            ..
        } => Some(Duration::from_secs(spec.ttl_seconds.into())),
        _ => None,
    })
}

pub(super) struct WriterEnv<'a> {
    pub blocking: &'a crate::BlockingPool,
    pub writer: se_store::SqliteClient,
    pub record_feed: Arc<crate::atlas_runtime::record_fence::RecordFeedFence>,
    pub pending: super::failure::PendingWrites,
    pub mail_waits: Arc<crate::http::mail::Waits>,
    pub fault: Arc<super::tasks::OwnershipFault>,
    pub custody: Option<Arc<dyn super::CustodyExecutor>>,
}

impl<'a> WriterEnv<'a> {
    fn for_execution(context: &'a ExecutionContext) -> Self {
        Self {
            blocking: &context.blocking,
            writer: context.writer.clone(),
            record_feed: context.atlas.records.clone(),
            pending: context.pending_writes.clone(),
            mail_waits: context.mail_waits.clone(),
            fault: context.ownership_fault.clone(),
            custody: context.custody.get().cloned(),
        }
    }

    /// Register, fence, enqueue and install the independent observer in one
    /// blocking job. A dropped waiter must never abandon an accepted write.
    fn job(
        self,
        batch: AtomicBatch,
        submitted: WriteIdentity,
        deadline: &Deadline,
        mode: Submission,
    ) -> impl FnOnce() -> Result<Observer> + Send + 'static {
        self.job_phased(batch, submitted, deadline, mode, None)
    }

    fn job_phased(
        self,
        batch: AtomicBatch,
        submitted: WriteIdentity,
        deadline: &Deadline,
        mode: Submission,
        enqueued: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> impl FnOnce() -> Result<Observer> + Send + 'static {
        let Self {
            blocking,
            writer,
            record_feed,
            pending,
            mail_waits,
            fault,
            custody,
        } = self;
        let runtime = blocking.handle();
        let deadline = deadline.clone();
        let lifecycle = matches!(mode, Submission::Lifecycle(..));
        let live = |ephemeral_ttl| Effects {
            recipients: super::mail::recipients(&batch),
            revocations: super::mail::revocations(&batch),
            mail_waits,
            fault,
            custody,
            ephemeral_ttl,
        };
        let effects = match &mode {
            Submission::Request => Some(live(expiry(&batch))),
            #[cfg(feature = "remote")]
            Submission::Remote(_) => Some(live(expiry(&batch))),
            Submission::Lifecycle(..) | Submission::Retained(_) => Some(live(None)),
            #[cfg(feature = "import")]
            Submission::Import => None,
        };
        move || {
            // Lifecycle admission uses only the pool's deadline. In particular
            // do not add a cancellation point inside its policy read lock.
            if !lifecycle {
                deadline.remaining()?;
            }
            let record_write = record_feed.before_scoped_write(&batch.admission.scope)?;
            pending.register(&submitted)?;
            if let Some(effects) = &effects {
                effects.mail_waits.fence_remote(&effects.revocations)?;
            }
            let map_error = |error: &se_store::StoreError| {
                if let Some(effects) = &effects {
                    effects.fault.observe_writer(error);
                }
                submitted.store_error(error)
            };
            if let Some(flag) = &enqueued {
                flag.store(true, std::sync::atomic::Ordering::Release);
            }
            let (result, witness) = mode.enqueue(&writer, batch, map_error);
            let completion = match result {
                Ok(completion) => completion,
                Err(error) => {
                    if let Some(flag) = &enqueued {
                        flag.store(false, std::sync::atomic::Ordering::Release);
                    }
                    pending.failed_attempt(&submitted)?;
                    return Err(if lifecycle || effects.is_none() {
                        error
                    } else {
                        se_core::store_error::retain_write_identity(
                            error,
                            submitted.operation,
                            submitted.key.as_ref(),
                            &submitted.natural_events,
                        )
                    });
                }
            };
            Ok(CommitObserver {
                completion,
                record_write,
                pending,
                submitted,
                effects,
                witness,
            }
            .spawn(&runtime))
        }
    }

    pub(super) async fn lifecycle(
        self,
        batch: AtomicBatch,
        identity: WriteIdentity,
        deadline: &Deadline,
        permit: super::store::StopFence,
        policy: Option<super::store::LaunchPolicyFence>,
    ) -> Result<CommitReceipt> {
        self.lifecycle_phased(batch, identity, deadline, permit, policy)
            .await
            .map_err(super::store::FencedCommitError::into_error)
    }

    /// Submit a lifecycle batch while distinguishing failures strictly before
    /// SQLite writer admission (`BeforeSubmit`) from post-admission outcomes
    /// (`AfterSubmit`).
    pub(super) async fn lifecycle_phased(
        self,
        batch: AtomicBatch,
        identity: WriteIdentity,
        deadline: &Deadline,
        permit: super::store::StopFence,
        policy: Option<super::store::LaunchPolicyFence>,
    ) -> std::result::Result<CommitReceipt, super::store::FencedCommitError> {
        use super::store::FencedCommitError;
        let pool = self.blocking;
        let slot = pool
            .admit_owned(deadline)
            .await
            .map_err(FencedCommitError::BeforeSubmit)?;
        let enqueued = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let job = self.job_phased(
            batch,
            identity.clone(),
            deadline,
            Submission::Lifecycle(permit, policy.map(Box::new)),
            Some(Arc::clone(&enqueued)),
        );
        let observer = pool.run_admitted_owned(slot, job).await.map_err(|err| {
            if enqueued.load(std::sync::atomic::Ordering::Acquire) {
                FencedCommitError::AfterSubmit(err)
            } else {
                FencedCommitError::BeforeSubmit(err)
            }
        })?;
        // Supervisors keep waiting beyond the client's clock.
        let outcome = joined(&identity, "lifecycle completion observer", observer.await)
            .map_err(FencedCommitError::AfterSubmit)?;
        finish(&identity, outcome).map_err(FencedCommitError::AfterSubmit)
    }

    /// A retained waiter needs an authoritative witness even if the observer
    /// fails after settlement. Only this path can reconcile an unknown outcome.
    pub(super) async fn retained(
        self,
        batch: AtomicBatch,
        identity: &WriteIdentity,
        enqueue_deadline: &Deadline,
    ) -> Result<RetainedCommit> {
        let pending_after = self.pending.clone();
        let pool = self.blocking;
        let (tx, mut witness_rx) = tokio::sync::oneshot::channel();
        let job = self.job(
            batch,
            identity.clone(),
            enqueue_deadline,
            Submission::Retained(tx),
        );
        let (completion, _) = timings::blocking(pool, Mode::Owned, enqueue_deadline, job).await?;
        let (receipt, settled) = match completion.await {
            Ok(outcome) => outcome,
            Err(error) => {
                return recover_observer_join_error(
                    identity,
                    &pending_after,
                    &mut witness_rx,
                    error,
                );
            }
        };
        match receipt {
            Ok(receipt) => Ok(RetainedCommit::Committed {
                observer_warning: settled
                    .err()
                    .map(|cause| identity.committed(receipt.events).response_error(cause)),
            }),
            Err(error) => {
                let failure = failed(identity, &error, settled);
                if error.code == se_store::StoreErrorCode::CommitOutcomeUnknown {
                    Ok(RetainedCommit::OutcomeUnknown(failure))
                } else {
                    Err(failure)
                }
            }
        }
    }
}

fn failed(
    identity: &WriteIdentity,
    error: &se_store::StoreError,
    settled: Result<()>,
) -> se_types::SeError {
    let error = identity.store_error(error);
    match settled {
        Ok(()) => error,
        Err(cause) => error.with_cause(cause),
    }
}

fn joined(
    identity: &WriteIdentity,
    subject: &str,
    result: std::result::Result<Outcome, tokio::task::JoinError>,
) -> Result<Outcome> {
    result.map_err(|error| {
        identity.wait_error(se_core::scope::unreadable(subject, &error.to_string()))
    })
}

fn finish(identity: &WriteIdentity, (receipt, settled): Outcome) -> Result<CommitReceipt> {
    match receipt {
        Ok(receipt) => {
            settled.map_err(|cause| {
                identity
                    .committed(receipt.events.clone())
                    .response_error(cause)
            })?;
            Ok(receipt)
        }
        Err(error) => Err(failed(identity, &error, settled)),
    }
}

fn recover_observer_join_error(
    identity: &WriteIdentity,
    pending: &super::failure::PendingWrites,
    witness_rx: &mut tokio::sync::oneshot::Receiver<WriterWitness>,
    error: tokio::task::JoinError,
) -> Result<RetainedCommit> {
    let observer_err = se_core::scope::unreadable("write completion observer", &error.to_string());
    match witness_rx.try_recv() {
        Ok(WriterWitness::Committed(committed_events)) => {
            let _ = pending.resolve(identity);
            let warning = identity
                .committed(committed_events)
                .response_error(observer_err);
            Ok(RetainedCommit::Committed {
                observer_warning: Some(warning),
            })
        }
        Ok(WriterWitness::OutcomeUnknown(store_err)) => Ok(RetainedCommit::OutcomeUnknown(
            store_err.with_cause(observer_err),
        )),
        Ok(WriterWitness::DefiniteFailure(store_err)) => {
            let _ = pending.failed_attempt(identity);
            Err(store_err.with_cause(observer_err))
        }
        Err(_) => Ok(RetainedCommit::ObserverLost(
            identity.wait_error(observer_err),
        )),
    }
}

/// Submit a batch under `enqueue_deadline`, then await the writer's authoritative
/// durable outcome without cutting off an already-accepted write on a short request deadline.
pub(crate) async fn submit_retained(
    context: &ExecutionContext,
    batch: AtomicBatch,
    identity: &WriteIdentity,
    enqueue_deadline: &Deadline,
) -> Result<RetainedCommit> {
    WriterEnv::for_execution(context)
        .retained(batch, identity, enqueue_deadline)
        .await
}

pub(crate) async fn submit(
    context: &ExecutionContext,
    batch: AtomicBatch,
    identity: &WriteIdentity,
    deadline: &Deadline,
) -> Result<CommitReceipt> {
    measured(context, batch, identity, deadline)
        .await
        .map(|value| value.0)
}
pub(super) async fn measured(
    context: &ExecutionContext,
    batch: AtomicBatch,
    identity: &WriteIdentity,
    deadline: &Deadline,
) -> Result<(CommitReceipt, se_core::ops::HostPhaseSpan, u64)> {
    measured_with(context, batch, identity, deadline, Submission::Request).await
}
#[cfg(feature = "remote")]
pub(crate) async fn remote(
    context: &ExecutionContext,
    batch: AtomicBatch,
    identity: &WriteIdentity,
    deadline: &Deadline,
    permit: crate::remote::auth::AdmissionPermit,
) -> Result<CommitReceipt> {
    measured_with(
        context,
        batch,
        identity,
        deadline,
        Submission::Remote(permit),
    )
    .await
    .map(|value| value.0)
}

async fn measured_with(
    context: &ExecutionContext,
    batch: AtomicBatch,
    identity: &WriteIdentity,
    deadline: &Deadline,
    mode: Submission,
) -> Result<(CommitReceipt, se_core::ops::HostPhaseSpan, u64)> {
    let job = WriterEnv::for_execution(context).job(batch, identity.clone(), deadline, mode);
    let (observer, submission) =
        timings::blocking(&context.blocking, Mode::Owned, deadline, job).await?;
    // Timeout cancels the wait only. No worker permit or read transaction survives here.
    let waiting = Instant::now();
    let outcome = wait(identity, deadline, "write completion observer", observer).await?;
    let completion_wait_us = timings::micros(waiting.elapsed());
    Ok((finish(identity, outcome)?, submission, completion_wait_us))
}

async fn wait(
    identity: &WriteIdentity,
    deadline: &Deadline,
    subject: &str,
    observer: Observer,
) -> Result<Outcome> {
    let result = super::pool::within(deadline, observer)
        .await
        .map_err(|error| identity.wait_error(error))?;
    joined(identity, subject, result)
}

#[cfg(feature = "import")]
pub(super) async fn import(
    context: &ExecutionContext,
    batch: AtomicBatch,
    deadline: &Deadline,
) -> Result<CommitReceipt> {
    // Import retains event identities even for keyed checkpoints.
    let identity = WriteIdentity {
        operation: "store.import_node",
        natural_key: None,
        key: batch.request.as_ref().map(|r| r.key.clone()),
        natural_events: batch
            .events
            .iter()
            .map(|e| e.header.event.clone())
            .collect(),
    };
    let job = WriterEnv::for_execution(context).job(
        batch,
        identity.clone(),
        deadline,
        Submission::Import,
    );
    let observer = context.blocking.run_owned(deadline, job).await?;
    finish(
        &identity,
        wait(&identity, deadline, "import completion observer", observer).await?,
    )
}

struct CommitObserver {
    completion: Completion,
    record_write: crate::atlas_runtime::record_fence::RecordFeedWrite,
    pending: super::failure::PendingWrites,
    submitted: WriteIdentity,
    effects: Option<Effects>,
    witness: Option<Witness>,
}

/// History import tracks durable settlement without publishing live mail or custody effects.
struct Effects {
    fault: Arc<super::tasks::OwnershipFault>,
    mail_waits: Arc<crate::http::mail::Waits>,
    revocations: super::mail::Revocations,
    recipients: Vec<super::mail::MailRecipient>,
    custody: Option<Arc<dyn super::CustodyExecutor>>,
    ephemeral_ttl: Option<Duration>,
}

type BellRevocation = tokio::task::JoinHandle<Result<()>>;

fn queue_bell_revocations(
    waits: &crate::http::mail::Waits,
    changes: &super::mail::Revocations,
) -> Result<Option<BellRevocation>> {
    let sessions = waits.wake_revoked(changes)?;
    Ok((!sessions.is_empty()).then(|| {
        let bells = Arc::clone(&waits.bells);
        tokio::task::spawn_blocking(move || {
            let mut result = Ok(());
            for session in sessions {
                result = result.and(bells.revoke(&session));
            }
            result
        })
    }))
}

impl CommitObserver {
    fn spawn(self, runtime: &tokio::runtime::Handle) -> Observer {
        runtime.spawn(async move {
            let receipt = self.completion.await;
            let bell_revocations = if receipt.is_ok()
                && let Some(effects) = &self.effects
            {
                queue_bell_revocations(&effects.mail_waits, &effects.revocations)
            } else {
                Ok(None)
            };
            if let Some(tx) = self.witness {
                let witness = match &receipt {
                    Ok(committed) => WriterWitness::Committed(committed.events.clone()),
                    Err(error) if error.code == se_store::StoreErrorCode::CommitOutcomeUnknown => {
                        WriterWitness::OutcomeUnknown(self.submitted.store_error(error))
                    }
                    Err(error) => WriterWitness::DefiniteFailure(self.submitted.store_error(error)),
                };
                let _ = tx.send(witness);
            }
            let uncertain = receipt
                .as_ref()
                .is_err_and(|e| e.code == se_store::StoreErrorCode::CommitOutcomeUnknown);
            if (receipt.is_ok() || uncertain)
                && let Some(Effects {
                    custody: Some(custody),
                    ephemeral_ttl: Some(ttl),
                    ..
                }) = &self.effects
            {
                custody.schedule_ephemeral_expiry(*ttl);
            }
            if uncertain {
                self.record_write.uncertain();
            } else {
                drop(self.record_write);
            }
            if let Err(error) = &receipt
                && let Some(effects) = &self.effects
            {
                effects.fault.observe_writer(error);
            }
            let settled = match &receipt {
                Ok(_) => self.pending.resolve(&self.submitted),
                Err(error) if error.code == se_store::StoreErrorCode::CommitOutcomeUnknown => {
                    Ok(())
                }
                Err(_) => self.pending.failed_attempt(&self.submitted),
            };
            let notified = if receipt.is_ok()
                && let Some(effects) = &self.effects
            {
                effects
                    .mail_waits
                    .remote_fence_committed(&effects.revocations)
                    .and_then(|()| effects.mail_waits.committed(&effects.recipients))
                    .and(match bell_revocations {
                        Ok(Some(job)) => job
                            .await
                            .map_err(|error| {
                                se_core::scope::unreadable(
                                    "mail revocation observer",
                                    &error.to_string(),
                                )
                            })
                            .and_then(|result| result),
                        Ok(None) => Ok(()),
                        Err(error) => Err(error),
                    })
                    .and_then(|()| {
                        effects
                            .custody
                            .as_ref()
                            .map_or(Ok(()), |custody| custody.notify_mail(&effects.recipients))
                    })
            } else {
                Ok(())
            };
            (receipt, settled.and(notified))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        http::mail::Waits,
        runtime::mail::{MailRecipient, Revocations},
        runtime::test_support::{Check, session},
    };
    use tokio::sync::oneshot;

    #[test]
    fn revocation_cancels_native_subscription_with_blocking_worker_busy() -> Check {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()?;
        runtime.block_on(async {
            let waits = Waits::new(1);
            let (project, agent) = (
                se_types::ProjectId::from_parts(1, [1; 10])?,
                se_types::AgentId::from_parts(1, [2; 10])?,
            );
            let id = session::session()?;
            let sub = waits.register_subscription(
                id.clone(),
                MailRecipient {
                    project: project.clone(),
                    agent,
                },
                session::record()?,
            )?;
            let cancel = sub.signal.subscribe();
            let (started, running) = oneshot::channel();
            let (release, blocked) = oneshot::channel::<()>();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(())?;
                blocked.blocking_recv().map_err(|_| ())
            });
            running.await?;
            let bells = queue_bell_revocations(
                &waits,
                &Revocations {
                    sessions: vec![(project, id)],
                    credentials: vec![],
                },
            )?
            .ok_or("session bell revocation was not queued")?;
            let cancelled_before_disk = *cancel.borrow() && !bells.is_finished();
            release
                .send(())
                .map_err(|()| "blocking worker exited early")?;
            worker.await?.map_err(|()| "test worker lost its channel")?;
            bells.await??;
            assert!(cancelled_before_disk);
            Ok(())
        })
    }
}
