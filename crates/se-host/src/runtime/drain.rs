//! Writer/storage shutdown stages. Native lifecycle, capture and delivery
//! coordinators must finish before the supervisor releases its exclusive lease.
use super::*;
use crate::client::lease::Deadline;
use se_core::store_error::store_error;
use se_store::{FlushReport, HostStore, SqliteHost, SqliteWriter, WriterOwner};
use se_types::{Read, Result};

type Writer = Box<SqliteWriter>;
pub(super) enum Lifecycle {
    Prepared(Writer),
    Activating(Writer),
    Ready(Writer),
    Fenced(Writer),
    Joining(std::pin::Pin<Box<<SqliteWriter as WriterOwner>::Drain>>),
    Joined {
        host: Option<Box<SqliteHost>>,
        flush: Box<FlushReport>,
    },
    Drained(Box<StorageDrainReport>),
    Poisoned(Option<Box<FlushReport>>),
}

impl Lifecycle {
    pub(super) fn advance(&mut self, next: impl FnOnce(Writer) -> Self) {
        use Lifecycle::*;
        *self = match std::mem::replace(self, Poisoned(None)) {
            Prepared(writer) | Activating(writer) | Ready(writer) | Fenced(writer) => next(writer),
            stage @ (Joining(_) | Joined { .. } | Drained(_) | Poisoned(_)) => stage,
        };
    }

    pub(super) fn flush(&self) -> Option<&FlushReport> {
        use Lifecycle::*;
        match self {
            Joined { flush, .. } => Some(flush),
            Poisoned(flush) => flush.as_deref(),
            Drained(report) => match &report.flush {
                Read::Present { value } => Some(value),
                Read::Unknown { .. } | Read::Unreadable { .. } | Read::Absent { .. } => None,
            },
            Prepared(_) | Activating(_) | Ready(_) | Fenced(_) | Joining(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct StorageDrainReport {
    pub writer_joined: bool,
    pub flush: Read<se_store::FlushReport>,
    pub checkpoint: Read<se_store::CheckpointReport>,
    pub backup: Read<se_store::BackupReport>,
    pub pending: Vec<String>,
}
impl HostedRuntime {
    pub fn phase(&self) -> crate::HostPhase {
        use crate::HostPhase;
        use Lifecycle::*;
        match self.lifecycle {
            Prepared(_) => HostPhase::Prepared,
            Activating(_) => HostPhase::Activating,
            Ready(_) => HostPhase::Ready,
            Fenced(_) | Joining(_) | Joined { .. } => HostPhase::Draining,
            Drained(_) => HostPhase::Drained,
            Poisoned(_) => HostPhase::Poisoned,
        }
    }

    /// Call after fencing admission and joining accepted operation tasks. A
    /// timed-out join remains owned here and can be polled with a later bound.
    /// This method never claims agent/capture/debt closure or releases the lease.
    pub async fn drain_storage(&mut self, deadline: &Deadline) -> Result<StorageDrainReport> {
        if let Lifecycle::Drained(report) = &self.lifecycle {
            return Ok((**report).clone());
        }
        if let Lifecycle::Poisoned(_) = self.lifecycle {
            return Err(se_core::scope::unreadable(
                "host storage drain",
                "a prior join/close failed; retain the exclusive lease and its original failure",
            ));
        }
        self.begin_drain(deadline).await?;
        self.join_writer(deadline).await?;
        let Lifecycle::Joined { flush, .. } = &self.lifecycle else {
            return Err(se_core::scope::unreadable(
                "host storage drain",
                "writer join has not returned its report",
            ));
        };
        let mut report = Self::assemble_drain_report(flush);
        if flush.pending_requests != 0 || !flush.indeterminate.is_empty() {
            report.pending.push(format!("Writer join reports {} pending requests and indeterminate original identities {:?}; resolve them before resource closure.", flush.pending_requests, flush.indeterminate));
            return Ok(report);
        }
        self.execution.pending_writes.clear()?;
        if self.lease.home_lost() {
            // The joined writer reported its original open connection's head.
            // Neither a checkpoint nor a backup was attempted at the old name.
            let permit = self.execution.blocking.admit_owned(deadline).await?;
            let Lifecycle::Joined {
                host: Some(host),
                flush,
            } = std::mem::replace(&mut self.lifecycle, Lifecycle::Poisoned(None))
            else {
                return Err(se_core::scope::unreadable(
                    "displaced writer",
                    "joined connection missing",
                ));
            };
            self.lifecycle = Lifecycle::Poisoned(Some(flush));
            self.execution
                .blocking
                .run_admitted_owned(permit, move || {
                    host.close_displaced().map_err(|error| store_error(&error))
                })
                .await?;
            self.lifecycle = Lifecycle::Drained(Box::new(report.clone()));
        } else {
            self.checkpoint_and_clean_close(deadline, &mut report)
                .await?;
        }
        Ok(report)
    }
    async fn begin_drain(&mut self, deadline: &Deadline) -> Result<()> {
        self.fenced
            .store(true, std::sync::atomic::Ordering::Release);
        self.capture_fenced
            .store(true, std::sync::atomic::Ordering::Release);
        self.lifecycle.advance(Lifecycle::Fenced);
        // Clean-close backup uses the SqliteHost's own two-slot reader budget,
        // rather than the runtime's configurable reader. Drain foreground work
        // before reaching that independent maintenance context.
        self.execution.blocking.quiesce(deadline).await?;
        let reads = self.admission_reads.clone();
        self.execution
            .blocking
            .run_owned(deadline, move || {
                reads.close().map_err(|error| store_error(&error))
            })
            .await?;
        Ok(())
    }
    async fn join_writer(&mut self, deadline: &Deadline) -> Result<()> {
        let drain_budget = deadline.remaining()?;
        let lost = self.lease.home_lost();
        self.lifecycle.advance(|writer| {
            let join = if lost {
                writer.drain_displaced(drain_budget)
            } else {
                writer.drain(drain_budget)
            };
            Lifecycle::Joining(Box::pin(join))
        });
        if let Lifecycle::Joining(wait) = &mut self.lifecycle {
            self.lifecycle = match super::pool::within(deadline, wait.as_mut()).await? {
                Ok(drained) => Lifecycle::Joined {
                    host: Some(Box::new(drained.host)),
                    flush: Box::new(drained.report),
                },
                Err(error) => {
                    self.lifecycle = Lifecycle::Poisoned(None);
                    return Err(store_error(&error));
                }
            };
        }
        Ok(())
    }
    fn assemble_drain_report(flush: &FlushReport) -> StorageDrainReport {
        let mut report = StorageDrainReport {
            writer_joined: true,
            flush: Read::Present {
                value: flush.clone(),
            },
            checkpoint: Read::Unknown {
                what: "checkpoint has not run".into(),
            },
            backup: Read::Unknown {
                what: "clean-close backup has not run".into(),
            },
            pending: vec![],
        };
        if let Some(error) = &flush.maintenance_error {
            report.pending.push(format!(
                "Background store maintenance failed: {}. Next: {}",
                error.cause, error.remedy.text
            ));
        } else if flush.maintenance_failed {
            report.pending.push("Background store maintenance failed, but its recorded cause is unavailable. Preserve the data home and restart the runtime process to recreate the maintenance task; for an embedded runtime, restart its owning application.".into());
        }
        report
    }
    async fn checkpoint_and_clean_close(
        &mut self,
        deadline: &Deadline,
        report: &mut StorageDrainReport,
    ) -> Result<()> {
        let close_permit = self.execution.blocking.admit_owned(deadline).await?;
        let remaining = deadline.remaining()?;
        if let Lifecycle::Joined {
            host: retained,
            flush,
        } = &mut self.lifecycle
            && let Some(mut host) = retained.take()
        {
            let lease = std::sync::Arc::clone(&self.lease);
            let (checkpoint, backup) = self
                .execution
                .blocking
                .run_admitted_owned(close_permit, move || {
                    let checkpoint =
                        host.checkpoint(se_store::CheckpointMode::Truncate, lease.as_ref());
                    if !matches!(&checkpoint, Ok(value) if !value.busy && value.checkpointed_frames == value.wal_frames) {
                        return Ok((checkpoint, None, Some(host)));
                    }
                    Ok((checkpoint, Some(host.close_clean(lease.as_ref(), remaining)), None))
                })
                .await
                .map(|(checkpoint, backup, host)| {
                    *retained = host;
                    (checkpoint, backup)
                })?;
            report.checkpoint = match checkpoint {
                Ok(value) => Read::Present { value },
                Err(error) => {
                    report.pending.push(error.to_string());
                    Read::Unreadable {
                        source: "shutdown checkpoint".into(),
                        reason: error.to_string(),
                        error: Some(Box::new(store_error(&error).body)),
                    }
                }
            };
            report.backup = match backup {
                Some(Ok(value)) => Read::Present { value },
                Some(Err(error)) => {
                    self.lifecycle = Lifecycle::Poisoned(Some(flush.clone()));
                    report.pending.push(error.to_string());
                    Read::Unreadable {
                        source: "shutdown backup".into(),
                        reason: error.to_string(),
                        error: Some(Box::new(store_error(&error).body)),
                    }
                }
                None => {
                    report.pending.push("Checkpoint remains busy or failed; maintenance host and exclusive lease are retained.".into());
                    Read::Unknown {
                        what: "clean close deferred until checkpoint succeeds".into(),
                    }
                }
            };
            if matches!(report.backup, Read::Present { .. }) {
                self.lifecycle = Lifecycle::Drained(Box::new(report.clone()));
            }
        }
        Ok(())
    }
}
