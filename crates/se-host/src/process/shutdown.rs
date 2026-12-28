//! Join retained lifecycle jobs before the host fences capture and drains its
//! writer. A timeout retains both the task and native ownership for retry.
use super::*;
use super::{control::refusal_detail, supervisor::Job};
use crate::client::lease::Deadline;
use se_types::Result;
use std::sync::atomic::Ordering;
#[derive(Default)]
pub struct ProcessDrain {
    pub complete: bool,
    pub stopped: u32,
    pub pending: Vec<String>,
}
impl LaunchCoordinator {
    /// Called after listener admission stops, before the capture fence or
    /// storage drain. It never aborts a task that could still own a native child.
    pub async fn shutdown(&self, deadline: &Deadline) -> Result<ProcessDrain> {
        self.stopping.store(true, Ordering::Release);
        self.preflight.request_startup_stop();
        self.ephemeral_ttl.wake_for_shutdown();
        let mut report = ProcessDrain::default();
        if let Err(failure) = self.join_codex_watcher(deadline).await {
            report.pending.push(failure.to_string());
        }
        if let Err(failure) = self.ephemeral_ttl.join(deadline).await {
            report
                .pending
                .push(format!("Ephemeral TTL sweep: {}", failure.body));
        }
        self.join_controls(deadline, &mut report.pending).await?;
        let jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("process shutdown", "poisoned job registry"))?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        // Poll every retained lifecycle together: one provider's graceful wait
        // must not spend every later provider's share of the same deadline.
        // These borrowed futures are joined here, never detached or aborted.
        let mut stopping = jobs
            .iter()
            .map(|job| async {
                self.shutdown_job(job, deadline)
                    .await
                    .map_err(|error| shutdown_failure(job, &error))
            })
            .collect::<futures_util::stream::FuturesUnordered<_>>();
        use futures_util::StreamExt;
        while let Some(result) = stopping.next().await {
            match result {
                Ok(part) => {
                    report.stopped = report.stopped.saturating_add(part.stopped);
                    report.pending.extend(part.pending);
                }
                Err(reason) => report.pending.push(reason),
            }
        }
        if self.capability_admission.home_lost() {
            self.stop_remaining_scopes(deadline, &mut report.pending)
                .await?;
        } else {
            report
                .pending
                .extend(self.grapt().shutdown_grapt(deadline).await?);
            report
                .pending
                .extend(self.shutdown_observed(deadline).await?);
            // The login's shared server follows its agents; with them stopped, it stops.
            if let Err(failure) = self.retire_idle_codex_server(deadline).await {
                report
                    .pending
                    .push(format!("Codex shared server: {}", failure.body));
            }
        }
        let native = self.native.clone();
        match self
            .on_pool(deadline, move || {
                native
                    .arena_snapshot()
                    .map_err(|e| error("shutdown native inventory", e))
            })
            .await
        {
            Ok(snapshot) => {
                if !snapshot.complete {
                    report
                        .pending
                        .push("Native ownership inventory is incomplete".into());
                }
                for entry in snapshot.entries {
                    report.pending.push(format!(
                        "{}: native arena custody remains in {:?}",
                        entry.reservation.lifecycle, entry.phase
                    ));
                }
            }
            Err(error) => report
                .pending
                .push(format!("Native ownership could not be read: {error}")),
        }
        let outstanding = *self.activity.borrow();
        if outstanding != 0 {
            report.pending.push(format!(
                "{outstanding} native or cleanup obligations remain retained"
            ));
        }
        report.complete = report.pending.is_empty();
        Ok(report)
    }
    /// The shared server and auxiliary services may outlive their agents.
    /// Never discover or adopt processes from a replacement home's records.
    async fn stop_remaining_scopes(
        &self,
        deadline: &Deadline,
        pending: &mut Vec<String>,
    ) -> Result<()> {
        use futures_util::StreamExt;
        let native = self.native.clone();
        let generation = self.options.epoch.generation;
        let scopes = self
            .on_pool(deadline, move || {
                native
                    .shutdown_scopes(generation)
                    .map_err(|e| error("shutdown scopes", e))
            })
            .await?;
        let mut stopping = scopes
            .into_iter()
            .map(|scope| async move {
                let owner = Arc::new(scope);
                let witness = self
                    .stop_retained_scope(&owner, deadline, "host shutdown")
                    .await?;
                let native = self.native.clone();
                self.on_pool(deadline, move || {
                    native
                        .release(&owner, &witness)
                        .map_err(|e| error("shutdown scope release", e))
                })
                .await
            })
            .collect::<futures_util::stream::FuturesUnordered<_>>();
        while let Some(result) = stopping.next().await {
            if let Err(failure) = result {
                pending.push(failure.to_string());
            }
        }
        Ok(())
    }

    pub(super) async fn stop_retained_scope(
        &self,
        owner: &Arc<se_proc::OwnedProcess>,
        deadline: &Deadline,
        subject: &'static str,
    ) -> se_types::Result<se_proc::StopWitness> {
        use se_proc::{ProcessRuntime, StopDispatch, StopObservation};
        use std::time::Duration;
        let native = self.native.clone();
        let process = owner.clone();
        let generation = self.options.epoch.generation;
        let at = deadline.at();
        // Already exited: its exit is the witness. Otherwise one stop request.
        let first: std::result::Result<se_proc::StopAttempt, se_proc::StopWitness> = self
            .store
            .pool
            .run_owned(deadline, move || {
                if let StopObservation::Complete(witness) = native
                    .witness_exit(&process)
                    .map_err(|e| error(subject, e))?
                {
                    return Ok(Err(*witness));
                }
                let prepared = native
                    .prepare_stop(&process, generation, at)
                    .map_err(|e| error(subject, e))?;
                native
                    .request_stop(prepared)
                    .map(Ok)
                    .map_err(|e| error(subject, e))
            })
            .await?;
        let mut attempt = match first {
            Err(witness) => return Ok(witness),
            Ok(attempt) => attempt,
        };
        attempt.dispatch.map_err(|e| error(subject, e))?;
        loop {
            let native = self.native.clone();
            let (ticket, observed) = self
                .store
                .pool
                .run_owned(deadline, move || {
                    let observed = native
                        .witness_stop(&attempt.ticket)
                        .map_err(|e| error(subject, e))?;
                    Ok((attempt.ticket, observed))
                })
                .await?;
            if let StopObservation::Complete(witness) = observed {
                return Ok(*witness);
            }
            attempt = se_proc::StopAttempt {
                ticket,
                dispatch: Ok(StopDispatch::Requested),
            };
            tokio::time::sleep(deadline.remaining()?.min(Duration::from_millis(25))).await;
        }
    }
    // Only this fenced host can take this path. The old
    // name cannot authorize new work or record an exit.
    async fn stop_displaced_job(&self, work: &mut owned::Work, deadline: &Deadline) -> Result<()> {
        if work.process.is_none() && !work.custody.reconciled() {
            // A preparation can still own provider streams. The final arena
            // pass below accounts for any scope allocated before publication.
            return self.close_transport(work, deadline).await;
        }
        let witness = match self.exit_observation(work, deadline).await? {
            se_proc::StopObservation::Complete(witness) => *witness,
            se_proc::StopObservation::Pending { .. } | se_proc::StopObservation::Bounded(_) => {
                if let Some(binding) = &work.binding {
                    binding.release_idle_stop_latch();
                }
                self.stop_owned(work, deadline).await?
            }
        };
        self.close_transport(work, deadline).await?;
        self.release_owned(work, witness, deadline).await
    }

    async fn shutdown_job(&self, job: &Arc<Job>, deadline: &Deadline) -> Result<ProcessDrain> {
        let mut report = ProcessDrain::default();
        let lifecycle = format!(
            "agent {} project {} lifecycle {}",
            job.target.1, job.target.0, job.lifecycle
        );
        if !job.settled.load(Ordering::Acquire) {
            self.interrupt_startup(
                job,
                &format!("shutdown-startup-{}", job.lifecycle).parse()?,
                se_store::Admission {
                    actor: se_store::Actor::Human(self.human.clone()),
                    scope: se_store::Scope::Project(job.target.0.clone()),
                    session: None,
                    generation: self.store.generation.get(),
                },
                &None,
                deadline,
            )
            .await?;
            let result = async {
                let mut locked = tokio::time::timeout_at(
                    tokio::time::Instant::from_std(deadline.at()),
                    job.lock(),
                )
                .await
                .map_err(|_| {
                    super::settling(
                        "process shutdown",
                        "the agent's launch is still settling and holds its lifecycle",
                        "Wait a few seconds, then retry the same se down; the launch stays retained until then.",
                    )
                })?;
                let Some(work) = locked.active() else { return Ok(false); };
                if !work.custody.released() {
                    work.admission = work.cleanup_admission.clone();
                    if self.capability_admission.home_lost() {
                        self.stop_displaced_job(work, deadline).await?;
                    } else if !work.session.active() {
                        self.cleanup_failed(work, deadline).await?;
                    } else {
                        let witness = self.stop_native(work, deadline).await?;
                        self.finish(work, witness, deadline).await?;
                    }
                }
                work.wake.event.notify_waiters();
                work.wake.event.notify_one();
                self.settle(job);
                Ok::<bool, se_types::SeError>(true)
            }
            .await;
            match result {
                Ok(false) => (),
                Ok(true) => {
                    report.stopped = report.stopped.saturating_add(1);
                }
                Err(error) => {
                    report.pending.push(shutdown_failure(job, &error));
                    return Ok(report);
                }
            }
        }
        let task = job
            .task
            .lock()
            .map_err(|_| error("process shutdown", "poisoned task slot"))?
            .take();
        if let Some(mut task) = task {
            match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline.at()), &mut task)
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => report
                    .pending
                    .push(format!("{lifecycle}: monitor join failed: {error}")),
                Err(_) => {
                    *job.task
                        .lock()
                        .map_err(|_| error("process shutdown", "poisoned task slot"))? = Some(task);
                    report
                        .pending
                        .push(format!("{lifecycle}: monitor join remains owned"));
                }
            }
        }
        Ok(report)
    }
}

fn shutdown_failure(job: &Job, error: &se_types::SeError) -> String {
    let cx = se_types::RenderCx {
        project: Some(&job.target.0),
        agent: Some(&job.target.1),
        commands: None,
    };
    format!(
        "agent {} project {} lifecycle {}: {}",
        job.target.1,
        job.target.0,
        job.lifecycle,
        refusal_detail(error, &cx),
    )
}
