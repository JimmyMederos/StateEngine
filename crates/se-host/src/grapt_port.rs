//! Host port adapter connecting `LaunchCoordinator` and `owned::Work` to `se_grapt_service`.
#[path = "rebind/service.rs"]
mod rebind;
#[cfg(all(test, feature = "listener", any(target_os = "linux", windows)))]
#[path = "../tests/support/grapt_registered_rebind.rs"]
mod registered_rebind_test;
#[path = "rebind/mail.rs"]
mod restart_mail;

use super::*;
use crate::client::lease::Deadline;
#[cfg(all(test, feature = "listener", any(target_os = "linux", windows)))]
use se_grapt_service::{Auxiliary, AuxiliaryLaunch, custody::Journal};
use se_grapt_service::{
    Client, Coordinator, HostPort, JournalIo, PendingRestart, PortFuture, Service, ServiceSlot,
    lock_service,
};
pub(in crate::process) use se_grapt_service::{Prepared, RestartControl, Services, custody, mail};
use se_types::Result;
use std::path::{Path, PathBuf};

impl JournalIo for LaunchCoordinator {
    fn run_blocking<'a, T: Send + 'static>(
        &'a self,
        deadline: &'a Deadline,
        op: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> PortFuture<'a, T> {
        Box::pin(self.store.pool.run_owned(deadline, op))
    }
    fn open_owned_file(
        path: &Path,
        subject: &str,
        deadline: &Deadline,
    ) -> Result<Option<se_proc::OwnedFile>> {
        use crate::state_files::{Acquisition, AcquisitionRetry};
        let mut retry = AcquisitionRetry::new(deadline.at());
        deadline.remaining()?;
        loop {
            match retry
                .acquire(|| se_proc::OwnedFile::open(path))
                .map_err(|failure| failure.into_public(|native| error(subject, native)))?
            {
                Acquisition::Ready(file) => {
                    deadline.remaining()?;
                    return Ok(file);
                }
                Acquisition::Wait(delay) => {
                    deadline.remaining()?;
                    std::thread::sleep(delay);
                }
            }
        }
    }
}

impl HostPort for LaunchCoordinator {
    fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.store.pool.handle()
    }
    fn store_read<'a, T: Send + 'static>(
        &'a self,
        admission: se_store::Admission,
        deadline: &'a Deadline,
        op: impl FnOnce(&mut se_core::commit::Cx<'_, se_store::SqliteSnapshot>) -> Result<T>
        + Send
        + 'static,
    ) -> PortFuture<'a, T> {
        Box::pin(self.store.read(admission, deadline, op))
    }
    fn commit_step<'a, O: Send + 'static, T: Send + 'static>(
        &'a self,
        admission: se_store::Admission,
        deadline: &'a Deadline,
        plan: impl FnOnce(
            &se_core::dispatch::Kernel,
            &mut se_core::commit::Cx<'_, se_store::SqliteSnapshot>,
        ) -> Result<se_core::commit::OpStep<O, T>>
        + Send
        + 'static,
        finish: impl FnOnce(
            &se_core::dispatch::Kernel,
            &mut se_core::commit::Cx<'_, se_store::SqliteSnapshot>,
            T,
            se_store::CommitReceipt,
        ) -> Result<O>
        + Send
        + 'static,
    ) -> PortFuture<'a, O> {
        Box::pin(super::mail::commit::step(
            &self.store,
            admission,
            deadline,
            plan,
            finish,
        ))
    }
    fn resolve_grapt_provider<'a>(&'a self, deadline: &'a Deadline) -> PortFuture<'a, PathBuf> {
        Box::pin(async move {
            let selected_file = self.configuration_file.clone();
            let configuration = self.live_configuration();
            self.store
                .pool
                .run_owned(deadline, move || {
                    super::launch_util::resolve_provider(
                        &configuration,
                        se_types::Provider::Grapt,
                        selected_file.as_deref(),
                        None,
                    )
                })
                .await
        })
    }
    fn saved_session_capability<'a>(
        &'a self,
        profile: PathBuf,
        policy_hash: Option<se_types::Sha256>,
        expected: crate::SessionIdentity,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, se_types::Secret> {
        Box::pin(async move {
            let authority = self.capability_admission.clone();
            self.store
                .pool
                .run_owned(deadline, move || {
                    authority.saved_session_capability(&profile, policy_hash, &expected)
                })
                .await
        })
    }
    fn is_job_unsettled(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> Result<bool> {
        Ok(self
            .find_job(project, agent)?
            .is_some_and(|job| !job.settled.load(std::sync::atomic::Ordering::Acquire)))
    }
    fn mark_job_mail_pending(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> Result<()> {
        if let Some(job) = self.find_job(project, agent)? {
            job.mail_pending
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }
    fn observe_client_stream(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> Result<se_types::Read<String>> {
        let Some(job) = self.find_job(project, agent)? else {
            return Ok(se_types::Read::Unknown {
                what: "This runtime has no retained original client stream binding.".into(),
            });
        };
        let Ok(work) = job.state.try_lock() else {
            return Ok(se_types::Read::Unknown {
                what: "The original client binding is busy; no stream observation was made.".into(),
            });
        };
        let Some(binding) = work
            .active()
            .and_then(|work| work.binding.as_ref())
            .and_then(|binding| binding.get::<crate::grapt_process::Binding>())
        else {
            return Ok(se_types::Read::Absent {
                checked:
                    "The original stream binding has been retired; no replacement pipe was opened."
                        .into(),
            });
        };
        let diagnostics = binding
            .diagnostics
            .lock()
            .map_err(|_| error("Grapt stream observation", "poisoned diagnostics"))?;
        if let Some(failure) = &diagnostics.failure {
            return Ok(se_types::Read::Unreadable {
                source: "original Grapt output".into(),
                reason: se_types::SeError::from(failure.clone()).to_string(),
                error: Some(Box::new(failure.clone())),
            });
        }
        if diagnostics.recovered {
            return Ok(se_types::Read::Absent {
                checked: "The former runtime's streams were lost; authenticated canonical reads continue and no old pipe was reopened.".into(),
            });
        }
        Ok(se_types::Read::Present {
            value: format!(
                "stdout {}; stderr {}; {} retained diagnostic bytes, {} omitted bytes. Stream state does not imply client or service liveness.",
                if diagnostics.output_closed {
                    "closed"
                } else {
                    "open"
                },
                if diagnostics.error_closed {
                    "closed"
                } else {
                    "open"
                },
                diagnostics.stderr.len(),
                diagnostics.omitted_stderr_bytes
            ),
        })
    }
    fn adopt_restart<'a>(
        &'a self,
        service: &'a mut Service,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, ()> {
        Box::pin(LaunchCoordinator::adopt_restart(self, service, deadline))
    }
    fn restore_restart_state<'a>(
        &'a self,
        service: &'a mut Service,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, ()> {
        Box::pin(LaunchCoordinator::restore_restart_state(
            self, service, deadline,
        ))
    }
    fn native_instance(
        &self,
        root: &se_proc::ProcessIdentity,
        argv: [u8; 32],
        boot: &se_types::BootId,
    ) -> Result<se_types::ProcessInstance> {
        super::native_record::instance(root, argv, boot)
    }

    fn allocate_facts() -> Result<se_core::dispatch::CallFacts> {
        crate::runtime::start::allocate_facts()
    }
}

impl owned::LifecycleMetadata {
    pub(super) fn client(&self) -> Client<'_> {
        Client {
            project: &self.project.id,
            agent: &self.agent.id,
            session: &self.session,
        }
    }
}

impl owned::Work {
    pub(super) fn notice_work(&self) -> se_grapt_service::NoticeWork<'_> {
        se_grapt_service::NoticeWork {
            client: self.meta.client(),
            prepared: self.grapt.as_ref(),
            admission: &self.cleanup_admission,
            in_flight: self.mail.flight.is_some(),
        }
    }

    pub(super) fn grapt_capture(&mut self) -> se_grapt_service::Capture<'_> {
        let retired = self.retirement.process_retired
            || self.custody.reconciled()
            || self.retirement.session_retired;
        se_grapt_service::Capture {
            client: self.meta.client(),
            prepared: self.grapt.as_ref(),
            recovery_owner: retired.then_some(&self.meta.owner),
            source: self.capture.source,
            last: &mut self.capture.last_event,
            lost: &mut self.capture.service_lost,
        }
    }

    fn nudge_grapt_completion(&self) {
        if let Some(binding) = self
            .binding
            .as_ref()
            .and_then(|binding| binding.get::<crate::grapt_process::Binding>())
        {
            // Canonical reads remain live even when the original pipe ended.
            binding.completion.nudge();
        }
    }
}

impl LaunchCoordinator {
    pub(super) fn grapt(&self) -> Coordinator<'_, Self> {
        Coordinator {
            host: self,
            services: &self.grapt_services,
            launch_shutdown: &self.preflight,
            native: &self.native,
            io: &self.io,
            grapt_harness: &self.grapt,
            owner: &self.owner,
            host_id: self.host,
            home: &self.options.home,
            epoch: &self.options.epoch,
            generation: self.store.generation,
            configuration: &self.options.configuration,
            http_port: self.options.http_port,
            maximum_sessions: self.options.maximum_sessions,
        }
    }

    pub fn grapt_recovery_required(home: &Path, deadline: &Deadline) -> Result<bool> {
        se_grapt_service::grapt_recovery_required::<Self>(home, deadline)
    }

    /// Retain the prepared service before registration can fail, and journal
    /// the input intent only once the harness owns the binding.
    pub(super) async fn register_grapt(
        &self,
        work: &mut owned::Work,
        session: &se_types::SessionId,
        request: &crate::HarnessRequest,
        images: &crate::harness::grapt_process::ImagePair,
        deadline: &Deadline,
    ) -> Result<()> {
        let prepared = self
            .grapt()
            .prepare_grapt(
                &work.cleanup_admission,
                &mut work.meta.model,
                request,
                images,
                deadline,
            )
            .await?;
        work.grapt = Some(prepared.clone());
        self.grapt.register(session, prepared, images)?;
        self.grapt()
            .grapt_input_intent(&request.identity, deadline)
            .await
    }

    pub(super) async fn restore_grapt_work(
        &self,
        work: &mut owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        let meta = &mut work.meta;
        let recovery = se_grapt_service::Recovery {
            client: Client {
                project: &meta.project.id,
                agent: &meta.agent.id,
                session: &meta.session,
            },
            activated: work.session.activated(),
            conversation: &mut meta.conversation,
            prepared: &mut work.grapt,
            binding: &mut work.binding,
            source: &mut work.capture.source,
            lost: &mut work.capture.service_lost,
        };
        self.grapt().restore_grapt_work(recovery, deadline).await
    }

    pub(super) async fn maintain_grapt_capability(
        &self,
        work: &owned::Work,
        deadline: &Deadline,
    ) -> Option<tokio::time::Instant> {
        if work.grapt.is_none()
            || !work.session.active()
            || !work.session.activated()
            || work.retirement.credentials_revoked
            || work.retirement.session_retired
            || work.custody.key.is_some()
        {
            return None;
        }
        self.grapt()
            .maintain_grapt_capability(
                work.meta.client(),
                || work.nudge_grapt_completion(),
                |failure| super::mail::diagnostic::report(work, failure),
                deadline,
            )
            .await
    }

    pub(super) async fn settle_grapt(
        &self,
        work: &mut owned::Work,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        let settled = work.retirement.session_retired && work.capture.flushed();
        self.grapt()
            .settle_grapt(
                work.meta.client(),
                work.grapt.as_ref(),
                &mut work.capture.service_lost,
                settled,
                witness,
                deadline,
            )
            .await
    }

    pub(super) async fn grapt_client_closed(
        &self,
        work: &owned::Work,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        let complete = work.capture.failure().is_none()
            && (work.capture.flushed() || !work.meta.capture || !work.session.activated());
        self.grapt()
            .grapt_client_closed(
                work.meta.client(),
                &work.meta.lifecycle,
                complete,
                witness,
                deadline,
            )
            .await
    }
}
