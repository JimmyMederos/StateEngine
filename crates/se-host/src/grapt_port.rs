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
    Coordinator, GraptWork, HostPort, PendingRestart, PortFuture, Service, ServiceSlot,
    lock_service,
};
pub(in crate::process) use se_grapt_service::{Prepared, RestartControl, Services, custody, mail};
use se_types::Result;
use std::path::{Path, PathBuf};

impl HostPort for LaunchCoordinator {
    fn services(&self) -> &Services {
        &self.grapt_services
    }
    fn native(&self) -> &Arc<NativeProcessRuntime> {
        &self.native
    }
    fn io(&self) -> &Arc<dyn ProviderIoPlatform> {
        &self.io
    }
    fn grapt_harness(&self) -> &Arc<crate::harness::grapt_process::GraptHarness> {
        &self.grapt
    }
    fn owner(&self) -> &se_proc::ProcessIdentity {
        &self.owner
    }
    fn host_id(&self) -> se_proc::HostInstanceId {
        self.host
    }
    fn home(&self) -> &Path {
        &self.options.home
    }
    fn epoch(&self) -> &se_types::HostEpoch {
        &self.options.epoch
    }
    fn generation(&self) -> se_types::Generation {
        self.store.generation
    }
    fn configuration(&self) -> &se_config::config_policy::ConfigFile {
        &self.options.configuration
    }
    fn configuration_file(&self) -> Option<&Path> {
        self.configuration_file.as_deref()
    }
    fn http_port(&self) -> u16 {
        self.options.http_port
    }
    fn maximum_sessions(&self) -> u32 {
        self.options.maximum_sessions
    }
    fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.store.pool.handle()
    }
    fn run_blocking<'a, T: Send + 'static>(
        &'a self,
        deadline: &'a Deadline,
        op: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> PortFuture<'a, T> {
        Box::pin(async move { self.store.pool.run_owned(deadline, op).await })
    }
    fn store_read<'a, T: Send + 'static>(
        &'a self,
        admission: se_store::Admission,
        deadline: &'a Deadline,
        op: impl FnOnce(&mut se_core::commit::Cx<'_, se_store::SqliteSnapshot>) -> Result<T>
        + Send
        + 'static,
    ) -> PortFuture<'a, T> {
        Box::pin(async move { self.store.read(admission, deadline, op).await })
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
        Box::pin(async move {
            super::mail::commit::step(&self.store, admission, deadline, plan, finish).await
        })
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
        Box::pin(async move { LaunchCoordinator::adopt_restart(self, service, deadline).await })
    }
    fn restore_restart_state<'a>(
        &'a self,
        service: &'a mut Service,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, ()> {
        Box::pin(
            async move { LaunchCoordinator::restore_restart_state(self, service, deadline).await },
        )
    }
    fn verify_captured_end<'a>(
        &'a self,
        admission: se_store::Admission,
        source: se_store::RecordId,
        end: u64,
        deadline: &'a Deadline,
    ) -> PortFuture<'a, ()> {
        Box::pin(async move {
            LaunchCoordinator::verify_captured_end(self, admission, source, end, deadline).await
        })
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

impl GraptWork for owned::Work {
    fn project_id(&self) -> &se_types::ProjectId {
        &self.meta.project.id
    }
    fn agent_id(&self) -> &se_types::AgentId {
        &self.meta.agent.id
    }
    fn owner(&self) -> &se_types::HumanId {
        &self.meta.owner
    }
    fn session(&self) -> &se_types::SessionId {
        &self.meta.session
    }
    fn lifecycle(&self) -> &se_types::LifecycleId {
        &self.meta.lifecycle
    }
    fn provider(&self) -> se_store::Provider {
        self.meta.provider
    }
    fn capture_enabled(&self) -> bool {
        self.meta.capture
    }
    fn conversation(&self) -> &se_types::Read<se_types::ProviderSessionId> {
        &self.meta.conversation
    }
    fn set_conversation(&mut self, conversation: se_types::Read<se_types::ProviderSessionId>) {
        self.meta.conversation = conversation;
    }
    fn cleanup_admission(&self) -> &se_store::Admission {
        &self.cleanup_admission
    }
    fn grapt(&self) -> Option<&Prepared> {
        self.grapt.as_ref()
    }
    fn grapt_mut(&mut self) -> &mut Option<Prepared> {
        &mut self.grapt
    }
    fn binding_mut(&mut self) -> &mut Option<crate::HarnessBinding> {
        &mut self.binding
    }
    fn grapt_service_lost(&self) -> bool {
        self.capture.service_lost
    }
    fn set_grapt_service_lost(&mut self, lost: bool) {
        self.capture.service_lost = lost;
    }
    fn capture_source(&self) -> Option<se_store::RecordId> {
        self.capture.source
    }
    fn set_capture_source(&mut self, source: Option<se_store::RecordId>) {
        self.capture.source = source;
    }
    fn set_last_capture(&mut self, event: Option<se_types::EventId>) {
        self.capture.last_event = event;
    }
    fn capture_failure(&self) -> Option<&se_types::ErrorBody> {
        self.capture.failure()
    }
    fn set_capture_failure(&mut self, failure: Option<se_types::ErrorBody>) {
        match failure {
            Some(error) => self.capture.set_failure(error, false),
            None => self.capture.clear_failure(),
        }
    }
    fn capture_flushed(&self) -> bool {
        self.capture.flushed()
    }
    fn set_capture_flushed(&mut self, flushed: bool) {
        self.capture.set_flushed(flushed);
    }
    fn set_model(&mut self, model: Option<String>) {
        self.meta.model = model;
    }
    fn process_retired(&self) -> bool {
        self.retirement.process_retired
    }
    fn native_already_reconciled(&self) -> bool {
        self.custody.reconciled()
    }
    fn session_retired(&self) -> bool {
        self.retirement.session_retired
    }
    fn credentials_revoked(&self) -> bool {
        self.retirement.credentials_revoked
    }
    fn active(&self) -> bool {
        self.session.active()
    }
    fn activated(&self) -> bool {
        self.session.activated()
    }
    fn stop_key(&self) -> Option<&se_types::IdempotencyKey> {
        self.custody.key.as_ref()
    }
    fn mail_in_flight(&self) -> bool {
        self.mail.flight.is_some()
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
    fn report_mail_diagnostic(&self, failure: &se_types::SeError) {
        crate::process::mail::diagnostic::report(self, failure);
    }
}

impl LaunchCoordinator {
    /// Direct down/uninstall must recover auxiliary custody even if no client
    /// process remains in the ordinary session inventory.
    pub fn grapt_recovery_required(home: &Path, deadline: &Deadline) -> Result<bool> {
        se_grapt_service::grapt_recovery_required::<LaunchCoordinator>(home, deadline)
    }
    pub(in crate::process) async fn grapt_input_intent(
        &self,
        identity: &crate::SessionIdentity,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .grapt_input_intent(identity, deadline)
            .await
    }
    pub(in crate::process) async fn preflight_grapt(
        &self,
        plan: &se_core::ops::agent_launch::LaunchPlan,
        deadline: &Deadline,
    ) -> Result<crate::harness::grapt_process::ImagePair> {
        Coordinator(self).preflight_grapt(plan, deadline).await
    }
    pub(in crate::process) async fn prepare_grapt(
        &self,
        work: &mut owned::Work,
        request: &crate::HarnessRequest,
        images: &crate::harness::grapt_process::ImagePair,
        deadline: &Deadline,
    ) -> Result<Prepared> {
        Coordinator(self)
            .prepare_grapt(work, request, images, deadline)
            .await
    }
    pub(in crate::process) async fn recover_grapt_services(
        &self,
        deadline: &Deadline,
    ) -> Result<Vec<String>> {
        Coordinator(self).recover_grapt_services(deadline).await
    }
    pub(in crate::process) async fn restore_grapt_work(
        &self,
        work: &mut owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self).restore_grapt_work(work, deadline).await
    }
    pub(in crate::process) async fn capture_grapt(
        &self,
        work: &mut owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self).capture_grapt(work, deadline).await
    }
    pub(in crate::process) async fn deny_grapt_approvals(
        &self,
        work: &owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self).deny_grapt_approvals(work, deadline).await
    }
    pub(in crate::process) async fn settle_grapt(
        &self,
        work: &mut owned::Work,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .settle_grapt(work, witness, deadline)
            .await
    }
    pub(in crate::process) async fn shutdown_grapt(
        &self,
        deadline: &Deadline,
    ) -> Result<Vec<String>> {
        Coordinator(self).shutdown_grapt(deadline).await
    }
    pub(in crate::process) async fn grapt_client_closed(
        &self,
        work: &mut owned::Work,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .grapt_client_closed(work, witness, deadline)
            .await
    }
    #[cfg(all(test, feature = "listener", any(target_os = "linux", windows)))]
    pub(in crate::process) async fn start_grapt_auxiliary(
        &self,
        service: &mut Service,
        launch: AuxiliaryLaunch,
        deadline: &Deadline,
    ) -> Result<se_proc::ProcessRecord> {
        Coordinator(self)
            .start_grapt_auxiliary(service, launch, deadline)
            .await
    }
    pub(in crate::process) async fn require_grapt_capability_settled(
        &self,
        work: &owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .require_grapt_capability_settled(work, deadline)
            .await
    }
    pub(in crate::process) async fn maintain_grapt_capability(
        &self,
        work: &owned::Work,
        deadline: &Deadline,
    ) -> Option<tokio::time::Instant> {
        Coordinator(self)
            .maintain_grapt_capability(work, deadline)
            .await
    }
    pub(in crate::process) async fn reconcile_recovered_grapt_notice(
        &self,
        work: &owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .reconcile_recovered_grapt_notice(work, deadline)
            .await
    }
    pub(in crate::process) async fn offer_grapt_notice(
        &self,
        work: &owned::Work,
        reservation: &se_core::ops::mail::Reservation,
        deadline: &Deadline,
    ) -> Result<String> {
        Coordinator(self)
            .offer_grapt_notice(work, reservation, deadline)
            .await
    }
    pub(in crate::process) async fn reconcile_grapt_notice(
        &self,
        work: &owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .reconcile_grapt_notice(work, deadline)
            .await
    }
    pub(in crate::process) async fn retire_grapt_notice(
        &self,
        work: &owned::Work,
        notice: &se_types::NoticeId,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .retire_grapt_notice(work, notice, deadline)
            .await
    }
    pub(in crate::process) async fn retire_settled_grapt_notice(
        &self,
        work: &owned::Work,
        notice: &se_types::NoticeId,
        deadline: &Deadline,
    ) -> Result<()> {
        Coordinator(self)
            .retire_settled_grapt_notice(work, notice, deadline)
            .await
    }
    pub(in crate::process) async fn observe_grapt_output(
        &self,
        output: se_core::ops::AnyOutput,
        deadline: &Deadline,
    ) -> Result<se_core::ops::AnyOutput> {
        Coordinator(self)
            .observe_grapt_output(output, deadline)
            .await
    }
}
