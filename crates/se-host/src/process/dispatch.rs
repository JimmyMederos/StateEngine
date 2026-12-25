//! The shared host executor dispatches only typed, already admitted plans.
use super::*;
use crate::{CustodyExecutor, HostFuture, client::lease::Deadline};
use se_core::{ops::AnyOutput, ports::CustodyPlan};
use se_store::Admission;
impl CustodyExecutor for Arc<LaunchCoordinator> {
    fn rebind_replied<'a>(
        &'a self,
        reply: &'a crate::client::rebind::RebindReply,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move { self.rebind_reply_sent(reply, deadline).await })
    }
    fn rebind<'a>(
        &'a self,
        peer: &'a crate::PeerProof,
        project: &'a se_types::ProjectId,
        agent: &'a se_types::AgentId,
        control_endpoint: &'a str,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, crate::client::rebind::RebindReply> {
        Box::pin(async move {
            self.rebind_service(peer, project, agent, control_endpoint, deadline)
                .await
        })
    }

    fn live_work(&self, close: bool) -> se_types::Result<Vec<crate::runtime::LiveWork>> {
        LaunchCoordinator::live_work(self, close)
    }

    fn schedule_ephemeral_expiry(&self, ttl: std::time::Duration) {
        self.arm_ephemeral_ttl(ttl);
    }

    fn external_seat_revoked<'a>(
        &'a self,
        project: &'a se_types::ProjectId,
        agent: &'a se_types::AgentId,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, ()> {
        Box::pin(self.stop_external_helpers(project, agent, deadline))
    }

    fn prepares_status(&self) -> bool {
        true
    }
    fn reload_configuration(
        &self,
        configuration: se_config::config_policy::ConfigFile,
    ) -> se_types::Result<()> {
        let codex = self.codex.update_configuration(configuration.clone());
        let acp = self.acp.update_configuration(configuration);
        codex?;
        acp
    }
    fn notify_capture(&self, session: &crate::SessionIdentity) -> se_types::Result<()> {
        use std::sync::atomic::Ordering;
        let jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("capture wake registry", "launch registry is poisoned"))?;
        for job in jobs.values() {
            if !job.settled.load(Ordering::Acquire)
                && job.session == session.session
                && job.target == (session.project.clone(), session.agent.clone())
            {
                job.capture_pending.store(true, Ordering::Release);
                job.wake.event.notify_one();
            }
        }
        Ok(())
    }
    fn observe_native_output(
        &self,
        output: &mut AnyOutput,
        admission: &Admission,
        deadline: &Deadline,
    ) -> se_types::Result<()> {
        if matches!(output, AnyOutput::ProjectStatus(_)) {
            let request = match &mut *output {
                AnyOutput::ProjectStatus(status) => status.value.repository_request.take(),
                _ => None,
            };
            if let Some(input) = &request {
                self.observe_repository(output, input.fresh, input.watch_only, deadline)?;
            }
            self.observe_status(output, admission, deadline)?;
            if let Some(input) = request.filter(|input| input.is_all()) {
                self.observe_projects(output, input, admission, deadline)?;
            }
        }
        Ok(())
    }
    fn observe_peers<'a>(
        &'a self,
        mut output: AnyOutput,
        admission: &'a Admission,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, AnyOutput> {
        Box::pin(async move {
            if matches!(output, AnyOutput::ProjectStatus(_))
                && let Some((owner, caller)) = self.peer_request(admission)
            {
                let peers = self.peer_summaries(owner, &caller, deadline).await;
                if let AnyOutput::ProjectStatus(status) = &mut output {
                    status.value.peers = Some(peers);
                }
            }
            Ok(output)
        })
    }
    fn observe_output<'a>(
        &'a self,
        output: AnyOutput,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, AnyOutput> {
        Box::pin(async move {
            let output = self.observe_grapt_output(output, deadline).await?;
            let output = self.observe_acp_output(output)?;
            let output = self.observe_approvals_output(output)?;
            self.observe_provider_output(output)
        })
    }
    fn active_session_profile(
        &self,
        project: &se_types::ProjectId,
        agent: &se_types::AgentId,
    ) -> se_types::Result<crate::ActiveSessionProfile> {
        self.live_session_profile(project, agent)
    }
    fn list_approvals(
        &self,
        project: Option<&se_types::ProjectId>,
        chief_home: Option<&se_types::ProjectId>,
    ) -> se_types::Result<Vec<se_core::ops::PendingApprovalView>> {
        self.list_pending_approvals(project, chief_home)
    }
    fn decide_approval<'a>(
        &'a self,
        decision: crate::OwnerDecision<'a>,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, se_core::ops::PendingApprovalView> {
        Box::pin(async move { self.resolve_pending_approval(&decision, deadline).await })
    }

    #[cfg(feature = "remote")]
    fn refresh_remote<'a>(&'a self, deadline: &'a Deadline) -> HostFuture<'a, ()> {
        Box::pin(async move { self.refresh_remote_sources(deadline).await })
    }

    #[cfg(feature = "remote")]
    fn launch_remote<'a>(
        &'a self,
        plan: se_core::ops::agent_launch::LaunchPlan,
        admission: Admission,
        permit: crate::remote::auth::AdmissionPermit,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, se_core::ops::LaunchReply> {
        Box::pin(async move {
            self.launch_remote_admitted(plan, admission, permit, deadline)
                .await
        })
    }

    #[cfg(feature = "remote")]
    fn stop_remote<'a>(
        &'a self,
        plan: se_core::ops::stop_plan::StopPlan,
        admission: Admission,
        permit: crate::remote::auth::AdmissionPermit,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, se_core::ops::StopResult> {
        Box::pin(async move {
            self.stop_fenced(plan, admission, Some(Arc::new(permit)), deadline)
                .await
        })
    }

    #[cfg(feature = "remote")]
    fn delegate_remote<'a>(
        &'a self,
        plan: se_core::ops::delegate::DelegateStartPlan,
        admission: Admission,
        permit: crate::remote::auth::AdmissionPermit,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, se_core::ops::LaunchReply> {
        Box::pin(async move {
            self.delegate_remote_admitted(plan, admission, permit, deadline)
                .await
        })
    }

    fn catch_up<'a>(&'a self, deadline: &'a Deadline) -> HostFuture<'a, ()> {
        Box::pin(async move { self.catch_up_live(deadline).await })
    }
    fn notify_mail(&self, recipients: &[crate::runtime::MailRecipient]) -> se_types::Result<()> {
        use std::sync::atomic::Ordering;
        let jobs = self
            .jobs
            .0
            .lock()
            .map_err(|_| error("mail wake registry", "launch registry is poisoned"))?;
        for job in jobs.values() {
            if !job.settled.load(Ordering::Acquire)
                && recipients
                    .iter()
                    .any(|who| job.target == (who.project.clone(), who.agent.clone()))
            {
                job.mail_pending.store(true, Ordering::Release);
                job.wake.event.notify_one();
            }
        }
        Ok(())
    }

    fn notify_chief<'a>(
        &'a self,
        chief: &'a se_store::ChiefRef,
        project: &'a se_types::ProjectId,
        message: &'a se_types::MessageId,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, ()> {
        Box::pin(async move { self.wake_chief(chief, project, message, deadline).await })
    }

    fn import_profiles(&self) -> se_types::Result<Vec<se_store::Profile>> {
        use se_config::config_policy::{EffectiveSandbox, Provider};
        let configuration = self.live_configuration();
        let providers = match configuration.launch.provider {
            Provider::Claude => [Provider::Claude, Provider::Codex, Provider::Grapt],
            Provider::Codex => [Provider::Codex, Provider::Claude, Provider::Grapt],
            Provider::Grapt => [Provider::Grapt, Provider::Claude, Provider::Codex],
            Provider::Acp => [Provider::Claude, Provider::Codex, Provider::Grapt],
        };
        providers
            .map(|provider| {
                (
                    provider,
                    match provider {
                        Provider::Claude => se_store::Provider::Claude,
                        Provider::Codex => se_store::Provider::Codex,
                        Provider::Grapt => se_store::Provider::Grapt,
                        Provider::Acp => se_store::Provider::Acp,
                    },
                )
            })
            .into_iter()
            .map(|(provider, stored)| {
                let profile = configuration.resolve_profile("default", provider, false)?;
                let permission = match profile.sandbox {
                    EffectiveSandbox::ReadOnly => se_store::PermissionProfile::ReadOnly,
                    EffectiveSandbox::WorkspaceWrite => se_store::PermissionProfile::WorkspaceWrite,
                    EffectiveSandbox::Bypass => {
                        return Err(se_core::scope::unreadable(
                            "import default profile",
                            "a default profile cannot activate bypass",
                        ));
                    }
                };
                Ok(se_store::Profile {
                    provider_settings: Default::default(),
                    provider: stored,
                    model: None,
                    permission,
                    harness: None,
                    named_profile: "default".into(),
                    effort: None,
                    external: false,
                })
            })
            .collect()
    }
    fn begin_shutdown<'a>(&'a self, deadline: &'a Deadline) -> HostFuture<'a, ()> {
        Box::pin(async move { self.stop_startups(deadline).await })
    }
    fn shutdown<'a>(&'a self, deadline: &'a Deadline) -> HostFuture<'a, crate::CustodyShutdown> {
        Box::pin(async move {
            let report = LaunchCoordinator::shutdown(self, deadline).await?;
            Ok(crate::CustodyShutdown {
                complete: report.complete,
                pending: report.pending,
            })
        })
    }
    fn execute<'a>(
        &'a self,
        plan: CustodyPlan,
        admission: Admission,
        deadline: &'a Deadline,
    ) -> HostFuture<'a, AnyOutput> {
        Box::pin(async move {
            match plan {
                CustodyPlan::ObserveStatus(input) => {
                    let output = self.status(input, admission, deadline).await?;
                    crate::CustodyExecutor::observe_output(self, output, deadline).await
                }
                CustodyPlan::Launch(plan) => self
                    .launch(*plan, admission, deadline)
                    .await
                    .map(AnyOutput::from),
                CustodyPlan::Stop(plan) => self
                    .stop(*plan, admission, deadline)
                    .await
                    .map(AnyOutput::from),
                CustodyPlan::AgentWake(plan) => self
                    .agent_wake(plan, admission, deadline)
                    .await
                    .map(AnyOutput::from),
                CustodyPlan::DelegateStart(plan) => self
                    .delegate_start(*plan, admission, deadline)
                    .await
                    .map(AnyOutput::from),
                CustodyPlan::DelegateCancel(plan) => self
                    .delegate_cancel(plan, admission, deadline)
                    .await
                    .map(AnyOutput::from),
                CustodyPlan::Remove(plan) => self
                    .remove(*plan, admission, deadline)
                    .await
                    .map(AnyOutput::from),
                _ => Err(se_core::scope::unreadable(
                    "native process operation",
                    "this plan belongs to the owner runtime, installer or trusted hook adapter",
                )),
            }
        })
    }
}

impl LaunchCoordinator {
    pub(super) async fn sync_approvals(
        &self,
        state: &owned::Work,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some(binding) = &state.binding else {
            return Ok(());
        };
        let current = binding.pending_approvals()?;
        let scope = crate::approvals::BindingScope {
            project_id: &state.meta.project.id,
            agent_id: &state.meta.agent.id,
            agent_name: &state.meta.agent.name,
            session_id: &state.meta.session,
            provider: se_types::Provider::from(state.meta.provider),
        };
        let unnotified = self.approvals.sync_binding(&scope, &current)?;
        for view in unnotified {
            let admission = self.owner_project_admission(&state.meta.project.id);
            let owner = state.meta.owner.clone();
            let provider = state.meta.provider;
            let approval_id = view.approval_id.clone();
            let input = se_core::ops::delegate::ApprovalNoticeInput {
                approval_id: view.approval_id,
                agent: se_types::Named {
                    id: view.agent_id,
                    name: view.agent_name,
                },
                owner,
                provider,
                tool: view.tool,
                summary: view.summary,
                summary_complete: view.summary_complete,
                home: self.options.home.clone(),
            };
            let stage = deadline.stage(std::time::Duration::from_secs(5))?;
            self.store
                .commit(admission, &stage, None, move |kernel, cx| {
                    se_core::ops::delegate::approval_notice_batch(kernel, input, cx)
                })
                .await?;
            self.approvals.mark_notified(&approval_id);
        }
        Ok(())
    }

    pub(super) fn observe_approvals_output(&self, mut output: AnyOutput) -> Result<AnyOutput> {
        match &mut output {
            AnyOutput::AgentShow(value) => {
                if let se_types::Read::Present { value } = &mut value.value.agent {
                    value.pending_approvals = self
                        .approvals
                        .for_agent(&value.id, value.session.session_id.as_ref())?;
                }
            }
            AnyOutput::AgentList(value) => {
                value.value.page = self.attach_approvals_page(&value.value.page)?;
            }
            AnyOutput::ProjectStatus(value) => {
                if let Some(page) = &value.value.agents {
                    value.value.agents = Some(self.attach_approvals_page(page)?);
                }
            }
            _ => {}
        }
        Ok(output)
    }

    fn attach_approvals_page(
        &self,
        page: &se_types::Page<se_core::ops::AgentRow>,
    ) -> Result<se_types::Page<se_core::ops::AgentRow>> {
        let mut rows = page.items().to_vec();
        for row in &mut rows {
            row.pending_approvals = self
                .approvals
                .for_agent(&row.id, row.session.session_id.as_ref())?;
        }
        let fields = page
            .window()
            .fields()
            .cloned()
            .ok_or_else(|| error("approval status page", "page accounting unavailable"))?;
        se_types::Page::fit(rows, fields, page.next().cloned(), |row| {
            row.resume_after.clone()
        })
    }

    pub(super) fn list_pending_approvals(
        &self,
        project: Option<&se_types::ProjectId>,
        chief_home: Option<&se_types::ProjectId>,
    ) -> Result<Vec<se_core::ops::PendingApprovalView>> {
        self.approvals.list(project, chief_home)
    }

    pub(super) async fn resolve_pending_approval(
        &self,
        answer: &crate::OwnerDecision<'_>,
        deadline: &Deadline,
    ) -> Result<se_core::ops::PendingApprovalView> {
        use crate::events::live::ApprovalOutcome;
        use std::sync::atomic::Ordering;
        struct InFlightGuard<'a> {
            registry: &'a crate::approvals::ApprovalRegistry,
            id: String,
            committed: bool,
        }
        impl InFlightGuard<'_> {
            fn commit(mut self, outcome: ApprovalOutcome) {
                self.committed = true;
                self.registry.finish_decision(&self.id, outcome);
            }
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if !self.committed {
                    self.registry.cancel_decision(&self.id);
                }
            }
        }
        let chosen = self.approvals.begin_decision(answer)?;
        let guard = InFlightGuard {
            registry: &self.approvals,
            id: chosen.approval_id.clone(),
            committed: false,
        };
        let job = {
            let jobs = self
                .jobs
                .0
                .lock()
                .map_err(|_| error("approval dispatch", "launch registry is poisoned"))?;
            jobs.values()
                .find(|job| {
                    !job.settled.load(Ordering::Acquire)
                        && job.session == chosen.session_id
                        && job.target == (chosen.project_id.clone(), chosen.agent_id.clone())
                })
                .cloned()
        };
        let Some(job) = job else {
            guard.commit(ApprovalOutcome::SessionEnded);
            return Err(se_types::SeError::invalid(
                "approval session",
                "a still-running session for this approval; the agent has already exited",
            ));
        };
        let binding = {
            let state = crate::runtime::pool::within(deadline, job.state.lock()).await?;
            state.binding.clone()
        };
        let Some(binding) = binding else {
            guard.commit(ApprovalOutcome::SessionEnded);
            return Err(se_types::SeError::invalid(
                "approval binding",
                "an active provider binding for this session",
            ));
        };
        // A binding never reuses a request key, so a request found here is the one
        // answered below or, if it settles in between, none is.
        if !chosen.still_held(&binding.pending_approvals()?) {
            guard.commit(ApprovalOutcome::Cancelled);
            job.wake.event.notify_one();
            return Err(se_types::SeError::invalid(
                "approval",
                "the exact request this approval showed; the harness withdrew or replaced it, and nothing was answered. Run `se approve` to see what waits now",
            ));
        }
        let decision = if answer.approve {
            crate::harness::binding::ApprovalDecision::Approve
        } else {
            crate::harness::binding::ApprovalDecision::Deny
        };
        let stage = deadline.stage(std::time::Duration::from_secs(15))?;
        let cx = crate::CallContext::new(self.capability_admission.generation, stage.remaining()?);
        let result = binding
            .resolve_approval(
                &chosen.parked.harness_request_id,
                crate::harness::binding::ApprovalAnswer {
                    decision,
                    option_id: answer.option_id,
                    reason: answer.reason,
                },
                cx,
            )
            .await;
        let still_pending = result.is_err()
            && binding
                .pending_approvals()
                .is_ok_and(|items| chosen.still_held(&items));
        if !still_pending {
            guard.commit(match (&result, answer.approve) {
                (Ok(_), true) => ApprovalOutcome::Approved,
                (Ok(_), false) => ApprovalOutcome::Denied,
                // The request is gone and nothing confirms it was answered.
                (Err(_), _) => ApprovalOutcome::Cancelled,
            });
        }
        job.wake.event.notify_one();
        result?;
        Ok(chosen.view)
    }
}
