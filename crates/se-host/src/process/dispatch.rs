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

    fn schedule_ephemeral_expiry(&self, ttl: std::time::Duration) {
        self.arm_ephemeral_ttl(ttl);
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
            if let AnyOutput::ProjectStatus(status) = &mut *output
                && let Some(input) = status.value.repository_request.take()
            {
                self.observe_repository(output, input.fresh, input.watch_only, deadline)?;
            }
            self.observe_status(output, admission, deadline)?;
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
            self.observe_provider_output(
                self.observe_acp_output(self.observe_grapt_output(output, deadline).await?)?,
            )
        })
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
                    self.observe_provider_output(self.observe_grapt_output(output, deadline).await?)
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
