//! Restore live services only after native recovery proved the original birth.
use super::*;
impl LaunchCoordinator {
    /// Whether the lifecycle monitor should continue after this attempt.
    pub(in crate::process) async fn recover_control(
        &self,
        work: &mut Work,
        job: &Job,
        deadline: &Deadline,
    ) -> bool {
        work.launch = owned::Launch::Recovered;
        let restore_window = std::time::Duration::from_millis(self.options.restore_deadline_ms);
        let recovered = match deadline.stage(restore_window) {
            Ok(bound) => self.restore_provider(work, &bound).await,
            Err(error) => Err(error),
        };
        if let Err(error) = recovered {
            if work.meta.provider == se_store::Provider::Grapt
                && self.restart_waiting(work, deadline).await
            {
                work.launch = owned::Launch::RecoverProvider;
                work.cleanup.failure = Some(error.body);
                return true;
            }
            let reason = format!(
                "{:?} agent {} ({}) session {}: provider control recovery failed: {error}. Preserve the original provider/session; inspect its protected rendezvous or use the exact public stop/resume command after proving native ownership. No replacement was launched or signalled.",
                work.meta.provider, work.meta.agent.name, work.meta.agent.id, work.meta.session
            );
            if let Ok(mut fault) = job.fault.lock() {
                *fault = Some(reason.clone());
            }
            diagnostic!("{reason}");
            let reason = process_commit::Reconciliation {
                detail: reason,
                recovery_reason: Some(error.recovery_reason().unwrap_or_else(
                    || match error.code() {
                        se_types::Code::ProviderCliNotFound => RecoveryPendingReason::ProviderGone,
                        _ => RecoveryPendingReason::Unknown,
                    },
                )),
            };
            work.cleanup.failure = Some(error.body);
            let diagnostic = match deadline.stage(std::time::Duration::from_secs(2)) {
                Ok(bound) => self.provider_recovery_failed(work, reason, &bound).await,
                Err(error) => Err(error),
            };
            if let Err(error) = diagnostic {
                diagnostic!("Provider recovery failure could not be retained: {error}");
                work.cleanup.failure = Some(error.body);
            }
            // The native exit watch is independent of provider control.
            // Check it immediately, then await its wake if the helper still
            // owes a result. Keep the control fault and never replay input.
            return work.initial_task_requester.is_some();
        }
        if let Ok(mut fault) = job.fault.lock() {
            *fault = None;
        }
        job.mail_pending
            .store(true, std::sync::atomic::Ordering::Release);
        true
    }
    pub(in crate::process) async fn provider_recovery_failed(
        &self,
        work: &Work,
        reason: process_commit::Reconciliation,
        deadline: &Deadline,
    ) -> Result<()> {
        let previous = self.head(work, deadline).await?;
        let identity = match &previous.current.body {
            EventBody::ProcessTransition { identity, .. } => *identity.clone(),
            _ => {
                return Err(error(
                    "provider recovery failure",
                    "native reconciliation is absent",
                ));
            }
        };
        self.mark_recovery_unproved(
            previous,
            identity,
            reason,
            work.cleanup_admission.clone(),
            deadline,
        )
        .await
    }
    pub(in crate::process) async fn restore_provider(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<()> {
        self.capture.wait_until_open(deadline).await?;
        let process = work.process.clone().ok_or_else(|| {
            error("provider recovery", "native owned process is absent")
                .with_recovery_reason(RecoveryPendingReason::OwnershipUnproved)
        })?;
        self.verify_provider_birth(
            process.clone(),
            deadline,
            "provider recovery birth",
            "the original native provider birth is no longer live; no connection was adopted",
        )
        .await?;
        self.verify_retained_session(work, deadline).await?;
        if work.meta.provider == se_store::Provider::Grapt {
            self.restore_grapt_work(work, deadline).await?;
        }
        if work.meta.capture {
            self.capture_progress(work, deadline).await?;
        }
        let identity = work.session_identity();
        if matches!(work.meta.conversation, Read::Absent { .. }) {
            return Err(error(
                "provider recovery conversation",
                "the original provider session is missing",
            )
            .with_recovery_reason(RecoveryPendingReason::ProviderGone));
        }
        let conversation = se_core::scope::require_present(
            work.meta.conversation.clone(),
            "provider recovery conversation",
            "Restore the original saved session before reconnecting.",
        )?;
        let harness = self.harness_for(work.meta.provider)?;
        let binding = harness
            .recover(
                crate::HarnessRecovery {
                    identity: &identity,
                    conversation: &conversation,
                    transcript: work.capture.transcript.as_ref(),
                    attended: work.meta.attended,
                    retained: work.binding.as_ref(),
                },
                super::super::launch_util::call(self.store.generation, deadline)?,
            )
            .await
            .map_err(|error| {
                if error.recovery_reason().is_none()
                    && error.code() == se_types::Code::DeadlineExceeded
                {
                    error.with_recovery_reason(RecoveryPendingReason::ProviderSilent)
                } else {
                    error
                }
            })?;
        let confirmed: Result<()> = async {
            self.verify_provider_birth(
                process,
                deadline,
                "provider recovered birth",
                "the original provider exited during reconnect; no replacement was adopted",
            )
            .await?;
            binding.arm(&work.wake.event)?;
            Ok(())
        }
        .await;
        if let Err(error) = confirmed {
            let cleanup = Deadline::idle()?.stage(std::time::Duration::from_secs(2))?;
            if let Err(failure) = self
                .harness_for(work.meta.provider)?
                .close_binding(
                    &binding,
                    super::super::launch_util::call(self.store.generation, &cleanup)?,
                )
                .await
            {
                return Err(error.with_cause(failure));
            }
            return Err(error);
        }
        // A new binding counts its requests from the start again, so no approval
        // of the old one may meet a key it hands out.
        self.approvals.prune_session(
            &work.meta.project.id,
            &work.meta.agent.id,
            &work.meta.session,
            crate::events::live::ApprovalOutcome::Cancelled,
        );
        work.binding = Some(binding);
        #[cfg(feature = "remote")]
        self.attach_remote_live(work);
        self.capture_progress(work, deadline).await?;
        Ok(())
    }
    async fn verify_provider_birth(
        &self,
        process: Arc<se_proc::OwnedProcess>,
        deadline: &Deadline,
        subject: &'static str,
        exited: &'static str,
    ) -> Result<()> {
        let native = self.native.clone();
        let observed = self
            .store
            .pool
            .run_owned(deadline, move || {
                native.observe(&process).map_err(|e| {
                    error(subject, e).with_recovery_reason(RecoveryPendingReason::OwnershipUnproved)
                })
            })
            .await?;
        match observed.root {
            se_proc::ProcessObservation::Live(_) => Ok(()),
            se_proc::ProcessObservation::Exited { .. } => Err(error("provider recovery", exited)
                .with_recovery_reason(RecoveryPendingReason::ProviderGone)),
        }
    }

    async fn verify_retained_session(&self, work: &Work, deadline: &Deadline) -> Result<()> {
        let expected = work.cleanup.pin_hash.ok_or_else(|| {
            error(
                "provider recovery session",
                "the protected cleanup/session record is unavailable",
            )
        })?;
        let home = self.options.home.clone();
        let meta = work.meta.clone();
        let reader = self.store.reader.clone();
        let restarted = if work.meta.provider == se_store::Provider::Grapt {
            self.restart_session_hash(work, deadline).await?
        } else {
            None
        };
        self.store
            .pool
            .run_owned(deadline, move || {
                use sha2::{Digest, Sha256};
                let actual = if let Some(hash) = restarted {
                    hash
                } else {
                    let files = se_proc::NativeStateFiles::open(&home)
                        .map_err(|e| error("provider recovery session", e))?;
                    let pin = se_proc::read_session_pin(&files, meta.session.as_str())
                        .map_err(|e| error("provider recovery session", e))?;
                    Sha256::digest(pin.expose()).into()
                };
                if restarted.is_none() && actual != expected {
                    return Err(error(
                        "provider recovery session",
                        "protected pin differs from the original committed session",
                    ));
                }
                let phase = reader.read_phase().map_err(store_error)?;
                crate::runtime::executor::with_phase(phase, |phase| {
                    let credential = se_core::scope::require_present(
                        phase.credential(actual).map_err(store_error)?,
                        "provider recovery credential",
                        "Restore the original active session credential.",
                    )?;
                    if credential.session != meta.session
                        || credential.agent != meta.agent.id
                        || credential.project != meta.project.id
                        || credential.purpose != "session"
                        || credential.state != se_store::CredentialState::Active
                        || credential.expires_at_us <= crate::runtime::start::now_unix_micros()?
                    {
                        return Err(error(
                            "provider recovery credential",
                            "the original session credential is not current and active",
                        ));
                    }
                    Ok(())
                })
            })
            .await
    }
}
