//! Reconnect only a natively adopted lifecycle's original private endpoint.
//! Resume subscribes to the existing thread; no turn/start or launch is replayed.
use super::*;
impl CodexHarness {
    pub async fn recover(
        &self,
        identity: &crate::SessionIdentity,
        conversation: &ProviderSessionId,
        transcript: Option<&crate::TranscriptPin>,
        attended: bool,
        cx: CallContext,
    ) -> Result<HarnessBinding> {
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (identity, conversation, transcript, attended, cx);
            Err(se_core::scope::unreadable(
                "Codex restart control",
                "the original stdio connection cannot be reopened on this platform; preserve the session and use its exact public stop/resume command",
            ))
        }
        #[cfg(any(unix, windows))]
        {
            let deadline = crate::Deadline::idle()?.stage(cx.timeout)?;
            let session = identity.session.clone();
            let record = self.directory(&session)?.join("codex-runtime.json");
            let socket = self
                .pool
                .run_owned(&deadline, move || Self::retained_socket(&record, &session))
                .await?;
            let login = se_core::scope::require_present(
                self.agent_login(&identity.session)?,
                "Codex login record",
                "Stop and resume this agent; its launch did not record a Codex login.",
            )?;
            let binding = self
                .connect(
                    ProviderTransport::console(),
                    Some(&socket),
                    attended,
                    Some(conversation.clone()),
                    &login,
                    &context(cx.generation, deadline.remaining()?),
                )
                .await?;
            let ready = async {
                resume_recovered_thread(
                    &binding,
                    identity,
                    conversation,
                    transcript,
                    &deadline,
                    &cx,
                )
                .await?;
                self.verify_endpoint_after_resume(identity, socket, &deadline)
                    .await
            }
            .await;
            if let Err(error) = ready {
                let _ = close(&binding, &cx).await;
                return Err(error);
            }
            binding.completion.nudge();
            Ok(HarnessBinding::new(binding))
        }
    }
    #[cfg(any(unix, windows))]
    async fn verify_endpoint_after_resume(
        &self,
        identity: &crate::SessionIdentity,
        socket: PathBuf,
        deadline: &crate::Deadline,
    ) -> Result<()> {
        let record = self
            .directory(&identity.session)?
            .join("codex-runtime.json");
        let session = identity.session.clone();
        self.pool
            .run_owned(deadline, move || {
                if Self::retained_socket(&record, &session)? != socket {
                    return Err(SeError::invalid(
                        "Codex restart endpoint",
                        "the original private address",
                    ));
                }
                Ok(())
            })
            .await?;
        deadline.remaining()?;
        Ok(())
    }
}
#[cfg(any(unix, windows))]
async fn resume_recovered_thread(
    binding: &Arc<Binding>,
    identity: &crate::SessionIdentity,
    conversation: &ProviderSessionId,
    transcript: Option<&crate::TranscriptPin>,
    deadline: &crate::Deadline,
    cx: &CallContext,
) -> Result<()> {
    binding
        .request(
            "initialize",
            input::initialize(),
            &context(cx.generation, deadline.remaining()?),
        )
        .await?;
    binding
        .notify(
            "initialized",
            json!({}),
            &context(cx.generation, deadline.remaining()?),
        )
        .await?;
    let params = json!({"threadId": conversation.as_str(), "approvalsReviewer": input::USER_APPROVALS_REVIEWER});
    let response = binding
        .request(
            "thread/resume",
            params,
            &context(cx.generation, deadline.remaining()?),
        )
        .await?;
    if response.get("thread").is_none_or(Value::is_null) {
        return Err(SeError::invalid(
            "Codex restart thread",
            "the original conversation is absent",
        )
        .with_recovery_reason(se_types::RecoveryPendingReason::ProviderGone));
    }
    if response.pointer("/thread/id").and_then(Value::as_str) != Some(conversation.as_str()) {
        return Err(SeError::invalid(
            "Codex restart thread",
            "the exact original conversation",
        ));
    }
    input::verify_recovered_approvals_reviewer(&response)?;
    if let Some(pin) = transcript {
        let rollout_err = |what| SeError::invalid("Codex restart rollout", what);
        let path = response
            .pointer("/thread/path")
            .and_then(Value::as_str)
            .ok_or_else(|| rollout_err("the provider-reported persistent path"))?;
        if pin.identity != *identity
            || pin.conversation != *conversation
            || pin.path.to_local()? != Path::new(path)
        {
            return Err(rollout_err(
                "the original protected path, conversation and session",
            ));
        }
        *binding.rollout.lock().map_err(|_| poisoned())? = Some(pin.path.clone());
    }
    // The response and queued notifications form a single ordered
    // handoff. Completion received during resume cannot leave a
    // phantom active turn or permit input to the wrong turn.
    binding
        .state
        .lock()
        .map_err(|_| poisoned())?
        .restore(&response)?;
    Ok(())
}
