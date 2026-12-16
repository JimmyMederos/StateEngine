//! The supervisor uses the host's one pinned transcript consumer. No stdout
//! bytes become turns, and no failed capture is reported as flushed.
use super::{owned::Work, *};
use crate::client::lease::Deadline;
use se_types::{Read, Result};
mod recovery;
impl LaunchCoordinator {
    pub(super) fn session_admission(&self, work: &Work) -> se_store::Admission {
        se_store::Admission {
            scope: se_store::Scope::Project(work.meta.project.id.clone()),
            actor: se_store::Actor::Agent(work.meta.agent.id.clone()),
            session: Some(work.meta.session.clone()),
            generation: self.store.generation.get(),
        }
    }
    /// A complete canonical read must cover the durable capture cursor.
    pub(super) async fn verify_captured_end(
        &self,
        admission: se_store::Admission,
        source: se_store::RecordId,
        end: u64,
        deadline: &Deadline,
    ) -> Result<()> {
        use se_store::{EventBody, Snapshot};
        self.store
            .read(admission, deadline, move |cx| {
                let source = se_core::scope::require_present(
                    cx.read.capture_source(source).map_err(store_error)?,
                    "captured prefix",
                    "Preserve the original source and cursor.",
                )?;
                let saved = match &source.current.body {
                    EventBody::CaptureSource { .. } => 0,
                    EventBody::CaptureProgress { new_offset, .. } => *new_offset,
                    _ => return Err(error("captured prefix", "cursor unavailable")),
                };
                if saved != end {
                    return Err(error(
                        "captured prefix",
                        "canonical history ended before covering the saved cursor",
                    ));
                }
                Ok(())
            })
            .await
    }
    pub(super) async fn flush_capture(&self, work: &mut Work, deadline: &Deadline) -> Result<()> {
        // A closed protocol stream cannot be reopened as a vendor transcript.
        // Keep its durable incomplete outcome rather than replacing it on retry.
        if work.meta.provider == se_store::Provider::Acp
            && (work.custody.released || work.binding.is_none())
            && let Some(failure) = work.capture.failure.clone()
        {
            if let Ok(source_id) = se_core::ops::process_commit::session_credential_id(
                &work.meta.session,
                "capture-source",
            ) {
                let session = work.meta.session.clone();
                work.capture.acp_crash_resumable = self
                    .store
                    .read(work.cleanup_admission.clone(), deadline, move |cx| {
                        super::resume_source::replay::acp_crash_source_settled(
                            cx.read, source_id, &session,
                        )
                    })
                    .await
                    .unwrap_or(false);
            }
            return Err(failure.into());
        }
        if work.capture.flushed || !work.meta.capture || !work.session.activated {
            return self.retire_capture(work, deadline).await;
        }
        self.capture_progress(work, deadline).await?;
        let admission = self.session_admission(work);
        if let Err(error) = self
            .commit_capture_verified(work, admission, deadline, None)
            .await
        {
            self.report_capture_failure(work, &error).await?;
            work.capture.failure = Some(error.body.clone());
            return Err(error);
        }
        work.capture.flushed = true;
        self.retire_capture(work, deadline).await
    }
    pub(super) async fn retire_capture(&self, work: &mut Work, deadline: &Deadline) -> Result<()> {
        if !work.retirement.session_retired {
            return Ok(());
        }
        // Metadata is not a native pin. An incomplete terminal source can be
        // reopened on an explicit stop retry without retaining file handles.
        work.capture.transcript = None;
        self.capture
            .retire(
                work.session_identity(),
                work.capture.flushed || !work.session.activated || !work.meta.capture,
                deadline,
            )
            .await
    }
    pub(super) async fn capture_progress(
        &self,
        work: &mut Work,
        deadline: &Deadline,
    ) -> Result<()> {
        self.capture_progress_using(work, deadline, &self.capture)
            .await
    }
    pub(super) async fn capture_progress_using(
        &self,
        work: &mut Work,
        deadline: &Deadline,
        capture: &crate::runtime::CaptureHandle,
    ) -> Result<()> {
        work.capture.failure = None;
        self.report_codex_capture_overflow(work).await?;
        let result = self.capture_progress_inner(work, deadline, capture).await;
        if let Err(error) = &result {
            self.report_capture_failure(work, error).await?;
            work.capture.failure = Some(error.body.clone());
            if work.meta.provider == se_store::Provider::Acp
                && se_types::is_acp_live_source_unavailable(error.code(), &error.body.message())
                && let Some(source_id) = work.capture.source
            {
                let session = work.meta.session.clone();
                work.capture.acp_crash_resumable = self
                    .store
                    .read(work.cleanup_admission.clone(), deadline, move |cx| {
                        super::resume_source::replay::acp_crash_source_settled(
                            cx.read, source_id, &session,
                        )
                    })
                    .await
                    .unwrap_or(false);
            } else {
                work.capture.acp_crash_resumable = false;
            }
        }
        result
    }
    pub(super) async fn report_capture_failure(
        &self,
        work: &Work,
        failure: &se_types::SeError,
    ) -> Result<()> {
        if !work.meta.capture || !work.session.activated {
            return Ok(());
        }
        // The supervisor retains the failed capture after its caller's bound.
        // Give only this durable diagnostic its own short, finite write bound.
        let diagnostic = Deadline::idle()?.stage(std::time::Duration::from_secs(2))?;
        let session = work.meta.session.clone();
        let admission = self.session_admission(work);
        let body = failure.body.clone();
        let retired = work.retirement.session_retired;
        let owner = retired.then(|| work.meta.owner.clone());
        self.store
            .commit(admission, &diagnostic, None, move |kernel, cx| {
                match owner {
                    Some(owner) => se_core::ops::process_commit::final_capture_failure(kernel, session, &owner, body, cx),
                    None => se_core::ops::process_commit::capture_failure(kernel, session, body, cx),
                }
            })
            .await
            .map_err(|cause| error("live capture diagnostic", format!("capture failed: {failure}; retaining its public failure also failed: {cause}")).with_cause(cause))?;
        Ok(())
    }
    async fn ensure_transcript_binding(
        &self,
        work: &mut Work,
        deadline: &Deadline,
        capture: &crate::runtime::CaptureHandle,
    ) -> Result<crate::TranscriptPin> {
        if let Some(transcript) = work.capture.transcript.clone() {
            return Ok(transcript);
        }
        let identity = work.session_identity();
        let restored = if work.custody.reconciled || work.retirement.session_retired {
            capture.recover_binding(identity, deadline).await?
        } else {
            capture.binding(identity)?
        };
        let transcript = se_core::scope::require_present(
            restored,
            "final transcript capture",
            "Restore the original protected binding and native file incarnation; preserve the committed cursor.",
        )?;
        if !matches!(&work.meta.conversation, Read::Present { value } if value == &transcript.conversation)
        {
            return Err(error(
                "final transcript capture",
                "restored binding differs from the original saved conversation",
            ));
        }
        work.capture.transcript = Some(transcript.clone());
        Ok(transcript)
    }
    async fn commit_capture_verified(
        &self,
        work: &Work,
        admission: se_store::Admission,
        deadline: &Deadline,
        observed: Option<(u64, se_types::EventId)>,
    ) -> Result<()> {
        let session = work.meta.session.clone();
        let owner = work.meta.owner.clone();
        self.store
            .commit(admission, deadline, None, move |kernel, cx| {
                se_core::ops::process_commit::capture_verified(
                    kernel, session, &owner, observed, cx,
                )
            })
            .await?;
        Ok(())
    }
    async fn capture_progress_inner(
        &self,
        work: &mut Work,
        deadline: &Deadline,
        capture: &crate::runtime::CaptureHandle,
    ) -> Result<()> {
        let grapt_live = work.session.active && !work.retirement.process_retired;
        if work.meta.provider == se_store::Provider::Grapt && grapt_live {
            self.deny_grapt_approvals(work, deadline).await?;
        }
        if work.capture.flushed || !work.meta.capture || !work.session.activated {
            return Ok(());
        }
        if work.meta.provider == se_store::Provider::Grapt {
            return self.capture_grapt(work, deadline).await;
        }
        if work.meta.provider == se_store::Provider::Acp {
            return self.capture_acp(work, deadline).await;
        }
        let transcript = self
            .ensure_transcript_binding(work, deadline, capture)
            .await?;
        let admission = self.session_admission(work);
        let result = if (work.retirement.process_retired || work.custody.reconciled)
            && work.custody.witness.is_some()
        {
            capture
                .catch_up_final(
                    admission.clone(),
                    transcript.conversation,
                    transcript.path,
                    work.meta.owner.clone(),
                    deadline,
                )
                .await?
        } else {
            capture
                .catch_up(
                    admission.clone(),
                    transcript.conversation,
                    transcript.path,
                    deadline,
                )
                .await?
        };
        let se_core::ops::AnyOutput::HookClaude(output) = result.output else {
            return Err(error(
                "final transcript capture",
                "unexpected output family",
            ));
        };
        if let Some(failure) = output.value.failure {
            return Err(failure.into());
        }
        match output.value.captured {
            Read::Present { value } => work.capture.last_event = Some(value),
            Read::Absent { .. } => {}
            Read::Unreadable { reason, .. } | Read::Unknown { what: reason } => {
                return Err(error("final transcript capture", reason));
            }
        }
        if work.meta.provider == se_store::Provider::Codex {
            self.acknowledge_codex_capture(work, deadline).await?;
        }
        // An accepted final write can outlive its hook and precede the failure
        // diagnostic. Replaying that write leaves the cursor unchanged, so
        // acknowledge only a fresh pinned EOF observation of that failure.
        if !work.retirement.session_retired
            && !work.custody.reconciled
            && let Some(observed) = capture
                .unresolved_at_eof(admission.clone(), deadline)
                .await?
        {
            self.commit_capture_verified(work, admission, deadline, Some(observed))
                .await?;
        }
        Ok(())
    }
}
