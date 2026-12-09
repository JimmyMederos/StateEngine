//! An explicitly fresh conversation may follow a captured stop or proved loss. It
//! never releases the old conversation's human hold or replays its input.
use super::*;
use se_store::{EventBody, Snapshot};
use se_types::Read;
use sha2::{Digest, Sha256};

impl<H: HostPort> Coordinator<'_, H> {
    pub async fn grapt_client_closed(
        &self,
        work: &impl GraptWork,
        witness: &se_proc::StopWitness,
        deadline: &Deadline,
    ) -> Result<()> {
        let Some(slot) = self
            .0
            .services()
            .get(work.project_id(), work.agent_id(), deadline)
            .await?
        else {
            return if matches!(witness.root, se_proc::RootWitness::NoChildCreated) {
                Ok(())
            } else {
                Err(error(
                    "Grapt client closure",
                    "original private custody absent",
                ))
            };
        };
        let mut service = lock_service(&slot, deadline).await?;
        if witness.lifecycle != *work.lifecycle() {
            return Err(error("Grapt client closure", "original lifecycle differs"));
        }
        if service.journal.session != *work.session() {
            // A rejected replacement can fail before acquiring the service
            // journal. Its proved no-child reservation has no provider input
            // to settle and cannot overwrite its predecessor's closure.
            return if matches!(witness.root, se_proc::RootWitness::NoChildCreated) {
                Ok(())
            } else {
                Err(error("Grapt client closure", "original session differs"))
            };
        }
        service.journal.client_closed = Some(custody::ClientClosed {
            witness: witness.clone(),
            capture_complete: work.capture_failure().is_none()
                && (work.capture_flushed() || !work.capture_enabled() || !work.activated()),
        });
        service.persist(self.0, deadline).await
    }

    async fn verify_predecessor_terminal(
        &self,
        service: &Service,
        work: &impl GraptWork,
        lost: bool,
        deadline: &Deadline,
    ) -> Result<()> {
        let old = service.journal.session.clone();
        self.0.store_read(work.cleanup_admission().clone(), deadline, move |cx| {
            let session = se_core::scope::require_present(cx.read.session(old.clone()).map_err(|e| se_core::store_error::store_error(&e))?, "Grapt predecessor", "Reconcile the original session before replacement.")?;
            if !matches!(&session.current.body, EventBody::SessionEnded {session,..} | EventBody::SessionRevoked {session,..} if session==&old) {
                return Err(error("Grapt session replacement", "original engine session is not terminal"));
            }
            let original = session.original.as_deref().unwrap_or(&session.current);
            match &original.body {
                EventBody::SessionPrepared { provider:se_store::Provider::Grapt, consent:se_store::Consent::Capture, .. }
                    if !lost && matches!(session.current.body, EventBody::SessionEnded { .. }) => {
                    let source = se_core::ops::process_commit::session_credential_id(&old, "capture-source")?;
                    match cx.read.capture_outcome(source, None).map_err(|e| se_core::store_error::store_error(&e))? {
                        Read::Present { value } if matches!(&value.body, EventBody::CaptureVerified {session,..} if session==&old) => (),
                        _ => return Err(error("Grapt session replacement", "original final capture is unverified or failed; preserve its service and cursor")),
                    }
                }
                EventBody::SessionPrepared { provider:se_store::Provider::Grapt, .. } => (),
                _ => return Err(error("Grapt session replacement", "original provider preparation differs")),
            }
            Ok(())
        }).await
    }

    async fn verify_and_refresh_qualified_service(
        &self,
        service: &mut Service,
        request: &se_harness::HarnessRequest,
        resuming: bool,
        deadline: &Deadline,
    ) -> Result<()> {
        let qualified = service.current()?;
        let control = qualified.control.clone();
        let before = qualified
            .binding(&service.journal.vendor_session, deadline)
            .await?;
        if before.status == se_harness::grapt_process::NoticeStatus::Ready
            && !(resuming
                && service
                    .journal
                    .resume_release
                    .as_ref()
                    .is_some_and(|release| {
                        !release.completed && release.session == request.identity.session
                    }))
        {
            return Err(error(
                "Grapt session replacement",
                "old native work is not held",
            ));
        }
        let active = control
            .read(&["api", "session", "active"], deadline)
            .await?;
        let active = active["data"]
            .as_object()
            .ok_or_else(|| error("Grapt session replacement", "complete execution map absent"))?;
        if active.contains_key(&service.journal.vendor_session) {
            return Err(error(
                "Grapt session replacement",
                "old service execution is still active",
            ));
        }
        let after = qualified
            .binding(&service.journal.vendor_session, deadline)
            .await?;
        if resuming {
            self.release_grapt_hold(service, request, after, deadline)
                .await?;
        }
        // The old session is closed and captured. A new session may now
        // start from the qualified service without rewriting its history.
        let profile = service.journal.profile.to_local()?;
        let registration = self
            .0
            .run_blocking(deadline, move || retirement::registration(&profile))
            .await?
            .ok_or_else(|| {
                error(
                    "Grapt session replacement",
                    "qualified service registration is absent",
                )
            })?;
        service.journal.require_registration(&registration)?;
        service.journal.endpoint = Some(retirement::fields(&registration)?["endpoint"].to_owned());
        service.journal.registration = Some(registration);
        service.journal.identity = Some(qualified.service);
        Ok(())
    }

    pub(crate) async fn replace_grapt_session(
        &self,
        service: &mut Service,
        work: &impl GraptWork,
        request: &se_harness::HarnessRequest,
        deadline: &Deadline,
    ) -> Result<()> {
        let resuming = match &request.resume {
            Read::Present { value } if value.as_str() == service.journal.vendor_session => true,
            Read::Absent { .. } => false,
            _ => {
                return Err(error(
                    "Grapt session replacement",
                    "resume does not name the original retained conversation; no input was offered",
                ));
            }
        };
        if service
            .journal
            .resume_release
            .as_ref()
            .is_some_and(|release| {
                !release.completed
                    && !(service.journal.lost && !resuming)
                    && (!resuming || release.session != request.identity.session)
            })
        {
            return Err(error(
                "Grapt session replacement",
                "the original hold release is still uncertain; retain its exact coordinates before replacing the session",
            ));
        }
        let lost = service.journal.lost && !resuming;
        let closed = service
            .journal
            .client_closed
            .as_ref()
            .filter(|closed| {
                closed.witness.scope_exit.exit_basis.is_some() && (closed.capture_complete || lost)
            })
            .ok_or_else(|| {
                error(
                    "Grapt session replacement",
                    "original client absence and final capture are not both proved",
                )
            })?;
        if !matches!(
            closed.witness.root,
            se_proc::RootWitness::Identified { .. } | se_proc::RootWitness::NoChildCreated
        ) {
            return Err(error(
                "Grapt session replacement",
                "original unpublished client scope cannot establish absence of an uncertain input",
            ));
        }
        self.verify_predecessor_terminal(service, work, lost, deadline)
            .await?;
        let no_service_or_input = service.journal.initial_offered == InitialInputIntent::Unrecorded
            && !service.journal.session_create_attempted;
        if resuming
            && (no_service_or_input || service.journal.retired || service.journal.notice.is_some())
        {
            return Err(error(
                "Grapt resume",
                "the original service and input must remain available and any original notice must be resolved before replacing its capability binding",
            ));
        }
        if lost && !service.journal.retired {
            self.retire_lost_grapt_service(service, deadline).await?;
        }
        if !no_service_or_input && !service.journal.retired {
            self.verify_and_refresh_qualified_service(service, request, resuming, deadline)
                .await?;
        }
        reset_journal_for_replacement(service, request)?;
        service.persist(self.0, deadline).await
    }
}

fn reset_journal_for_replacement(
    service: &mut Service,
    request: &se_harness::HarnessRequest,
) -> Result<()> {
    if service.journal.retired {
        service.journal.service = None;
        service.journal.endpoint = None;
        service.journal.identity = None;
        service.journal.registration = None;
        service.journal.server_sha256 = None;
        service.journal.retirement = None;
        service.control = None;
        service.failure = None;
        service.journal.retired = false;
        service.journal.lost = false;
        service.journal.resume_release = None;
        service.journal.input_free_resume = ResumeSupport::Unavailable;
        service.journal.stop_failure = None;
    }
    service.journal.session = request.identity.session.clone();
    service.journal.vendor_session = se_harness::grapt_process::vendor_session(request)?;
    service.journal.initial_input = se_harness::grapt_process::initial_input(request);
    service.journal.initial_sha256 = se_types::Sha256::from_bytes(
        Sha256::digest(request.initial_input.as_str().as_bytes()).into(),
    );
    service.journal.initial_offered = InitialInputIntent::Unrecorded;
    service.journal.session_create_attempted = false;
    service.journal.previous_policy_sha256 = service.journal.policy_sha256.take();
    service.journal.client_closed = None;
    service.journal.notice = None;
    service.journal.restart = None;
    service.restart = None;
    service.journal.capability_repair = None;
    service.live.invalidate()?;
    service.live = Default::default();
    Ok(())
}
