//! Session capability checks beyond the credential row: re-presenting a
//! launch proof, and where a native session caller runs.
use super::*;
use crate::runtime::{
    admission::{Pending, RELAUNCH},
    executor::close_read,
    start::owner_budget,
};
use se_store::RuntimeLease;

impl AdmissionContext {
    /// Re-presenting a protected launch proof uses the normal current-session
    /// verifier, including expiry, revocation and unproved-stop fences.
    pub(crate) fn verify_session_capability(
        &self,
        secret: &se_types::Secret,
        expected: &crate::SessionIdentity,
    ) -> Result<()> {
        let phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let admitted = match (|| -> Result<Admission> {
            self.check_generation(&phase)?;
            let admitted = self.session(&phase, secret)?;
            if admitted.scope != Scope::Project(expected.project.clone())
                || admitted.actor != Actor::Agent(expected.agent.clone())
                || admitted.session.as_ref() != Some(&expected.session)
            {
                return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                    se_types::details::CapabilityInvalid {
                        subject: "presented".into(),
                        reason: "credential belongs to another launched session".into(),
                        next_step: "Present the original proof for this agent's current session."
                            .into(),
                    },
                )));
            }
            Ok(admitted)
        })() {
            Ok(admitted) => admitted,
            Err(error) => return close_read(Err(error), phase.close()),
        };
        let mut read = phase
            .into_snapshot(se_core::admission::read_scope(&admitted))
            .map_err(|error| store_error(&error))?;
        let result = (|| {
            let current = se_core::scope::require_present(
                read.session(expected.session.clone())
                    .map_err(|error| store_error(&error))?,
                "session capability owner",
                "Reconcile the original launched session.",
            )?;
            if !matches!(
                current.current.body,
                se_store::EventBody::SessionActivated { .. }
            ) {
                return Err(SeError::new(se_types::Detail::CapabilityInvalid(
                    se_types::details::CapabilityInvalid {
                        subject: "presented".into(),
                        reason: "launched session is no longer active".into(),
                        next_step: RELAUNCH.into(),
                    },
                )));
            }
            Ok(())
        })();
        close_read(result, read.close())
    }
    /// The one admission of a managed session (`SE_SESSION`) a native IPC
    /// caller presents: connection handshakes, per-call overrides, event
    /// subscriptions and mail waits. The caller's process tree is checked
    /// before a prepared credential records its first use, so a borrowed
    /// session never helps activate its own agent's launch.
    pub(crate) fn managed_session(
        &self,
        phase: &mut se_store::ReadPhase,
        peer: &PeerProof,
        secret: &se_types::Secret,
    ) -> Result<Admission> {
        self.managed_session_after(phase, secret, |phase, actor| {
            self.session_peer(phase, peer, actor)
        })
    }
    fn managed_session_after(
        &self,
        phase: &mut se_store::ReadPhase,
        secret: &se_types::Secret,
        caller: impl FnOnce(&mut se_store::ReadPhase, &Actor) -> Result<()>,
    ) -> Result<Admission> {
        let checked =
            self.checked_credential(phase, secret, SESSION_CAPABILITY, Pending::Refuse)?;
        caller(phase, &checked.admission.actor)?;
        self.admit_checked(phase, checked, SESSION_CAPABILITY, Pending::Refuse)
    }
    /// Refuse a session credential presented from inside another managed
    /// agent's process tree (`owner_inventory::verify_session_peer`).
    pub(crate) fn session_peer(
        &self,
        phase: &mut se_store::ReadPhase,
        peer: &PeerProof,
        actor: &Actor,
    ) -> Result<()> {
        let agent = match actor {
            Actor::Agent(agent) => agent,
            Actor::Chief(chief) => &chief.agent,
            Actor::Human(_) | Actor::Remote(_) | Actor::Guest => return Ok(()),
        };
        let lease = self.lease()?;
        let inventory = phase
            .owner_guard(lease.files(), owner_budget()?)
            .map_err(|e| store_error(&e))?;
        crate::owner_inventory::verify_session_peer(&inventory, peer, agent)
    }
}

#[cfg(all(test, feature = "listener"))]
mod tests {
    use crate::runtime::test_support::{self as support, fixture::*};
    use crate::{HostedRuntime, PreparedRequestProofs};
    use se_store::*;
    use se_types::{SeError, Secret};
    use sha2::{Digest, Sha256};

    /// Protects: a prepared session whose caller the tree check refuses
    /// records no first use, so another agent's process cannot help activate
    /// its launch; an admitted caller records it and is still refused.
    #[test]
    fn a_refused_caller_never_records_a_prepared_sessions_first_use() -> Check {
        let initialized = crate::initialize_host_process()?;
        let f = Fixture::new()?;
        support::seed(&f)?;
        let session = support::session::session()?;
        let now = support::now()?;
        let (mut direct, lease) = support::direct(&f)?;
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request("prepared-session-caller-check")?),
                vec![
                    support::session::prepared(&f, &session, &f.a),
                    support::credential(
                        &session,
                        "session",
                        "prepared-native",
                        now + 300_000_000,
                        now + 60_000_000,
                    )?,
                ],
            )?,
            &*lease,
        )?;
        direct.close()?;
        drop(lease);
        let engine = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(2)
            .build()?;
        engine.block_on(async {
            let start = support::start(&f)?;
            let mut host = HostedRuntime::prepare(
                initialized,
                start,
                engine.handle().clone(),
                &support::bound()?,
            )
            .await?;
            let proofs = PreparedRequestProofs::new(1);
            host.install_prepared_request_proofs(proofs.clone())?;
            let context = host.admission_context();
            let hash = Sha256::digest(b"prepared-native").into();
            proofs.register(session.clone(), context.generation.get(), hash, [0; 32])?;
            let secret = Secret::new(b"prepared-native".to_vec())?;
            let mut phase = context.reads.read_phase()?;
            let refused = context.managed_session_after(&mut phase, &secret, |_, actor| {
                if actor != &Actor::Agent(f.a.clone()) {
                    return Err(SeError::invalid(
                        "caller check",
                        "the credential's own agent",
                    ));
                }
                Err(SeError::invalid(
                    "caller",
                    "outside another agent's process tree",
                ))
            });
            let refused = refused.err().map(|error| error.to_string());
            assert!(refused.is_some_and(|text| text.contains("another agent's process tree")));
            assert!(proofs.observed(&session)?.session_request.is_none());
            let admitted = context.managed_session_after(&mut phase, &secret, |_, _| Ok(()));
            let code = admitted.err().map(|error| error.body.code());
            assert_eq!(code, Some(se_types::Code::SessionNotActive));
            assert!(proofs.observed(&session)?.session_request.is_some());
            phase.close()?;
            let report = host.drain_storage(&support::bound()?).await?;
            assert!(report.writer_joined && report.pending.is_empty());
            Ok(())
        })
    }
}
