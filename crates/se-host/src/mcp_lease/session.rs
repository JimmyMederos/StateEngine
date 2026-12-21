//! Session capability checks beyond the credential row: re-presenting a
//! launch proof, and where a native session caller runs.
use super::*;
use crate::runtime::{admission::RELAUNCH, executor::close_read, start::owner_budget};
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
