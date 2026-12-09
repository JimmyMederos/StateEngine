//! The verified Owner's authority over one external seat: controlling seats
//! (approve, revoke, list) and naming a seat with `--as <agent>`.
use super::*;

/// One admission's read pin: every caller check borrows it, and resolving an
/// Owner's `--as <agent>` consumes it into that read's scoped snapshot, so an
/// admission never checks out a second, nested pin.
pub(super) type AdmissionPin = Option<se_store::ReadPhase>;

/// The admission's pin, unless resolution already consumed it.
pub(super) fn pinned(pin: &mut AdmissionPin) -> Result<&mut se_store::ReadPhase> {
    pin.as_mut().ok_or_else(consumed)
}

fn consumed() -> SeError {
    se_core::scope::unreadable("external admission pin", "already consumed")
}

impl AdmissionContext {
    /// The active external lease an Owner names with `--as <agent>`.
    pub(super) fn owner_external_lease(
        &self,
        pin: &mut AdmissionPin,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        op: &str,
        project: Option<ProjectId>,
        agent: Option<String>,
    ) -> Result<crate::external::ActiveLease> {
        let (project, agent) = self.owner_seat(
            pin,
            (peer, connection, override_authority, grant, presence),
            op,
            project,
            agent,
        )?;
        let now_us = super::super::start::now_unix_micros()?;
        self.external
            .active_lease(&project, &agent, now_us)?
            .ok_or_else(crate::external::inactive_seat)
    }

    /// The external seat an Owner names with `--as <agent>`: the same Owner
    /// check as seat approval, and the agent must be external-eligible.
    pub(super) fn owner_seat(
        &self,
        pin: &mut AdmissionPin,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        op: &str,
        project: Option<ProjectId>,
        agent: Option<String>,
    ) -> Result<(ProjectId, AgentId)> {
        let (admission, _) = self.caller(
            pinned(pin)?,
            CallerProof {
                peer,
                connection,
                override_authority,
                grant,
                presence,
            },
            OwnerInventoryMode::Strict,
        )?;
        if !matches!(admission.actor, Actor::Human(_)) || admission.session.is_some() {
            return Err(SeError::new(se_types::Detail::OwnerRequired(
                se_types::details::OwnerRequired { op: op.into() },
            )));
        }
        crate::client::presence::OwnerPresence::require_owner_cli(presence, peer, op)?;
        let project = project.ok_or_else(|| {
            SeError::new(se_types::Detail::ProjectRequired(
                se_types::details::ProjectRequired { choices: vec![] },
            ))
        })?;
        let selector = agent.ok_or_else(|| {
            SeError::invalid(
                "external seat target",
                "`--as <agent>` naming the active external seat",
            )
        })?;
        let (agent_id, _, _) = resolve_external_agent(
            pin.take().ok_or_else(consumed)?,
            &project,
            &self.owner,
            self.generation.get(),
            &selector,
            true,
        )?;
        Ok((project, agent_id))
    }

    /// The coordination home: its Chief of Staff seat is never addressed with
    /// a project, so no project scope may hide it from the Owner. This
    /// consumes the admission's pin.
    pub(super) fn coordination_home(&self, pin: &mut AdmissionPin) -> Result<Option<ProjectId>> {
        let admission = se_store::Admission {
            scope: se_store::Scope::Registry,
            actor: Actor::Human(self.owner.clone()),
            session: None,
            generation: self.generation.get(),
        };
        let mut snap = (pin.take().ok_or_else(consumed)?)
            .into_snapshot(se_core::admission::read_scope(&admission))
            .map_err(|e| store_error(&e))?;
        let read = snap.coordination().map_err(|e| store_error(&e));
        snap.close().map_err(|e| store_error(&e))?;
        match read? {
            se_types::Read::Present { value } => Ok(value.home.map(|home| home.project)),
            // No home yet, or a store too old to hold one.
            se_types::Read::Absent { .. } | se_types::Read::Unknown { .. } => Ok(None),
            se_types::Read::Unreadable { source, reason, .. } => {
                Err(se_core::scope::unreadable(&source, &reason))
            }
        }
    }

    pub(super) fn require_external_owner(
        &self,
        phase: &mut se_store::ReadPhase,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        op: &str,
    ) -> Result<()> {
        if override_authority.is_some() {
            return Err(SeError::invalid(
                "external owner control",
                "an owner-authenticated native terminal connection without per-call overrides",
            ));
        }
        let (admission, _terminal) = self.caller(
            phase,
            CallerProof {
                peer,
                connection,
                override_authority: None,
                grant,
                presence,
            },
            OwnerInventoryMode::Strict,
        )?;
        if !matches!(admission.actor, Actor::Human(_)) || admission.session.is_some() {
            return Err(SeError::new(se_types::Detail::OwnerRequired(
                se_types::details::OwnerRequired { op: op.into() },
            )));
        }
        crate::client::presence::OwnerPresence::require_owner_cli(presence, peer, op)
    }
}
