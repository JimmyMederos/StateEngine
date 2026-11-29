//! The verified Owner's authority over one external seat: controlling seats
//! (approve, revoke, list) and naming a seat with `--as <agent>`.
use super::*;

impl AdmissionContext {
    /// The active external lease an Owner names with `--as <agent>`.
    pub(super) fn owner_external_lease(
        &self,
        phase: &mut se_store::ReadPhase,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        op: &str,
        project: Option<ProjectId>,
        agent: Option<String>,
    ) -> Result<crate::external::ActiveLease> {
        let (project, agent) = self.owner_seat(
            phase,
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
        phase: &mut se_store::ReadPhase,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        op: &str,
        project: Option<ProjectId>,
        agent: Option<String>,
    ) -> Result<(ProjectId, AgentId)> {
        let (admission, _) = self.caller(
            phase,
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
        let resolve_phase = self.reads.read_phase().map_err(|e| store_error(&e))?;
        let (agent_id, _, _) = resolve_external_agent(
            resolve_phase,
            &project,
            &self.owner,
            self.generation.get(),
            &selector,
            true,
        )?;
        Ok((project, agent_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn require_external_owner(
        &self,
        phase: &mut se_store::ReadPhase,
        peer: &PeerProof,
        connection: &PresentedAuthority,
        override_authority: Option<&PresentedAuthority>,
        grant: &ConnectionGrant,
        presence: Option<&crate::client::presence::OwnerPresence>,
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
