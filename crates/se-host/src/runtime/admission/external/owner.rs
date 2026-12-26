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

pub(super) struct MailWaitInput {
    pub project: Option<ProjectId>,
    pub agent: Option<String>,
    pub expected_session_id: Option<SessionId>,
    pub after: Option<String>,
    pub timeout_ms: Option<u64>,
}

pub(super) enum ToolApprovalRequest {
    List {
        project: Option<ProjectId>,
    },
    Decide {
        project: Option<ProjectId>,
        target: String,
        approve: bool,
        reason: Option<String>,
        exact_id: bool,
        option_id: Option<String>,
        form_response: Option<crate::external::FormResponse>,
    },
}

pub(super) struct OwnerMailWait {
    pub project: Option<ProjectId>,
    pub agent: Option<String>,
    pub expected_session_id: Option<SessionId>,
    pub after: Option<se_types::Cursor>,
    pub timeout_ms: u64,
}

fn consumed() -> SeError {
    se_core::scope::unreadable("external admission pin", "already consumed")
}

pub(super) fn session_precondition_conflict(op: &str, reason: &str) -> SeError {
    SeError::new(se_types::Detail::StateConflict(
        se_types::details::StateConflict {
            subject: op.into(),
            reason: reason.into(),
            next_step: "Inspect the agent's active external seat (`external.list` or `agent.show`) to obtain its current session_id before retrying.".into(),
        },
    ))
    .with_committed(se_types::ErrorCommitted::No)
}

pub(super) fn check_bound_session(
    op: &str,
    expected: Option<&SessionId>,
    actual: Option<&SessionId>,
) -> Result<()> {
    if let Some(expected) = expected
        && actual != Some(expected)
    {
        return Err(session_precondition_conflict(
            op,
            "the active session differs from the requested session_id",
        ));
    }
    Ok(())
}

impl AdmissionContext {
    /// The active external lease an Owner names with `--as <agent>`.
    pub(super) fn owner_external_lease(
        &self,
        pin: &mut AdmissionPin,
        caller: OwnerCaller<'_>,
        op: &str,
        project: Option<ProjectId>,
        agent: Option<String>,
        expected_session_id: Option<&SessionId>,
    ) -> Result<crate::external::ActiveLease> {
        let (project, agent) = self.owner_seat(pin, caller, op, project, agent)?;
        let now_us = super::super::start::now_unix_micros()?;
        match self.external.active_lease(&project, &agent, now_us)? {
            Some(lease) => {
                check_bound_session(
                    "session_activity",
                    expected_session_id,
                    Some(&lease.session_id),
                )?;
                Ok(lease)
            }
            None if expected_session_id.is_some() => Err(session_precondition_conflict(
                "session_activity",
                "no active external session matches the requested session_id",
            )),
            None => Err(crate::external::inactive_seat()),
        }
    }

    /// Owner-authenticated `mail_wait` targeting an external seat.
    pub(super) fn owner_mail_wait(
        &self,
        pin: &mut AdmissionPin,
        caller: OwnerCaller<'_>,
        input: OwnerMailWait,
    ) -> Result<ExternalCall> {
        let OwnerMailWait {
            project,
            agent,
            expected_session_id,
            after,
            timeout_ms,
        } = input;
        let (project, agent) = self.owner_seat(pin, caller, "msg.wait", project, agent)?;
        let now_us = super::super::start::now_unix_micros()?;
        match self.external.active_lease(&project, &agent, now_us)? {
            Some(lease) => {
                check_bound_session(
                    "mail_wait",
                    expected_session_id.as_ref(),
                    Some(&lease.session_id),
                )?;
                Ok(ExternalCall::MailWait {
                    principal: WaitPrincipal::OwnerForExternal {
                        project: lease.project_id,
                        agent: lease.agent_id,
                        session_id: lease.session_id,
                        credential_id: lease.credential_id,
                        lease_generation: lease.lease_generation,
                    },
                    after,
                    timeout_ms,
                })
            }
            None if expected_session_id.is_some() => Err(session_precondition_conflict(
                "mail_wait",
                "no active external session matches the requested session_id",
            )),
            None => Ok(ExternalCall::SeatMailWait {
                project,
                agent,
                after,
                timeout_ms,
            }),
        }
    }

    /// The external seat an Owner names with `--as <agent>`: the same Owner
    /// check as seat approval, and the agent must be external-eligible.
    pub(super) fn owner_seat(
        &self,
        pin: &mut AdmissionPin,
        caller: OwnerCaller<'_>,
        op: &str,
        project: Option<ProjectId>,
        agent: Option<String>,
    ) -> Result<(ProjectId, AgentId)> {
        self.owner_cli(pinned(pin)?, caller, op)?;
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

    pub(super) fn admit_tool_approval(
        &self,
        pin: &mut AdmissionPin,
        caller: OwnerCaller<'_>,
        request: ToolApprovalRequest,
    ) -> Result<ExternalCall> {
        match request {
            ToolApprovalRequest::List { project } => {
                self.require_external_owner(pinned(pin)?, caller, "approval.list")?;
                let chief_home = self.listing_home(pin, project.as_ref())?;
                Ok(ExternalCall::ToolApprovalList {
                    project,
                    chief_home,
                })
            }
            ToolApprovalRequest::Decide {
                project,
                target,
                approve,
                reason,
                exact_id,
                option_id,
                form_response,
            } => {
                let op = if approve {
                    "approval.approve"
                } else {
                    "approval.deny"
                };
                self.require_external_owner(pinned(pin)?, caller, op)?;
                let chief_home = match project {
                    Some(_) if !target.starts_with("apr_") => self.coordination_home(pin)?,
                    _ => None,
                };
                Ok(ExternalCall::ToolApprovalDecide(Box::new(ToolDecision {
                    project,
                    chief_home,
                    target,
                    exact_id,
                    approve,
                    option_id,
                    reason,
                    form_response,
                })))
            }
        }
    }

    /// The Owner's own terminal or client, outside every managed agent: the
    /// same rule as for approvals on this machine.
    pub(super) fn admit_remote_approval(
        &self,
        pin: &mut AdmissionPin,
        caller: OwnerCaller<'_>,
        host: String,
        ask: RemoteApprovalAsk,
    ) -> Result<ExternalCall> {
        let op = match &ask {
            RemoteApprovalAsk::List(_) => "remote.approval_list",
            RemoteApprovalAsk::Decide(_) => "remote.approval_decide",
        };
        let (admission, terminal) = self.verified_owner(pinned(pin)?, caller, op)?;
        Ok(ExternalCall::RemoteApproval(Box::new(RemoteApprovalCall {
            admission,
            terminal,
            host,
            ask,
        })))
    }

    /// The coordination home a list of one project also covers.
    pub(super) fn listing_home(
        &self,
        pin: &mut AdmissionPin,
        project: Option<&ProjectId>,
    ) -> Result<Option<ProjectId>> {
        match project {
            Some(_) => self.coordination_home(pin),
            None => Ok(None),
        }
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
        caller: OwnerCaller<'_>,
        op: &str,
    ) -> Result<()> {
        self.verified_owner(phase, caller, op).map(|_| ())
    }

    fn verified_owner(
        &self,
        phase: &mut se_store::ReadPhase,
        caller: OwnerCaller<'_>,
        op: &str,
    ) -> Result<(Admission, se_core::admission::HumanTerminal)> {
        if caller.2.is_some() {
            return Err(SeError::invalid(
                "external owner control",
                "an owner-authenticated native terminal connection without per-call overrides",
            ));
        }
        self.owner_cli(phase, caller, op)
    }

    /// The verified Owner's own terminal, at `se`.
    fn owner_cli(
        &self,
        phase: &mut se_store::ReadPhase,
        (peer, connection, override_authority, grant, presence): OwnerCaller<'_>,
        op: &str,
    ) -> Result<(Admission, se_core::admission::HumanTerminal)> {
        let proof = CallerProof {
            peer,
            connection,
            override_authority,
            grant,
            presence,
        };
        let (admission, terminal) = self.caller(phase, proof, OwnerInventoryMode::Strict)?;
        if !matches!(admission.actor, Actor::Human(_)) || admission.session.is_some() {
            return Err(SeError::new(se_types::Detail::OwnerRequired(
                se_types::details::OwnerRequired { op: op.into() },
            )));
        }
        crate::client::presence::OwnerPresence::require_owner_cli(presence, peer, op)?;
        Ok((admission, terminal))
    }
}
