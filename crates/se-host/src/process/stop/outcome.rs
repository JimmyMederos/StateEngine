//! Stop outcome classification: pre-mutation precondition errors promote to top-level
//! `SeError`, while execution/settling failures remain recorded on the target row.
use super::super::cold_stop::{lifecycle_busy, refusal_detail};
use se_core::ops::agent_stop::AgentStopResult;
use se_types::{Result, SeError};

pub(in crate::process) fn lock_timeout_error(
    if_idle: bool,
    session: &se_types::SessionId,
    interrupted: bool,
) -> StopOutcomeError {
    if if_idle {
        StopOutcomeError::Precondition(se_core::ops::stop_plan::stop_at_work_conflict(
            Some(session.clone()),
            "session is busy handling an active operation",
        ))
    } else {
        StopOutcomeError::from(lifecycle_busy(interrupted))
    }
}

pub(in crate::process) enum StopOutcomeError {
    Precondition(SeError),
    Execution(SeError),
}

impl StopOutcomeError {
    pub(in crate::process) fn into_error(self) -> SeError {
        match self {
            Self::Precondition(error) | Self::Execution(error) => error,
        }
    }
}

impl From<SeError> for StopOutcomeError {
    fn from(error: SeError) -> Self {
        Self::Execution(error)
    }
}

pub(in crate::process) fn finalize_stop_row(
    mut row: AgentStopResult,
    result: std::result::Result<(), StopOutcomeError>,
    external: &[super::embedded_stop::EmbeddedRetirement],
) -> Result<AgentStopResult> {
    if let Err(error) = result {
        let error = match error {
            StopOutcomeError::Precondition(error) => return Err(error),
            StopOutcomeError::Execution(error) => error,
        };
        let cx = se_types::RenderCx {
            project: Some(&row.target.project.id),
            agent: Some(&row.target.agent.id),
            commands: None,
        };
        row.witness.detail = Some(refusal_detail(&error, &cx));
        row.population_reason = Some(
            "Native closure or retained cleanup is incomplete; an empty diagnostic list proves nothing."
                .into(),
        );
    }
    if !external.is_empty() {
        let detail = external
            .iter()
            .map(|binding| {
                format!(
                    "Engine binding {} retired; jobs in {} were not stopped",
                    binding.session, binding.service
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        row.witness.detail = Some(match row.witness.detail.take() {
            Some(previous) => format!("{previous}; {detail}"),
            None => detail.clone(),
        });
        row.population = "unknown".into();
        row.population_reason = Some(detail);
    }
    Ok(row)
}
#[cfg(test)]
mod tests {
    use super::*;
    use se_core::ops::agent_stop::{StopCapture, StopResume, StopTarget, StopWitness};
    use se_types::{AgentId, Code, Named, ProjectId, Provider};

    fn sample_stop_row() -> Result<AgentStopResult> {
        Ok(AgentStopResult {
            target: StopTarget {
                project: Named {
                    id: ProjectId::from_parts(1_700_000_000_000, [0x11; 10])?,
                    name: "demo".into(),
                },
                agent: Named {
                    id: AgentId::from_parts(1_700_000_000_000, [0x22; 10])?,
                    name: "worker".into(),
                },
                session_id: None,
                launch_id: None,
                provider: Provider::Claude,
                process: None,
            },
            result: "unwitnessed".into(),
            event_id: None,
            method: None,
            witness: StopWitness {
                state: "unwitnessed".into(),
                method: None,
                observed_at: None,
                detail: None,
            },
            population: "unknown".into(),
            population_reason: None,
            ownership_release: None,
            remaining: Vec::new(),
            enumeration: "unavailable".into(),
            remaining_descendants: Vec::new(),
            capture: StopCapture {
                flushed: false,
                last_event_id: None,
            },
            resume: StopResume {
                state: "unavailable".into(),
                reason: None,
                conversation_id: None,
                provider: Provider::Claude,
                model: None,
                command: String::new(),
                argv: Vec::new(),
            },
        })
    }

    #[test]
    fn finalize_stop_row_promotes_only_precondition_errors() -> Result<()> {
        let precond = se_core::ops::stop_plan::expected_session_conflict(
            "the agent is running a different session than expected_session_id",
            None,
        );
        let err = finalize_stop_row(
            sample_stop_row()?,
            Err(StopOutcomeError::Precondition(precond)),
            &[],
        )
        .err()
        .ok_or_else(|| SeError::invalid("test", "precondition error must promote to Err"))?;
        assert_eq!(err.code(), Code::StateConflict);

        let busy_after_interrupt = finalize_stop_row(
            sample_stop_row()?,
            Err(StopOutcomeError::from(lifecycle_busy(true))),
            &[],
        )?;
        assert_eq!(busy_after_interrupt.result, "unwitnessed");
        let detail = busy_after_interrupt
            .witness
            .detail
            .as_deref()
            .unwrap_or_default();
        assert!(
            detail.contains("the startup stop was recorded"),
            "unexpected detail: {detail}"
        );

        let busy_without_interrupt = finalize_stop_row(
            sample_stop_row()?,
            Err(StopOutcomeError::from(lifecycle_busy(false))),
            &[],
        )?;
        assert_eq!(busy_without_interrupt.result, "unwitnessed");
        assert!(busy_without_interrupt.witness.detail.is_some());
        Ok(())
    }
}
