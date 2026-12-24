//! Copy finite store facts under the caller's existing snapshot, then observe
//! native processes only after that snapshot has closed.
use se_core::{
    ops::{AgentRow, AnyOutput},
    scope,
};
use se_store::{Admission, Scope, Snapshot};
use se_types::{Page, Read, Result, SeError};

pub(super) struct Prepared {
    output: AnyOutput,
    plans: Vec<se_host::AgentObservationPlan>,
    selected: bool,
    deadline: std::time::Instant,
}
pub(super) fn prepare<S: Snapshot>(
    output: AnyOutput,
    read: &mut S,
    admission: &Admission,
    deadline: std::time::Instant,
) -> Result<Prepared> {
    let rows: Vec<&AgentRow> = match &output {
        AnyOutput::ProjectStatus(value) => value
            .value
            .agents
            .as_ref()
            .map(|page| page.items().iter().collect())
            .unwrap_or_default(),
        AnyOutput::AgentList(value) => value.value.page.items().iter().collect(),
        AnyOutput::AgentShow(value) => match &value.value.agent {
            Read::Present { value } => vec![value],
            _ => vec![],
        },
        _ => {
            return Ok(Prepared {
                output,
                plans: vec![],
                selected: false,
                deadline,
            });
        }
    };
    let mut plans = Vec::with_capacity(rows.len());
    if !rows.is_empty() {
        let Scope::Project(project) = &admission.scope else {
            return Err(scope::unreadable(
                "agent observation project",
                "the selected rows have no admitted project scope",
            ));
        };
        for row in rows {
            plans.push(se_host::prepare_agent_observation(project, row, read)?);
        }
    }
    Ok(Prepared {
        output,
        plans,
        selected: true,
        deadline,
    })
}
pub(super) fn deadline() -> Result<std::time::Instant> {
    std::time::Instant::now()
        .checked_add(super::execute::options().timeout)
        .ok_or_else(|| SeError::invalid("agent observation deadline", "a finite native deadline"))
}
pub(super) fn has_runtime_observation(output: &AnyOutput) -> bool {
    rows(output).iter().any(|row| {
        seat_recorded_active(row)
            || match row.provider {
                se_types::Provider::Claude | se_types::Provider::Codex => {
                    !matches!(&row.provider_activity, Some(Read::Absent { .. }))
                }
                se_types::Provider::Acp => !matches!(&row.acp_runtime, Some(Read::Absent { .. })),
                se_types::Provider::Grapt => {
                    matches!(&row.grapt_binding, Some(Read::Present { .. }))
                }
            }
    })
}
/// The store records this external seat as connected; only the host can tell
/// whether it still is.
fn seat_recorded_active(row: &AgentRow) -> bool {
    row.external_seat
        .as_ref()
        .is_some_and(|seat| seat.state == "active")
}
fn rows(output: &AnyOutput) -> Vec<&AgentRow> {
    match output {
        AnyOutput::AgentShow(value) => match &value.value.agent {
            Read::Present { value } => vec![value],
            _ => vec![],
        },
        AnyOutput::AgentList(value) => value.value.page.items().iter().collect(),
        AnyOutput::ProjectStatus(value) => value
            .value
            .agents
            .as_ref()
            .map(|page| page.items().iter().collect())
            .unwrap_or_default(),
        _ => vec![],
    }
}
/// Join the owning runtime's token usage for this exact session, or why it is
/// missing. Grapt sessions report none, so their rows keep what they had;
/// usage a harness published stays until the runtime has its own reading.
fn join_shared_runtime(
    row: &mut AgentRow,
    observed: &std::result::Result<Vec<&AgentRow>, &SeError>,
) {
    join_session_observations(row, observed);
    if row.provider == se_types::Provider::Grapt {
        return;
    }
    let live = match observed {
        Ok(rows) => rows
            .iter()
            .find(|other| other.id == row.id && other.session.session_id == row.session.session_id)
            .and_then(|other| other.context.clone())
            .unwrap_or_else(|| Read::Unknown {
                what: "The owning runtime did not report token usage for this exact session."
                    .into(),
            }),
        Err(error) => Read::Unreadable {
            source: "provider token usage".into(),
            reason: error.to_string(),
            error: Some(Box::new(error.body.clone())),
        },
    };
    row.merge_context(live);
}
fn join_session_observations(
    row: &mut AgentRow,
    observed: &std::result::Result<Vec<&AgentRow>, &SeError>,
) {
    let live_state = matches!(
        row.session.state.as_str(),
        "running" | "starting" | "stopping"
    );
    match observed {
        Ok(rows) => {
            if let Some(other) = rows.iter().find(|other| {
                other.id == row.id && other.session.session_id == row.session.session_id
            }) {
                row.pending_approvals = other.pending_approvals.clone();
                row.session.permission_profile = other.session.permission_profile.clone();
                if row.external_seat.is_some() && other.external_seat.is_some() {
                    row.external_seat.clone_from(&other.external_seat);
                }
            } else if live_state {
                row.session.permission_profile = Some(Read::Unknown {
                    what: "The owning runtime did not return an active permission profile for this exact session.".into(),
                });
            }
        }
        Err(error) if live_state => {
            row.session.permission_profile = Some(Read::Unreadable {
                source: "active session profile".into(),
                reason: error.to_string(),
                error: Some(Box::new(error.body.clone())),
            });
        }
        Err(_) => {}
    }
}
/// Preserve the CLI's independent native observation and join only the same
/// session's authenticated runtime facts after its store snapshot has closed.
pub(super) fn merge_runtime_observation(
    mut output: AnyOutput,
    live: Result<AnyOutput>,
) -> Result<AnyOutput> {
    let observed = live.as_ref().map(rows);
    let mut apply = |row: &mut AgentRow| -> Result<()> {
        join_shared_runtime(row, &observed);
        if matches!(
            row.provider,
            se_types::Provider::Claude | se_types::Provider::Codex
        ) {
            row.provider_activity = Some(match &observed {
                Ok(rows) => rows.iter().find(|other| other.id == row.id && other.session.session_id == row.session.session_id)
                    .and_then(|other| other.provider_activity.clone()).unwrap_or_else(|| Read::Unknown {
                        what: "The owning runtime did not return turn activity for this exact session. Check provider sign-in and saved history before resubmitting input.".into(),
                    }),
                Err(error) => Read::Unreadable {
                    source: "provider turn observation".into(), reason: error.to_string(), error: Some(Box::new(error.body.clone())),
                },
            });
            row.background = se_core::ops::agent_state::host_background(row, &observed);
            if row.provider == se_types::Provider::Codex {
                row.codex_login = Some(match &observed {
                    Ok(rows) => rows
                        .iter()
                        .find(|other| other.id == row.id)
                        .and_then(|other| other.codex_login.clone())
                        .unwrap_or_else(|| Read::Unknown {
                            what: "The owning runtime did not report its Codex login.".into(),
                        }),
                    Err(error) => Read::Unreadable {
                        source: "Codex login".into(),
                        reason: error.to_string(),
                        error: Some(Box::new(error.body.clone())),
                    },
                });
            }
            return Ok(());
        }
        if row.provider == se_types::Provider::Acp {
            row.acp_runtime = Some(match &observed {
                Ok(rows) => rows.iter().find(|other| other.id == row.id && other.session.session_id == row.session.session_id)
                    .and_then(|other| other.acp_runtime.clone()).unwrap_or_else(|| Read::Unknown {
                        what: "The owning host did not return protocol facts for this exact saved session.".into(),
                    }),
                Err(error) => Read::Unreadable {
                    source: "ACP runtime observation".into(), reason: error.to_string(), error: Some(Box::new(error.body.clone())),
                },
            });
            row.background = se_core::ops::agent_state::host_background(row, &observed);
            return Ok(());
        }
        if !matches!(&row.grapt_binding, Some(Read::Present { .. })) {
            return Ok(());
        }
        row.grapt_runtime = Some(match &observed {
            Ok(rows) => rows
                .iter()
                .find(|other| {
                    other.id == row.id && other.session.session_id == row.session.session_id
                })
                .and_then(|other| other.grapt_runtime.clone())
                .unwrap_or_else(|| Read::Unknown {
                    what:
                        "The owning host did not return service facts for this exact saved session."
                            .into(),
                }),
            Err(error) => Read::Unreadable {
                source: "Grapt runtime observation".into(),
                reason: error.to_string(),
                error: Some(Box::new(error.body.clone())),
            },
        });
        if matches!(row.grapt_runtime, Some(Read::Present { .. }))
            && row.session.state == "stopped"
            && matches!(
                row.session.recorded_state.as_deref(),
                Some("ended" | "revoked")
            )
            && matches!(&row.session.process_state, Read::Present { value } if value == "exited")
            && let Ok(rows) = &observed
            && let Some(other) = rows.iter().find(|other| {
                other.id == row.id && other.session.session_id == row.session.session_id
            })
        {
            row.resume = other.resume.clone();
        }
        Ok(())
    };
    match &mut output {
        AnyOutput::AgentShow(value) => {
            if let Read::Present { value } = &mut value.value.agent {
                apply(value)?;
            }
        }
        AnyOutput::AgentList(value) => enrich_page(&mut value.value.page, &mut apply)?,
        AnyOutput::ProjectStatus(value) => {
            if let Some(page) = &mut value.value.agents {
                enrich_page(page, &mut apply)?;
            }
        }
        _ => (),
    }
    Ok(output)
}
pub(super) fn finish(prepared: Prepared, home: &std::path::Path) -> Result<AnyOutput> {
    let Prepared {
        mut output,
        plans,
        selected,
        deadline,
    } = prepared;
    if !selected {
        return Ok(output);
    }
    let mut observations = plans.into_iter();
    let mut pending = Vec::new();
    let status = matches!(output, AnyOutput::ProjectStatus(_));
    let mut apply = |row: &mut AgentRow| -> Result<()> {
        let plan = observations
            .next()
            .ok_or_else(|| scope::unreadable("agent observation", "prepared row is absent"))?;
        let plan = plan.with_command_home(home, se_host::state_files::machine_identity_in);
        let observation = se_host::observe_agent(
            if status {
                plan.with_status_attention()
            } else {
                plan
            },
            deadline,
        )?;
        pending.extend(observation.pending().cloned());
        observation.apply(row)
    };
    match &mut output {
        AnyOutput::ProjectStatus(value) => {
            if let Some(page) = &mut value.value.agents {
                enrich_page(page, &mut apply)?;
            }
            se_core::ops::status::pending_mail(&mut value.value);
            se_host::claude::bell::pending_status(home, &mut value.value);
            value.value.pending.extend(pending);
        }
        AnyOutput::AgentList(value) => enrich_page(&mut value.value.page, &mut apply)?,
        AnyOutput::AgentShow(value) => {
            if let Read::Present { value } = &mut value.value.agent {
                apply(value)?;
            }
        }
        _ => {
            return Err(scope::unreadable(
                "agent observation",
                "prepared output family changed",
            ));
        }
    }
    if observations.next().is_some() {
        return Err(scope::unreadable(
            "agent observation",
            "prepared rows were not all consumed",
        ));
    }
    let bytes = serde_json::to_vec(&output)
        .map_err(|error| scope::unreadable("observed agent response", &error.to_string()))?;
    if bytes.len() > se_host::client::wire::MAX_FRAME_BYTES {
        return Err(SeError::too_large(
            "complete observed agent response",
            se_host::client::wire::MAX_FRAME_BYTES,
            bytes.len(),
        ));
    }
    Ok(output)
}
fn enrich_page(
    page: &mut Page<AgentRow>,
    apply: &mut impl FnMut(&mut AgentRow) -> Result<()>,
) -> Result<()> {
    let mut rows = page.items().to_vec();
    for row in &mut rows {
        apply(row)?;
    }
    let fields = page.window().fields().cloned().ok_or_else(|| {
        scope::unreadable(
            "observed agent page",
            "producer response accounting is unavailable",
        )
    })?;
    *page = Page::fit(rows, fields, page.next().cloned(), |row| {
        row.resume_after.clone()
    })?;
    Ok(())
}
