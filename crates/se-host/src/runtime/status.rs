//! Pure status rows are collected on the admission/planning snapshot.
use se_core::project_row::ProjectRow;
use se_core::{commit::Cx, ops::*, scope, store_error::store_error};
use se_store::{Actor, MailDirection, MessageQuery, Snapshot};
use se_types::{Read, Result};

pub(crate) fn prepare<S: Snapshot>(
    input: ProjectStatus,
    home: &std::path::Path,
    cx: &mut Cx<'_, S>,
) -> Result<AnyOutput> {
    if input.is_all() {
        whole_home(cx.admission)?;
    }
    let generated = receipt::timestamp(super::start::now_unix_micros()?)?;
    let mut status = se_core::ops::status::missing(
        home.display().to_string(),
        generated,
        "no project selected".into(),
    );
    status.setup.state = SetupState::Configured;
    status.setup.reason = None;
    status.repository_request = Some(input);
    project(&mut status, cx)?;
    Ok(status.into())
}

/// Only the Owner may summarize every project, and never through one of them.
fn whole_home(admission: &se_store::Admission) -> Result<()> {
    crate::harness_setup::live::require_owner(admission, "project.status --all")?;
    if admission.scope != se_store::Scope::Registry {
        return Err(se_types::SeError::invalid(
            "all",
            "no simultaneous project selector",
        ));
    }
    Ok(())
}

fn project<S: Snapshot>(output: &mut StatusOutput, cx: &mut Cx<'_, S>) -> Result<()> {
    let se_store::Scope::Project(project) = &cx.admission.scope else {
        return Ok(());
    };
    let record = scope::require_present(
        cx.read
            .project(project.clone())
            .map_err(|e| store_error(&e))?,
        "selected project",
        "Select an existing project in this data home.",
    )?;
    output.scope = "project".into();
    if let Some(removal) = project_remove::removed_view(&record)? {
        output.project = Read::Absent {
            checked: format!("project {} was removed", removal.project.name),
        };
        output.removal = Some(removal);
        output.capture.state = "off".into();
        output.atlas.state = "absent".into();
        return Ok(());
    }
    let (name, roots) =
        match se_core::project_row::read(&record).map_err(|why| error("selected project", why))? {
            ProjectRow::Repository { name, roots, .. } => (name, roots),
            // The rootless coordination home has no repository status of its own;
            // MCP discovery reads this to list the Chief's tools without Atlas.
            ProjectRow::CoordinationHome { .. } => {
                se_core::ops::status::coordination_home(output);
                return Ok(());
            }
            ProjectRow::Removed { .. } => {
                return Err(error(
                    "selected project",
                    "removed project metadata without its removal record",
                ));
            }
        };
    output.project = Read::Present {
        value: ProjectView {
            id: project.clone(),
            name: name.clone(),
            root: roots
                .first()
                .map(|root| root.path.to_local().map(|path| path.display().to_string()))
                .transpose()?
                .unwrap_or_default(),
            registered_at: receipt::timestamp(
                record
                    .original
                    .as_deref()
                    .unwrap_or(&record.current)
                    .recorded_at_us,
            )?,
            git: None,
        },
    };
    if matches!(cx.admission.actor, Actor::Guest) {
        output.next = guest_next();
        return Ok(());
    }
    let unread = cx
        .read
        .message_count(MessageQuery {
            sender: None,
            recipient: Some(cx.admission.actor.clone()),
            kind: None,
            unread_only: true,
            full_body: false,
            direction: MailDirection::OldestFirst,
        })
        .map_err(|e| store_error(&e))?;
    apply_actor_view(output, project, &name, unread, cx)?;
    output.agents = Some(
        se_core::ops::listing::agents(
            AgentList {
                limit: 100,
                cursor: None,
                include_temp: output
                    .repository_request
                    .as_ref()
                    .is_some_and(|request| request.include_temp),
                only_temp: false,
                only_active: false,
            },
            cx,
        )?
        .page,
    );
    output.next = agent_next();
    Ok(())
}

fn apply_actor_view<S: Snapshot>(
    output: &mut StatusOutput,
    project: &se_types::ProjectId,
    name: &str,
    unread: u64,
    cx: &mut Cx<'_, S>,
) -> Result<()> {
    match &cx.admission.actor {
        Actor::Remote(_) | Actor::Guest | Actor::Chief(_) => {
            return Err(se_types::SeError::invalid(
                "local status",
                "local human or agent authority",
            ));
        }
        Actor::Human(_) => output.inbox.owner_unread = Some(unread),
        Actor::Agent(agent) => {
            output.inbox.self_unread = Some(unread);
            if let Some(session) = &cx.admission.session {
                output.principal = Some(PrincipalView {
                    project: Named {
                        id: project.clone(),
                        name: name.to_owned(),
                    },
                    agent: receipt::named_agent(cx.read, agent)?,
                    session_id: session.clone(),
                });
            }
        }
    }
    Ok(())
}

fn guest_next() -> NextStep {
    NextStep {
        text: "Launch an agent to use identity-bound tools.".into(),
        command: "se launch AGENT".into(),
        argv: vec!["se".into(), "launch".into(), "AGENT".into()],
    }
}

fn agent_next() -> NextStep {
    NextStep {
        text: "Read this agent's saved state.".into(),
        command: "se agent show main".into(),
        argv: vec!["se".into(), "agent".into(), "show".into(), "main".into()],
    }
}

fn error(subject: &str, cause: impl std::fmt::Debug) -> se_types::SeError {
    scope::unreadable(subject, &format!("{cause:?}"))
}
