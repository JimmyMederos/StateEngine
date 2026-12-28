//! Status construction for a measured absent store; it creates no identity or runtime.
use super::outputs::*;
use se_types::Read;
mod atlas;
pub use atlas::atlas_view;

/// Unread recipient mail is pending attention even when its process is live.
/// Use the measured agent page; status does not infer a wake or mark mail read.
pub fn pending_mail(output: &mut StatusOutput) {
    let Some(agents) = &output.agents else {
        return;
    };
    for agent in agents.items() {
        let Some(count) = agent.unread.filter(|count| *count > 0) else {
            continue;
        };
        let delivery = if agent.session.state == "running"
            && agent.session.surface.as_deref() == Some("window")
        {
            if agent.provider == se_types::Provider::Claude {
                "Automatic inbox wakeups are unavailable in attended Claude. Ask the agent in its window to read its StateEngine inbox."
            } else {
                "A running window does not confirm that a mail wake was received. Ask the agent in its window to read its StateEngine inbox."
            }
        } else {
            "Mail is waiting for the agent to read its StateEngine inbox; a process or mail notice does not mark it read."
        };
        let recovery = if agent.session.state == "never-launched" {
            "Launch this agent with the task: Read your StateEngine inbox and handle incoming mail."
        } else {
            "If it does not respond, stop and reopen the same conversation with the task: Read your StateEngine inbox and handle incoming mail."
        };
        let noun = if count == 1 { "message" } else { "messages" };
        output.pending.push(PendingFact {
            recovery: None,
            what: "unread agent mail".into(),
            since: None,
            detail: format!(
                "{} ({}) has {count} unread {noun}. {delivery} {recovery}",
                agent.name, agent.id,
            ),
        });
    }
}

/// The status scope of the Chief of Staff's coordination home.
pub const COORDINATION_HOME_SCOPE: &str = "coordination-home";

/// The coordination home is a registered row but never a repository, so its
/// status names that fact instead of refusing: Atlas is unavailable (MCP
/// discovery lists the Chief's toolset without Atlas tools) and the next step
/// reads the attached projects.
pub fn coordination_home(output: &mut StatusOutput) {
    output.scope = COORDINATION_HOME_SCOPE.into();
    output.project = Read::Absent {
        checked: "the coordination home is not a repository project".into(),
    };
    output.capture.state = "off".into();
    output.atlas.state = "unavailable".into();
    output.atlas.reason = Some("the coordination home has no repository to index".into());
    output.next = NextStep {
        text: "Read every attached project's captain, assignments and alerts (stateengine_chief_status).".into(),
        command: "se chief status".into(),
        argv: vec!["se".into(), "chief".into(), "status".into()],
    };
}

pub fn missing(home: String, generated_at: String, checked: String) -> StatusOutput {
    StatusOutput {
        repository_request: None,
        scope: "home".into(),
        generated_at,
        version: env!("CARGO_PKG_VERSION").into(),
        schema_version: None,
        supported_schema_version: None,
        schema_compatibility: None,
        setup: SetupView {
            state: SetupState::NotSetUp,
            home,
            reason: Some("StateEngine has not been initialized in this home.".into()),
        },
        runtime: RuntimeView {
            detachment_notice: None,
            state: "unknown".into(),
            detachment: None,
            host: None,
            process: None,
            generation: None,
            endpoint: None,
            version: None,
            observed_at: None,
            resources: None,
            resources_unavailable: None,
        },
        project: Read::Absent { checked },
        removal: None,
        principal: None,
        agents: None,
        inbox: InboxCounts {
            owner_unread: None,
            self_unread: None,
        },
        capture: CaptureView {
            state: "unknown".into(),
            last_turn_at: None,
        },
        atlas: AtlasView {
            state: "unknown".into(),
            reason: None,
            summary: None,
            history: "unavailable".into(),
        },
        pending: vec![],
        projects: None,
        chief: None,
        peers: None,
        next: NextStep {
            text: "Initialize this repository, then launch your first agent.".into(),
            command: "se init".into(),
            argv: vec!["se".into(), "init".into()],
        },
    }
}
