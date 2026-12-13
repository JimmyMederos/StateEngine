//! Rendering checks for ACP quota/rate-limit failures, sanitized refusal
//! command details, `se agent list` live ACP runtime, and unread inbox notes.
use se_core::ops::{
    AcpRuntimeView, AgentPage, AgentRow, AgentStateView, AnyOutput, ConversationView, Named,
    ProjectView, ResumeCommand, SessionView,
};
use se_types::{AgentId, ErrorBody, Page, ProjectId, Provider, Read, Remedy, Window};
use serde_json::json;

type Check = Result<(), Box<dyn std::error::Error>>;

fn acp_row(
    activity: &str,
    refusal: Option<&str>,
    failure: Option<ErrorBody>,
    state: &str,
    unread: u64,
) -> Result<AgentRow, Box<dyn std::error::Error>> {
    Ok(AgentRow {
        provider_settings: Default::default(),
        harness: Some("gemini".into()),
        harness_policy_notice: None,
        acp_runtime: Some(Read::Present {
            value: AcpRuntimeView {
                activity: activity.into(),
                phase_started_at: None,
                phase_seconds: Some(12),
                mode: None,
                last_permission_refusal: refusal.map(str::to_owned),
                provisional_reply: None,
                failure,
            },
        }),
        provider_activity: None,
        context: None,
        codex_login: None,
        id: AgentId::from_parts(1, [7; 10])?,
        name: "remover".into(),
        role: None,
        provider: Provider::Acp,
        model: None,
        profile: "default".into(),
        session: SessionView {
            state: "running".into(),
            recorded_state: Some("activated".into()),
            end_reason: None,
            process_state: Read::Present {
                value: "running".into(),
            },
            liveness: Read::Present {
                value: "live".into(),
            },
            transcript: Default::default(),
            session_id: None,
            launch_id: None,
            surface: Some("headless".into()),
            process: None,
            since: None,
            observed_at: None,
            containment: None,
            containment_cause: None,
        },
        conversation: ConversationView {
            id: Some("conv-1".into()),
            state: "saved".into(),
        },
        resume: ResumeCommand {
            ready: false,
            mode: "running".into(),
            reason: None,
            command: None,
            argv: None,
        },
        unread: Some(unread),
        last_activity_at: None,
        state: Some(AgentStateView {
            state: state.into(),
            since: None,
            elapsed_seconds: Some(12),
            waiting_on: None,
            review: None,
        }),
        working_note: None,
        background: None,
        grapt_binding: None,
        grapt_runtime: None,
        external_seat: None,
        ephemeral: false,
        retired: false,
        created_by: None,
        resume_after: None,
    })
}

#[test]
fn status_and_agent_list_surface_acp_failure_refusal_and_unread_note() -> Check {
    let mut err = se_core::scope::unreadable(
        "ACP operation",
        "usage, quota, or rate limit reached (agent returned protocol error -32603; original request is not replayed)",
    );
    err.body = err.body.with_remedy(Remedy {
        text: "Wait for your provider usage or rate limit to reset.".into(),
        command: Some(se_types::Cmd::Manual),
    });
    let row = acp_row(
        "usage-limit",
        Some(
            "The default preset runs only the project's detected test commands; this command was refused. Refused command: python -c 'print(1)'",
        ),
        Some(err.body),
        "attention",
        1,
    )?;

    let project_id = ProjectId::from_parts(1, [9; 10])?;
    let window: Window = serde_json::from_value(json!({
        "from": null,
        "to": null,
        "limit": 20,
        "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let page = Page::new(vec![row], window, None)?;

    // 1. `se status` human output
    let mut status =
        se_core::ops::status::missing("/home".into(), "2026-12-13T00:00:00Z".into(), "ok".into());
    status.setup.state = se_core::ops::SetupState::Configured;
    status.scope = "project".into();
    status.project = Read::Present {
        value: ProjectView {
            id: project_id.clone(),
            name: "demo".into(),
            root: "/repo".into(),
            registered_at: "2026-12-13T00:00:00Z".into(),
            git: None,
        },
    };
    status.agents = Some(page.clone());
    let mut status_buf = Vec::new();
    se_render::output(&AnyOutput::from(status), false, false, &mut status_buf)?;
    let status_text = String::from_utf8(status_buf)?;
    assert!(
        status_text.contains("Agent remover: needs attention for 12s — unread messages 1"),
        "{status_text}"
    );
    assert!(
        status_text.contains("Unread inbox: 1 message remains unread while needing attention"),
        "{status_text}"
    );
    assert!(
        status_text.contains("Agent activity: usage-limit"),
        "{status_text}"
    );
    assert!(
        status_text.contains("Refused command: python -c 'print(1)'"),
        "{status_text}"
    );
    assert!(
        status_text.contains("Protocol failed:")
            && status_text.contains("usage, quota, or rate limit reached"),
        "{status_text}"
    );
    assert!(
        status_text.contains("Recovery: Wait for your provider usage or rate limit to reset."),
        "{status_text}"
    );

    // 2. `se agent list` human output surfaces live ACP runtime too
    let agent_page = AgentPage {
        consistency: "live-keyset".into(),
        project: Named {
            id: project_id,
            name: "demo".into(),
        },
        page,
    };
    let mut list_buf = Vec::new();
    se_render::output(&AnyOutput::from(agent_page), false, false, &mut list_buf)?;
    let list_text = String::from_utf8(list_buf)?;
    assert!(
        list_text.contains("Agent activity: usage-limit"),
        "{list_text}"
    );
    assert!(
        list_text.contains("Protocol failed:")
            && list_text.contains("usage, quota, or rate limit reached"),
        "{list_text}"
    );
    Ok(())
}
