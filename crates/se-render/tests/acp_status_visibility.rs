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
                silent_seconds: None,
                stderr_warning: None,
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
            recovery: None,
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
            permission_profile: None,
        },
        conversation: ConversationView {
            id: Some("conv-1".into()),
            state: "saved".into(),
        },
        resume: ResumeCommand {
            recovery: None,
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
        last_reply: None,
        background: None,
        grapt_binding: None,
        grapt_runtime: None,
        external_seat: None,
        ephemeral: false,
        idle_ttl_seconds: None,
        creator_session_id: None,
        retired: false,
        moved: None,
        created_by: None,
        pending_approvals: Vec::new(),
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
            "The locked preset allows reads and searches only; this command was refused. Refused command: python -c 'print(1)'",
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

#[test]
fn stuck_warning_silence_and_resume_fallback_render_cleanly() -> Check {
    let project_id = ProjectId::from_parts(1, [9; 10])?;
    let window: Window = serde_json::from_value(json!({
        "from": null,
        "to": null,
        "limit": 20,
        "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let mut stuck = acp_row("working", None, None, "attention", 0)?;
    if let Some(Read::Present { value }) = &mut stuck.acp_runtime {
        value.mode = Some("default".into());
        value.silent_seconds = Some(245);
        value.stderr_warning = Some(se_core::ops::AcpStderrWarning {
            category: "usage-limit".into(),
            summary: "usage, quota, or rate limit reached".into(),
        });
    }
    stuck.resume = ResumeCommand {
        recovery: None,
        ready: false,
        mode: "unavailable".into(),
        reason: Some("No captured conversation is available.".into()),
        command: None,
        argv: None,
    };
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
    status.agents = Some(Page::new(vec![stuck], window, None)?);
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(status), false, false, &mut buf)?;
    let text = String::from_utf8(buf)?;
    assert!(
        text.contains("Provider mode: default (provider's internal mode, not StateEngine preset)"),
        "{text}"
    );
    assert!(
        text.contains("Provider warning: usage, quota, or rate limit reached"),
        "{text}"
    );
    assert!(
        text.contains("Silence: no provider events for 4m 5s"),
        "{text}"
    );
    assert!(
        !text.contains("Resolve the issue above"),
        "fallback must not reference a nonexistent issue line:
{text}"
    );

    let event = se_core::ops::EventOutput::Present(se_core::ops::HistoryEvent {
        event_id: se_types::EventId::from_parts(1_700_000_000_000, [8; 10])?,
        position: se_types::Cursor::new("1")?,
        recorded_at: "2026-12-13T00:00:00Z".into(),
        project: Named {
            id: project_id,
            name: "demo".into(),
        },
        actor: se_types::ActorRef {
            kind: "agent".into(),
            id: "ag_test".into(),
            name: "remover".into(),
        },
        writer: se_types::Writer::Direct,
        read_at: se_types::Cursor::new("1")?,
        kind: "transcript.event".into(),
        payload: json!({
            "session_id": "ses_test",
            "metadata": {
                "kind": "acp-permission-refusal",
                "message": "The locked preset allows reads and searches only. Refused command: rm -rf /tmp/x"
            }
        }),
    });
    let mut ev_buf = Vec::new();
    se_render::output(&AnyOutput::from(event), false, false, &mut ev_buf)?;
    let ev_text = String::from_utf8(ev_buf)?;
    assert!(
        ev_text.contains("Permission refused")
            && ev_text.contains("Refused command: rm -rf /tmp/x"),
        "{ev_text}"
    );
    Ok(())
}

#[test]
fn permission_refusal_shows_on_agent_line_while_live_and_after_stop() -> Check {
    let project_id = ProjectId::from_parts(1, [10; 10])?;
    let window: Window = serde_json::from_value(json!({
        "from": null,
        "to": null,
        "limit": 20,
        "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let reason = "The locked preset allows reads and searches only. Refused command: rm -rf /tmp/x";
    let live = acp_row("idle", Some(reason), None, "idle", 0)?;
    let mut stopped = acp_row("idle", None, None, "stopped", 0)?;
    stopped.name = "finished".into();
    stopped.acp_runtime = None;
    stopped.session.state = "stopped".into();
    let mut rec = se_core::ops::transcript::Record::new("acp-permission-refusal", None);
    rec.message = Some(reason.into());
    stopped.session.transcript.transcript_events = Read::Present {
        value: vec![se_core::ops::transcript::TranscriptEvent {
            event_id: se_types::EventId::from_parts(1_700_000_000_000, [11; 10])?,
            session_id: se_types::SessionId::from_parts(1_700_000_000_000, [12; 10])?,
            record: rec,
        }],
    };
    let mut clean = acp_row("idle", None, None, "idle", 0)?;
    clean.name = "clean".into();
    // Simulate a live agent that had a refusal on an earlier turn and then
    // moved on to a clean turn (so `last_permission_refusal` was cleared).
    let mut moved_on = acp_row("idle", None, None, "idle", 0)?;
    moved_on.name = "moved-on".into();
    let mut old_rec = se_core::ops::transcript::Record::new("acp-permission-refusal", None);
    old_rec.message = Some("old turn refusal".into());
    moved_on.session.transcript.transcript_events = Read::Present {
        value: vec![se_core::ops::transcript::TranscriptEvent {
            event_id: se_types::EventId::from_parts(1_700_000_000_000, [13; 10])?,
            session_id: se_types::SessionId::from_parts(1_700_000_000_000, [14; 10])?,
            record: old_rec,
        }],
    };

    let mut status =
        se_core::ops::status::missing("/home".into(), "2026-12-13T00:00:00Z".into(), "ok".into());
    status.setup.state = se_core::ops::SetupState::Configured;
    status.scope = "project".into();
    status.project = Read::Present {
        value: ProjectView {
            id: project_id,
            name: "demo".into(),
            root: "/repo".into(),
            registered_at: "2026-12-13T00:00:00Z".into(),
            git: None,
        },
    };
    status.agents = Some(Page::new(
        vec![live, stopped, clean, moved_on],
        window,
        None,
    )?);
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(status), false, false, &mut buf)?;
    let text = String::from_utf8(buf)?;
    assert!(
        text.contains("Agent remover: idle for 12s — unread messages 0 — tool request refused"),
        "live agent header must show refusal tag:\n{text}"
    );
    assert!(
        text.contains("Agent finished: stopped for 12s — unread messages 0 — tool request refused"),
        "stopped agent header must retain refusal tag:\n{text}"
    );
    assert!(
        text.contains("Agent clean: idle for 12s — unread messages 0\n"),
        "clean agent header must not show refusal tag:\n{text}"
    );
    assert!(
        text.contains("Agent moved-on: idle for 12s — unread messages 0\n")
            && !text.contains("old turn refusal"),
        "live agent after a clean turn must not show stale refusal:\n{text}"
    );
    assert_eq!(
        text.matches("Tool request refused:").count(),
        2,
        "expected exactly one detail line per refusing agent (no duplicate for live):\n{text}"
    );
    Ok(())
}

#[test]
fn render_permission_approved_and_host_notice_sender_label() -> Check {
    let project_id = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
    let approval_ev = se_core::ops::EventOutput::Present(se_core::ops::HistoryEvent {
        event_id: se_types::EventId::from_parts(1_700_000_000_000, [9; 10])?,
        position: se_types::Cursor::new("1")?,
        recorded_at: "2026-12-14T18:00:00Z".into(),
        project: Named {
            id: project_id,
            name: "demo".into(),
        },
        actor: se_types::ActorRef {
            kind: "agent".into(),
            id: "ag_test".into(),
            name: "helper".into(),
        },
        writer: se_types::Writer::Direct,
        read_at: se_types::Cursor::new("1")?,
        kind: "transcript.event".into(),
        payload: json!({
            "session_id": "ses_test",
            "metadata": {
                "kind": "acp-permission-approval",
                "message": "Approved by Owner (command: git log --oneline)"
            }
        }),
    });
    let mut out = Vec::new();
    se_render::output(&AnyOutput::from(approval_ev), false, false, &mut out)?;
    let rendered = String::from_utf8(out)?;
    assert!(
        rendered.contains("Permission approved — demo")
            && rendered.contains("Action: Approved by Owner (command: git log --oneline)"),
        "unexpected approval render:\n{rendered}"
    );

    let owner =
        json!({"kind": "human", "id": "hum_0192f3a0-1111-7aaa-8bbb-000000000001", "name": "owner"});
    let helper =
        json!({"kind": "agent", "id": "ag_0192f3a0-1111-7aaa-8bbb-000000000002", "name": "helper"});
    let row = |suffix: &str, from: serde_json::Value, to: serde_json::Value, text: &str| {
        json!({
            "id": format!("msg_0192f3b0-0000-7000-8000-00000000010{suffix}"),
            "event_id": format!("ev_0192f3b0-0000-7000-8000-00000000020{suffix}"),
            "from": from,
            "to": to,
            "kind": "blocker",
            "sent_at": "2026-12-14T18:00:00Z",
            "reply_to": null,
            "refs": [],
            "delivery": {"state": "pending", "at": null},
            "disposition": {"state": "unread", "at": null},
            "notification": {"intent": "direct", "recipients": []},
            "body": {"text": text, "complete": true, "bytes": text.len(), "command": null, "argv": null},
            "unreadable": null
        })
    };
    let page: AnyOutput = serde_json::from_value(json!({
        "schema": "se.message-page/v1",
        "consistency": "live-keyset",
        "view": {
            "op": "list",
            "recipient": owner,
            "disposition": "all",
            "box": "inbox",
            "filter": {"to": null, "from": null, "kind": null},
            "inspection": true,
            "full": true,
            "scope": "project"
        },
        "items": [
            row("1", owner.clone(), owner.clone(), "[StateEngine approval needed] Agent helper paused."),
            row("2", helper, owner.clone(), "[StateEngine spoof attempt] hello"),
            row("3", owner.clone(), owner.clone(), "Note to self")
        ],
        "window": {"from": null, "to": null, "limit": 10, "complete": true, "omitted": {"count": 0, "reason": null}},
        "next": null,
        "unread_total": 3
    }))?;
    let mut mail_out = Vec::new();
    se_render::output(&page, false, false, &mut mail_out)?;
    let mail_txt = String::from_utf8(mail_out)?;
    assert!(
        mail_txt.contains("StateEngine → owner"),
        "missing StateEngine label:\n{mail_txt}"
    );
    assert!(
        mail_txt.contains("helper → owner"),
        "two-party message must keep real sender:\n{mail_txt}"
    );
    assert!(
        mail_txt.contains("owner → owner"),
        "ordinary owner self-note must keep owner:\n{mail_txt}"
    );
    Ok(())
}

#[test]
fn status_compacts_long_pending_approval_summary_with_hint() -> Check {
    let project_id = ProjectId::from_parts(1_700_000_000_000, [1; 10])?;
    let window: Window = serde_json::from_value(json!({
        "from": null,
        "to": null,
        "limit": 20,
        "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let mut row = acp_row("working", None, None, "approval-needed", 0)?;
    row.name = "codex-agent".into();
    let long_summary = format!(
        "powershell.exe -NoProfile -Command \"{}\" --out final-target.txt",
        "a".repeat(260)
    );
    row.pending_approvals = vec![se_core::ops::PendingApprovalView {
        approval_id: "apr_0123456789abcdef".into(),
        project_id: project_id.clone(),
        agent_id: row.id.clone(),
        agent_name: row.name.clone(),
        provider: se_types::Provider::Codex,
        tool: "command".into(),
        summary: long_summary,
        summary_complete: true,
        request: None,
        request_complete: false,
        grant: Some(se_core::ops::ApprovalGrant::ONE_CALL),
        requested_at: "2026-12-14T18:00:00Z".into(),
        requested_at_us: 1_797_271_200_000_000,
    }];
    let mut status =
        se_core::ops::status::missing("/home".into(), "2026-12-14T18:00:00Z".into(), "ok".into());
    status.setup.state = se_core::ops::SetupState::Configured;
    status.scope = "project".into();
    status.project = Read::Present {
        value: ProjectView {
            id: project_id,
            name: "demo".into(),
            root: "/repo".into(),
            registered_at: "2026-12-14T18:00:00Z".into(),
            git: None,
        },
    };
    status.agents = Some(Page::new(vec![row], window, None)?);
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(status), false, false, &mut buf)?;
    let text = String::from_utf8(buf)?;
    assert!(
        text.contains("... (run `se approve` for full details)"),
        "long pending approval in status should show hint:
{text}"
    );
    Ok(())
}

#[test]
fn live_profile_mismatch_renders_on_show_status_and_list() -> Check {
    use se_core::ops::AgentStatusOutput;

    let mut row = acp_row("idle", None, None, "idle", 0)?;
    row.profile = "locked".into();
    row.session.permission_profile = Some(Read::Present {
        value: "full".into(),
    });

    let project_id = ProjectId::from_parts(1, [2; 10])?;
    let window: Window = serde_json::from_value(json!({
        "from": null,
        "to": null,
        "limit": 20,
        "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let page = Page::new(vec![row.clone()], window, None)?;

    let show_out: AnyOutput = AgentStatusOutput {
        agent: Read::Present { value: row.clone() },
    }
    .into();
    let mut buf = Vec::new();
    se_render::output(&show_out, false, false, &mut buf)?;
    let show_text = String::from_utf8(buf)?;
    assert!(
        show_text.contains(
            "Permission profile: locked (applies at next launch; the running session is still full)"
        ),
        "agent show missing live mismatch note:\n{show_text}"
    );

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
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(status), false, false, &mut buf)?;
    let status_text = String::from_utf8(buf)?;
    assert!(
        status_text.contains(
            "Permission profile: locked (applies at next launch; the running session is still full)"
        ),
        "status missing live mismatch note:\n{status_text}"
    );

    let list_out: AnyOutput = AgentPage {
        consistency: "live-keyset".into(),
        project: Named {
            id: project_id,
            name: "demo".into(),
        },
        page,
    }
    .into();
    let mut buf = Vec::new();
    se_render::output(&list_out, false, false, &mut buf)?;
    let list_text = String::from_utf8(buf)?;
    assert!(
        list_text.contains(
            "saved profile locked (applies at next launch; the running session is still full)"
        ),
        "agent list missing live mismatch note:\n{list_text}"
    );

    Ok(())
}

#[test]
fn recovered_unreadable_and_stopped_profile_rendering() -> Check {
    use se_core::ops::AgentStatusOutput;

    let mut row = acp_row("idle", None, None, "idle", 0)?;
    row.profile = "locked".into();
    let mut recovered = row.clone();
    recovered.session.permission_profile = Some(Read::Unknown {
        what: "recovered".into(),
    });
    let mut buf = Vec::new();
    se_render::output(
        &AnyOutput::from(AgentStatusOutput {
            agent: Read::Present { value: recovered },
        }),
        false,
        false,
        &mut buf,
    )?;
    let recovered_text = String::from_utf8(buf)?;
    assert!(
        recovered_text.contains("launch-time profile unrecorded")
            && recovered_text.contains("keeps its launch-time permissions until restarted"),
        "recovered session must disclose unknown launch-time profile:\n{recovered_text}"
    );

    let mut unreadable = row.clone();
    unreadable.session.permission_profile = Some(Read::Unreadable {
        source: "active session profile".into(),
        reason: "poisoned".into(),
        error: None,
    });
    let mut buf = Vec::new();
    se_render::output(
        &AnyOutput::from(AgentStatusOutput {
            agent: Read::Present { value: unreadable },
        }),
        false,
        false,
        &mut buf,
    )?;
    let unreadable_text = String::from_utf8(buf)?;
    assert!(
        unreadable_text.contains("running session profile unreadable"),
        "unreadable live profile must be disclosed:\n{unreadable_text}"
    );

    let mut stopped = row;
    stopped.session.state = "stopped".into();
    let stopped_out: AnyOutput = AgentStatusOutput {
        agent: Read::Present { value: stopped },
    }
    .into();
    let mut buf = Vec::new();
    se_render::output(&stopped_out, false, false, &mut buf)?;
    let stopped_text = String::from_utf8(buf)?;
    assert!(
        !stopped_text.contains("applies at next launch"),
        "stopped agent must not show live mismatch note:\n{stopped_text}"
    );
    Ok(())
}

#[test]
fn config_set_receipt_renders_live_session_profile_notes() -> Check {
    use se_core::ops::AgentConfigReceipt;
    use se_types::{
        CommitState, ConfigPreviousSource, ConfigPreviousValue, ConfigStorage, EventId,
        IdempotencyKey, ReceiptAuthority, WriteReceipt, Writer,
    };

    let mut receipt = AgentConfigReceipt {
        commit: WriteReceipt {
            event_id: EventId::from_parts(1, [3; 10])?,
            idempotency_key: IdempotencyKey::new("cfg-mismatch")?,
            state: CommitState::Committed,
            recorded_at: "2026-01-01T00:00:00Z".into(),
            writer: Writer::Host {
                host_generation: "1".into(),
            },
        },
        storage: ConfigStorage::AgentRecord,
        project: Named {
            id: ProjectId::from_parts(1, [2; 10])?,
            name: "demo".into(),
        },
        agent: Named {
            id: AgentId::from_parts(1, [7; 10])?,
            name: "main".into(),
        },
        key: "agent.main.profile".into(),
        previous: ConfigPreviousValue {
            value: json!("full"),
            source: ConfigPreviousSource::Stored,
        },
        value: json!("locked"),
        revision: 2,
        current_revision: 2,
        authority: ReceiptAuthority {
            guard: None,
            limit: "test".into(),
        },
        active_session_profile: Some(Read::Present {
            value: "full".into(),
        }),
    };
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(receipt.clone()), false, false, &mut buf)?;
    let cfg_text = String::from_utf8(buf)?;
    assert!(
        cfg_text.contains("Applies at next launch; the running session is still full."),
        "config set missing running-session note:\n{cfg_text}"
    );

    receipt.active_session_profile = Some(Read::Unknown {
        what: "recovered".into(),
    });
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(receipt.clone()), false, false, &mut buf)?;
    let unknown_text = String::from_utf8(buf)?;
    assert!(
        unknown_text.contains("keeps its launch-time permissions until restarted"),
        "config set unknown live profile should explain restart:\n{unknown_text}"
    );

    receipt.active_session_profile = Some(Read::Unreadable {
        source: "active session profile".into(),
        reason: "poisoned".into(),
        error: None,
    });
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(receipt.clone()), false, false, &mut buf)?;
    let unreadable_text = String::from_utf8(buf)?;
    assert!(
        unreadable_text.contains("running session profile is unreadable"),
        "config set unreadable live profile must be disclosed:\n{unreadable_text}"
    );

    receipt.active_session_profile = Some(Read::Present {
        value: "locked".into(),
    });
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(receipt.clone()), false, false, &mut buf)?;
    let same_text = String::from_utf8(buf)?;
    assert!(
        !same_text.contains("Applies at next launch"),
        "matching live profile should omit mismatch note:\n{same_text}"
    );

    receipt.active_session_profile = Some(Read::Present {
        value: "full".into(),
    });
    let mut replayed = receipt.clone();
    replayed.commit.state = CommitState::Replayed;
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(replayed), false, false, &mut buf)?;
    assert!(
        !String::from_utf8(buf)?.contains("Applies at next launch"),
        "replayed receipt must omit next-launch note"
    );
    receipt.current_revision = 3;
    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(receipt), false, false, &mut buf)?;
    assert!(
        !String::from_utf8(buf)?.contains("Applies at next launch"),
        "superseded receipt must omit next-launch note"
    );
    Ok(())
}

#[test]
fn pending_approvals_include_home_when_rendered_via_output_at() -> Check {
    use se_core::ops::AgentStatusOutput;
    use std::path::Path;

    let project_id = ProjectId::from_parts(1_700_000_000_000, [4; 10])?;
    let window: Window = serde_json::from_value(json!({
        "from": null,
        "to": null,
        "limit": 20,
        "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let mut row = acp_row("working", None, None, "approval-needed", 0)?;
    row.name = "helper".into();
    row.pending_approvals = vec![se_core::ops::PendingApprovalView {
        approval_id: "apr_abcdef0123456789".into(),
        project_id: project_id.clone(),
        agent_id: row.id.clone(),
        agent_name: row.name.clone(),
        provider: se_types::Provider::Acp,
        tool: "command".into(),
        summary: format!("run {}", "x".repeat(260)),
        summary_complete: false,
        request: None,
        request_complete: false,
        grant: Some(se_core::ops::ApprovalGrant::ONE_CALL),
        requested_at: "2026-12-14T18:00:00Z".into(),
        requested_at_us: 1_797_271_200_000_000,
    }];
    let custom_home = Path::new("/tmp/custom-se-home");
    let mut status = se_core::ops::status::missing(
        custom_home.display().to_string(),
        "2026-12-14T18:00:00Z".into(),
        "ok".into(),
    );
    status.setup.state = se_core::ops::SetupState::Configured;
    status.scope = "project".into();
    status.project = Read::Present {
        value: ProjectView {
            id: project_id,
            name: "demo".into(),
            root: "/repo".into(),
            registered_at: "2026-12-14T18:00:00Z".into(),
            git: None,
        },
    };
    status.agents = Some(Page::new(vec![row.clone()], window, None)?);

    let mut status_buf = Vec::new();
    se_render::output_at(
        &AnyOutput::from(status),
        false,
        false,
        custom_home,
        None,
        &mut status_buf,
    )?;
    let status_text = String::from_utf8(status_buf)?;
    let expected_prefix = se_core::ops::AgentCommand::se_prefix(Some(custom_home));
    assert!(
        status_text.contains(&format!("Run: {expected_prefix} approve apr_abcdef0123456789  |  {expected_prefix} deny apr_abcdef0123456789"))
            && status_text.contains(&format!("... (run `{expected_prefix} approve` for full details)")),
        "status output_at must include exact --home prefix on approval commands:\n{status_text}"
    );

    let mut show_buf = Vec::new();
    se_render::output_at(
        &AnyOutput::from(AgentStatusOutput {
            agent: Read::Present { value: row },
        }),
        false,
        false,
        custom_home,
        None,
        &mut show_buf,
    )?;
    let show_text = String::from_utf8(show_buf)?;
    assert!(
        show_text.contains(&format!("Run: {expected_prefix} approve apr_abcdef0123456789  |  {expected_prefix} deny apr_abcdef0123456789")),
        "agent show output_at must include exact --home prefix on approval commands:\n{show_text}"
    );
    Ok(())
}

#[test]
fn idle_agent_status_distinguishes_question_from_finished_and_sanitizes_reply() -> Check {
    use se_core::ops::LastReplyView;

    let mut asking = acp_row("idle", None, None, "idle", 0)?;
    asking.name = "asker".into();
    asking.last_reply = Some(Read::Present {
        value: LastReplyView {
            text: "Should I keep the \x1b[31mlegacy\x1b[0m flag?".into(),
            truncated: true,
            ends_with_question: true,
            saved_at: "2026-01-01T00:00:00Z".into(),
        },
    });

    let mut finished = acp_row("idle", None, None, "idle", 0)?;
    finished.id = AgentId::from_parts(2, [8; 10])?;
    finished.name = "finisher".into();
    finished.last_reply = Some(Read::Present {
        value: LastReplyView {
            text: "All 11 tests pass.".into(),
            truncated: false,
            ends_with_question: false,
            saved_at: "2026-01-01T00:00:00Z".into(),
        },
    });

    let mut working = acp_row("working", None, None, "working", 0)?;
    working.id = AgentId::from_parts(3, [9; 10])?;
    working.name = "worker".into();
    working.last_reply = asking.last_reply.clone();

    let window: Window = serde_json::from_value(json!({
        "from": null,
        "to": null,
        "limit": 20,
        "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let mut status =
        se_core::ops::status::missing("/home".into(), "2026-12-13T00:00:00Z".into(), "ok".into());
    status.setup.state = se_core::ops::SetupState::Configured;
    status.scope = "project".into();
    status.project = Read::Present {
        value: ProjectView {
            id: ProjectId::from_parts(1, [9; 10])?,
            name: "demo".into(),
            root: "/repo".into(),
            registered_at: "2026-12-13T00:00:00Z".into(),
            git: None,
        },
    };
    status.agents = Some(Page::new(vec![asking, finished, working], window, None)?);

    let mut buf = Vec::new();
    se_render::output(&AnyOutput::from(status), false, false, &mut buf)?;
    let rendered = String::from_utf8(buf)?;
    assert!(
        rendered.contains("Agent asker: idle (asked a question) for 12s")
            && rendered.contains("Last reply (question): … Should I keep the")
            && rendered.contains("legacy")
            && rendered.contains("flag?")
            && !rendered.contains('\x1b'),
        "idle asking agent should be clearly labeled and sanitized:\n{rendered}"
    );
    assert!(
        rendered.contains("Agent finisher: idle for 12s")
            && rendered.contains("Last reply: All 11 tests pass.\n")
            && !rendered.contains("Agent finisher: idle (asked a question)"),
        "idle finished agent should show plain idle + Last reply:\n{rendered}"
    );
    let worker_section = rendered
        .split("Agent worker:")
        .nth(1)
        .ok_or("missing worker section")?;
    assert!(
        !worker_section.contains("Last reply"),
        "working agent must not display stale idle Last reply:\n{worker_section}"
    );
    Ok(())
}

/// Protects: the Owner reads that a yes outlasts one call before giving it.
#[test]
fn the_approval_list_says_when_a_yes_lasts_for_the_turn() -> Result<(), Box<dyn std::error::Error>>
{
    use se_core::ops::ApprovalGrant;
    let mut item: se_core::ops::PendingApprovalView = serde_json::from_value(json!({
        "approval_id": "apr_0123456789abcdef",
        "project_id": se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
        "agent_id": se_types::AgentId::from_parts(1_700_000_000_000, [3; 10])?,
        "agent_name": "helper", "provider": "codex", "tool": "permissions",
        "summary": "network=enabled", "summary_complete": true,
        "requested_at": "2026-12-14T18:00:00Z", "requested_at_us": 1}))?;
    for (grant, lasts) in [
        (None, false),
        (Some(ApprovalGrant::ONE_CALL), false),
        (Some(ApprovalGrant::PERMISSIONS_FOR_TURN), true),
    ] {
        item.grant = grant;
        let mut out = Vec::new();
        se_render::approval::pending(&item, std::path::Path::new("/tmp/h"), &mut out)?;
        let out = String::from_utf8(out)?;
        assert_eq!(out.contains("rest of the agent's turn"), lasts, "{out}");
    }
    Ok(())
}

/// Protects: the Owner reads that a request held control characters, also when
/// its one line shows all of it.
#[test]
fn the_approval_list_says_when_characters_were_escaped() -> Check {
    let mut item: se_core::ops::PendingApprovalView = serde_json::from_value(json!({
        "approval_id": "apr_0123456789abcdef",
        "project_id": se_types::ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
        "agent_id": se_types::AgentId::from_parts(1_700_000_000_000, [3; 10])?,
        "agent_name": "helper", "provider": "codex", "tool": "command",
        "summary": "ls \\u{1b}", "summary_complete": true,
        "requested_at": "2026-12-14T18:00:00Z", "requested_at_us": 1}))?;
    for (escaped, complete) in [(false, true), (true, true), (true, false)] {
        item.summary_complete = complete;
        item.request = Some(se_core::ops::RedactedToolRequest {
            terminal_escaped: escaped,
            ..Default::default()
        });
        let mut out = Vec::new();
        se_render::approval::pending(&item, std::path::Path::new("/tmp/h"), &mut out)?;
        let out = String::from_utf8(out)?;
        assert_eq!(out.contains("control or invisible"), escaped, "{out}");
    }
    Ok(())
}
