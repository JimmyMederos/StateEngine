use se_core::ops::{AnyOutput, RemoteWatchOutput};
use se_types::{
    AgentId, Cursor, Omission, ProjectId,
    remote::{RemoteCursorSet, RemoteTarget},
};

fn cursor_set(seed: u8, token_len: usize) -> Result<RemoteCursorSet, Box<dyn std::error::Error>> {
    let durable = Cursor::new("d".repeat(token_len))?;
    let live = Cursor::new("l".repeat(token_len))?;
    Ok(RemoteCursorSet {
        target: RemoteTarget {
            project: ProjectId::from_parts(1_700_000_000_000, [seed; 10])?,
            agent: AgentId::from_parts(1_700_000_000_000, [seed.wrapping_add(10); 10])?,
        },
        durable: Some(durable),
        live: Some(live),
    })
}

fn render(cursors: Vec<RemoteCursorSet>, json: bool) -> Result<String, Box<dyn std::error::Error>> {
    let output: AnyOutput = RemoteWatchOutput {
        observation_clock: None,
        records: Vec::new(),
        cursors,
        complete: true,
        omitted_records: Omission::None,
        reset_required: false,
    }
    .into();
    let mut buf = Vec::new();
    se_render::output(&output, json, false, &mut buf)?;
    Ok(String::from_utf8(buf)?)
}

#[test]
fn human_watch_omits_raw_cursor_blob_while_json_keeps_cursors()
-> Result<(), Box<dyn std::error::Error>> {
    let single = vec![cursor_set(1, 256)?];
    let human_single = render(single.clone(), false)?;
    assert!(
        human_single.contains("Watch cursor retained (1 target"),
        "{human_single}"
    );
    assert!(human_single.contains("--json"), "{human_single}");
    assert!(!human_single.contains("wc1."), "{human_single}");
    assert!(
        !human_single.contains("Continue with --cursors"),
        "{human_single}"
    );
    assert!(!human_single.contains(&"d".repeat(64)), "{human_single}");

    let json_single: serde_json::Value = serde_json::from_str(&render(single, true)?)?;
    let cursors = json_single["cursors"]
        .as_array()
        .ok_or("missing cursors array in JSON watch output")?;
    assert_eq!(cursors.len(), 1);
    assert_eq!(
        cursors[0]["durable"].as_str(),
        Some("d".repeat(256).as_str())
    );
    assert_eq!(cursors[0]["live"].as_str(), Some("l".repeat(256).as_str()));

    let human_multi = render(vec![cursor_set(1, 128)?, cursor_set(2, 128)?], false)?;
    assert!(
        human_multi.contains("Watch cursors retained (2 targets"),
        "{human_multi}"
    );
    assert!(!human_multi.contains("wc1."), "{human_multi}");

    let human_empty = render(Vec::new(), false)?;
    assert!(
        human_empty.contains("Disconnect leaves agents working."),
        "{human_empty}"
    );
    assert!(!human_empty.contains("Watch cursor"), "{human_empty}");
    Ok(())
}

fn sample_watch_snapshot(
    target: &RemoteTarget,
    session: &se_types::SessionId,
    lifecycle: &se_types::LifecycleId,
) -> Result<Box<se_types::remote::RemoteListResult>, Box<dyn std::error::Error>> {
    use se_types::{
        Page, Provider, Read, Window,
        remote::{
            RemoteAgentStatus, RemoteAgentView, RemoteListBody, RemoteListResult, RemoteResponse,
        },
    };
    let window: Window = serde_json::from_value(serde_json::json!({
        "from": null, "to": null, "limit": 20, "complete": true,
        "omitted": {"count": 0, "reason": null}
    }))?;
    let row = RemoteAgentView {
        target: target.clone(),
        project_name: "demo".into(),
        agent_name: "worker".into(),
        provider: Provider::Claude,
        status: Read::Present {
            value: RemoteAgentStatus::Running {
                session: session.clone(),
                lifecycle: lifecycle.clone(),
            },
        },
        pending: Read::Present { value: 2 },
        pending_approvals: None,
    };
    Ok(Box::new(RemoteResponse {
        schema: RemoteListResult::SCHEMA.into(),
        body: RemoteListBody {
            agents: Page::new(vec![row], window, None)?,
        },
    }))
}

fn truncated_durable_preview(
    full: &str,
) -> Result<se_types::remote::RemotePreview, Box<dyn std::error::Error>> {
    let mut end = full.len().min(512);
    while !full.is_char_boundary(end) {
        end -= 1;
    }
    let omitted = full.len() - end;
    let count = std::num::NonZeroU64::new(omitted as u64).ok_or("expected omitted bytes")?;
    Ok(se_types::remote::RemotePreview {
        text: full[..end].to_owned(),
        complete: false,
        omitted_utf8_bytes: Omission::Known {
            count,
            reason: se_types::OmissionReason::Budget,
        },
    })
}

fn sample_durable_records(
    target: &RemoteTarget,
    session: se_types::SessionId,
    lifecycle: se_types::LifecycleId,
    msg_id: &se_types::MessageId,
    cursor: &Cursor,
) -> Result<Vec<se_types::remote::RemoteWatchRecord>, Box<dyn std::error::Error>> {
    use se_types::remote::{
        RemoteAgentStatus, RemoteDeliveryState, RemoteDurableEvent, RemoteTurnRole,
        RemoteWatchRecord,
    };
    let notice = se_core::mail_notice::render(
        "notice-0123456789abcdef0123456789abcdef",
        "[{\"from\":\"owner\"}]",
        Some(0),
    );
    Ok(vec![
        RemoteWatchRecord::Durable {
            target: target.clone(),
            cursor: cursor.clone(),
            event: RemoteDurableEvent::Status {
                status: RemoteAgentStatus::Running { session, lifecycle },
            },
        },
        RemoteWatchRecord::Durable {
            target: target.clone(),
            cursor: cursor.clone(),
            event: RemoteDurableEvent::Message {
                message: msg_id.clone(),
                delivery: RemoteDeliveryState::Delivered,
            },
        },
        RemoteWatchRecord::Durable {
            target: target.clone(),
            cursor: cursor.clone(),
            event: RemoteDurableEvent::Turn {
                item_id: "turn-notice".into(),
                role: RemoteTurnRole::User,
                preview: truncated_durable_preview(&notice)?,
            },
        },
        RemoteWatchRecord::Durable {
            target: target.clone(),
            cursor: cursor.clone(),
            event: RemoteDurableEvent::Turn {
                item_id: "turn-reply".into(),
                role: RemoteTurnRole::Assistant,
                preview: truncated_durable_preview(&"r".repeat(600))?,
            },
        },
    ])
}

fn sample_live_and_gap_records(
    target: &RemoteTarget,
    cursor: &Cursor,
) -> Result<Vec<se_types::remote::RemoteWatchRecord>, Box<dyn std::error::Error>> {
    use se_types::remote::{RemoteLiveItem, RemotePreview, RemoteTurnRole, RemoteWatchRecord};
    let long_stream = format!("{}TAIL_MARKER", "a".repeat(300));
    Ok(vec![
        RemoteWatchRecord::Provisional {
            target: target.clone(),
            cursor: cursor.clone(),
            item: RemoteLiveItem {
                item_id: "item-1".into(),
                role: RemoteTurnRole::Assistant,
                preview: RemotePreview {
                    text: "Working on the fix".into(),
                    complete: false,
                    omitted_utf8_bytes: Omission::None,
                },
            },
            observation: None,
        },
        RemoteWatchRecord::Provisional {
            target: target.clone(),
            cursor: cursor.clone(),
            item: RemoteLiveItem {
                item_id: "item-tail".into(),
                role: RemoteTurnRole::Assistant,
                preview: RemotePreview {
                    text: long_stream,
                    complete: false,
                    omitted_utf8_bytes: Omission::None,
                },
            },
            observation: None,
        },
        RemoteWatchRecord::Provisional {
            target: target.clone(),
            cursor: cursor.clone(),
            item: RemoteLiveItem {
                item_id: "item-both".into(),
                role: RemoteTurnRole::Assistant,
                preview: truncated_durable_preview(&"b".repeat(600))?,
            },
            observation: None,
        },
        RemoteWatchRecord::Gap {
            target: target.clone(),
            reason: "stream compacted".into(),
            reset_required: true,
        },
    ])
}

#[test]
fn multipage_watch_carries_names_shortens_truncated_notices_and_distinguishes_streaming()
-> Result<(), Box<dyn std::error::Error>> {
    use se_types::{LifecycleId, MessageId, SessionId, remote::RemoteWatchRecord};

    let target = RemoteTarget {
        project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
        agent: AgentId::from_parts(1_700_000_000_000, [2; 10])?,
    };
    let cursor = Cursor::new("c".repeat(256))?;
    let msg_id = MessageId::from_parts(1_700_000_000_000, [3; 10])?;
    let session = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, [5; 10])?;
    let snapshot_page = RemoteWatchOutput {
        observation_clock: None,
        records: vec![RemoteWatchRecord::Snapshot {
            view: sample_watch_snapshot(&target, &session, &lifecycle)?,
        }],
        cursors: Vec::new(),
        complete: true,
        omitted_records: Omission::None,
        reset_required: false,
    };
    let idle_poll = RemoteWatchOutput {
        observation_clock: None,
        records: Vec::new(),
        cursors: vec![cursor_set(1, 256)?],
        complete: true,
        omitted_records: Omission::None,
        reset_required: false,
    };
    let mut records = sample_durable_records(&target, session, lifecycle, &msg_id, &cursor)?;
    records.extend(sample_live_and_gap_records(&target, &cursor)?);
    let event_page = RemoteWatchOutput {
        observation_clock: None,
        records,
        cursors: vec![cursor_set(1, 256)?],
        complete: true,
        omitted_records: Omission::None,
        reset_required: false,
    };

    let snapshot_out = AnyOutput::from(snapshot_page);
    let idle_out = AnyOutput::from(idle_poll);
    let event_out = AnyOutput::from(event_page.clone());
    let mut renderer = se_render::WatchRenderer::default();
    let mut human_buf = Vec::new();
    assert_eq!(
        se_render::watch_page(&mut renderer, &snapshot_out, false, false, &mut human_buf)?,
        0
    );
    let before_idle = human_buf.len();
    assert_eq!(
        se_render::watch_page(&mut renderer, &idle_out, false, false, &mut human_buf)?,
        0
    );
    assert_eq!(human_buf.len(), before_idle);
    assert_eq!(
        se_render::watch_page(&mut renderer, &event_out, false, true, &mut human_buf)?,
        0
    );

    let human = String::from_utf8(human_buf)?;
    assert_eq!(
        human.matches("Watch (durable = committed;").count(),
        1,
        "{human}"
    );
    for expected in [
        "demo/worker (Claude Code)",
        "[durable] demo/worker: status running",
        &format!("[durable] demo/worker: message {msg_id} (delivered)"),
        "[durable] demo/worker (user): (mail notice)\n",
        "... [truncated]\n",
        "[live] demo/worker (assistant): Working on the fix [streaming]\n",
        "TAIL_MARKER [streaming]\n",
        "[streaming, truncated]\n",
        "[gap] demo/worker: stream compacted (reset required)",
    ] {
        assert!(
            human.contains(expected),
            "missing {expected:?} in:\n{human}"
        );
    }
    for forbidden in [
        target.project.to_string(),
        target.agent.to_string(),
        "c".repeat(64),
        "\"preview\"".into(),
    ] {
        assert!(
            !human.contains(&forbidden),
            "leaked {forbidden:?} in:\n{human}"
        );
    }

    let mut json_buf = Vec::new();
    se_render::output(&AnyOutput::from(event_page), true, false, &mut json_buf)?;
    let parsed: serde_json::Value = serde_json::from_slice(&json_buf)?;
    assert_eq!(parsed["records"].as_array().map(Vec::len), Some(8));
    assert_eq!(
        parsed["records"][0]["cursor"].as_str(),
        Some(cursor.as_str())
    );
    Ok(())
}

#[test]
fn watch_page_matches_output_exit_codes_and_quiet_contract()
-> Result<(), Box<dyn std::error::Error>> {
    use se_types::{LifecycleId, SessionId, remote::RemoteWatchRecord};

    let target = RemoteTarget {
        project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
        agent: AgentId::from_parts(1_700_000_000_000, [2; 10])?,
    };
    let session = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, [5; 10])?;
    let snapshot: AnyOutput = RemoteWatchOutput {
        observation_clock: None,
        records: vec![RemoteWatchRecord::Snapshot {
            view: sample_watch_snapshot(&target, &session, &lifecycle)?,
        }],
        cursors: Vec::new(),
        complete: true,
        omitted_records: Omission::None,
        reset_required: false,
    }
    .into();

    let mut renderer = se_render::WatchRenderer::default();
    let mut quiet_buf = Vec::new();
    assert_eq!(
        se_render::watch_page(&mut renderer, &snapshot, true, false, &mut quiet_buf)?,
        0
    );
    assert!(quiet_buf.is_empty(), "clean quiet page must stay silent");

    for (label, complete, reset_required) in [("incomplete", false, false), ("reset", true, true)] {
        let batch: AnyOutput = RemoteWatchOutput {
            observation_clock: None,
            records: vec![RemoteWatchRecord::Gap {
                target: target.clone(),
                reason: label.into(),
                reset_required,
            }],
            cursors: Vec::new(),
            complete,
            omitted_records: Omission::None,
            reset_required,
        }
        .into();
        let mut human_quiet = Vec::new();
        let human_code =
            se_render::watch_page(&mut renderer, &batch, true, true, &mut human_quiet)?;
        let mut json_quiet = Vec::new();
        let json_code = se_render::output(&batch, true, true, &mut json_quiet)?;
        assert_eq!(human_code, 2, "{label} human watch_page must exit 2");
        assert_eq!(json_code, 2, "{label} json output must exit 2");
        let text = String::from_utf8(human_quiet)?;
        assert!(
            text.contains(&format!("[gap] demo/worker: {label}")),
            "{label} nonzero watch_page must print even under --quiet with absorbed name:\n{text}"
        );
    }
    Ok(())
}
