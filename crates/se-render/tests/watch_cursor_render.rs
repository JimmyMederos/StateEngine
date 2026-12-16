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
    };
    Ok(Box::new(RemoteResponse {
        schema: RemoteListResult::SCHEMA.into(),
        body: RemoteListBody {
            agents: Page::new(vec![row], window, None)?,
        },
    }))
}

fn sample_watch_output()
-> Result<(AnyOutput, se_types::MessageId, Cursor), Box<dyn std::error::Error>> {
    use se_types::{
        LifecycleId, MessageId, SessionId,
        remote::{
            RemoteAgentStatus, RemoteDeliveryState, RemoteDurableEvent, RemoteLiveItem,
            RemotePreview, RemoteTurnRole, RemoteWatchRecord,
        },
    };
    let target = RemoteTarget {
        project: ProjectId::from_parts(1_700_000_000_000, [1; 10])?,
        agent: AgentId::from_parts(1_700_000_000_000, [2; 10])?,
    };
    let cursor = Cursor::new("c".repeat(256))?;
    let msg_id = MessageId::from_parts(1_700_000_000_000, [3; 10])?;
    let session = SessionId::from_parts(1_700_000_000_000, [4; 10])?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, [5; 10])?;
    let view = sample_watch_snapshot(&target, &session, &lifecycle)?;
    let notice = se_core::mail_notice::render(
        "notice-0123456789abcdef0123456789abcdef",
        "[{\"from\":\"owner\"}]",
        Some(0),
    );
    let output: AnyOutput = RemoteWatchOutput {
        observation_clock: None,
        records: vec![
            RemoteWatchRecord::Snapshot { view },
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
                    item_id: "turn-1".into(),
                    role: RemoteTurnRole::User,
                    preview: RemotePreview {
                        text: notice,
                        complete: true,
                        omitted_utf8_bytes: Omission::None,
                    },
                },
            },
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
            RemoteWatchRecord::Gap {
                target,
                reason: "stream compacted".into(),
                reset_required: true,
            },
        ],
        cursors: vec![cursor_set(1, 256)?],
        complete: true,
        omitted_records: Omission::None,
        reset_required: false,
    }
    .into();
    Ok((output, msg_id, cursor))
}

#[test]
fn human_watch_renders_friendly_names_and_clean_events_while_json_keeps_full_records()
-> Result<(), Box<dyn std::error::Error>> {
    let (output, msg_id, cursor) = sample_watch_output()?;
    let mut human_buf = Vec::new();
    se_render::output(&output, false, false, &mut human_buf)?;
    let human = String::from_utf8(human_buf)?;
    assert!(human.contains("demo/worker (Claude Code)"), "{human}");
    assert!(
        human.contains("[durable] demo/worker: status running"),
        "{human}"
    );
    assert!(
        human.contains(&format!(
            "[durable] demo/worker: message {msg_id} (delivered)"
        )),
        "{human}"
    );
    assert!(
        human.contains("[durable] demo/worker (user): (mail notice)"),
        "{human}"
    );
    assert!(
        human.contains("[live] demo/worker (assistant): Working on the fix [truncated]"),
        "{human}"
    );
    assert!(
        human.contains("[gap] demo/worker: stream compacted (reset required)"),
        "{human}"
    );
    assert!(
        !human.contains(&"c".repeat(64)),
        "raw cursor leaked:\n{human}"
    );
    assert!(!human.contains("\"preview\""), "raw JSON leaked:\n{human}");
    assert!(
        !human.contains("complete: true; omitted: none; reset required: false"),
        "redundant clean summary should be omitted:\n{human}"
    );

    let mut json_buf = Vec::new();
    se_render::output(&output, true, false, &mut json_buf)?;
    let parsed: serde_json::Value = serde_json::from_slice(&json_buf)?;
    assert_eq!(parsed["records"].as_array().map(Vec::len), Some(6));
    assert_eq!(
        parsed["records"][1]["cursor"].as_str(),
        Some(cursor.as_str())
    );
    Ok(())
}
