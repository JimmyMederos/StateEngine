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
