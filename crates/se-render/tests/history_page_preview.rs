use se_core::ops::{AnyOutput, HistoryEvent, HistoryPage, Named};
use se_types::{
    ActorRef, Cursor, EventId, Omission, Page, ProjectId, Sequence, Source, StopReason, StoreId,
    Window, WindowFields, Writer,
};
use serde_json::json;
use std::num::NonZeroU32;

type Check = Result<(), Box<dyn std::error::Error>>;

fn event(payload: serde_json::Value) -> Result<HistoryEvent, se_types::SeError> {
    Ok(HistoryEvent {
        event_id: EventId::from_parts(1_700_000_000_000, [8; 10])?,
        position: Cursor::new("1")?,
        recorded_at: "2026-12-21T00:00:00Z".into(),
        project: Named {
            id: ProjectId::from_parts(1, [10; 10])?,
            name: "demo".into(),
        },
        actor: ActorRef {
            kind: "agent".into(),
            id: "ag_test".into(),
            name: "writer".into(),
        },
        writer: Writer::Direct,
        read_at: Cursor::new("1")?,
        kind: "session.turn".into(),
        payload,
    })
}

#[test]
fn history_page_prints_continuation_only_for_sliced_entries() -> Check {
    let sliced = json!({"text": "preview", "offset": 0, "bytes": 250000, "next_offset": 7, "complete": false});
    let whole = json!({"text": "small", "bytes": 5, "complete": true});
    let items = vec![
        event(json!({"role": "assistant", "body": whole}))?,
        event(json!({"role": "assistant", "body": sliced}))?,
    ];
    let window = Window::new(WindowFields {
        source: Source::Store {
            store: StoreId::from_parts(1, [1; 10])?,
            project: None,
        },
        from: Sequence::new(0)?,
        to: Sequence::new(2)?,
        start_cursor: None,
        end_cursor: Some(Cursor::new("2")?),
        returned: 2,
        limit: NonZeroU32::new(20).ok_or("limit")?,
        bytes: 128,
        max_bytes: NonZeroU32::new(192 * 1024).ok_or("max_bytes")?,
        omitted_before: Omission::None,
        omitted_after: Omission::None,
        unreadable: 0,
        stop_reason: StopReason::Exhausted,
    })?;
    let page = HistoryPage {
        consistency: "live-keyset".into(),
        read_at: Cursor::new("2")?,
        page: Page::new(items, window, None)?,
    };
    let output: AnyOutput = page.into();
    let mut out = Vec::new();
    se_render::output(&output, false, false, &mut out)?;
    let rendered = String::from_utf8(out)?;
    assert_eq!(
        rendered
            .matches("Text shown: bytes 0..7 of 250000.")
            .count(),
        1,
        "{rendered}"
    );
    assert_eq!(
        rendered.matches("history --event ").count(),
        1,
        "{rendered}"
    );
    assert!(rendered.contains("--offset 7"), "{rendered}");
    Ok(())
}
