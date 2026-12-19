//! A captured turn far larger than any continuity page budget never fails
//! resume or handoff export: both keep a bounded UTF-8 start and end of it,
//! count the bytes they leave out, and point at the durable event, which
//! still reads back whole.
#![cfg(any(target_os = "linux", windows))]
use se_core::{
    commit::Cx,
    ops::{
        EventOutput, EventRead,
        continuity::{handoff::HandoffExport, *},
    },
};
use se_store::*;
use se_types::{SessionId, UnixMicros};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "../../se-store/tests/support/capture_fixture.rs"]
mod capture;
use std::sync::Arc;

/// Mixed 2-, 3- and 4-byte characters, so every cut lands near a boundary.
const FILL: &str = "é日🦊";

struct Harness {
    f: Fixture,
    direct: SqliteDirect,
    lease: Arc<Lease>,
    session: SessionId,
    large: String,
}

impl Harness {
    /// Two ordinary turns, then a newest turn of `large_bytes` or so.
    fn new(large_bytes: usize) -> Result<Self, Box<dyn std::error::Error>> {
        let f = Fixture::new()?;
        let (mut direct, lease) = f.direct()?;
        let session = capture::session()?;
        let source = capture::record()?;
        capture::active(&f, &mut direct, &lease, &session, source)?;
        std::fs::write(f.home.join("transcript.jsonl"), b"ten bytes!".repeat(4))?;
        let large = format!(
            "LARGE-START{}LARGE-END",
            FILL.repeat(large_bytes / FILL.len())
        );
        let texts = [None, None, Some(large.clone())];
        for (ordinal, text) in (0u64..).zip(texts) {
            let mut batch = capture::capture(
                &f,
                &session,
                source,
                b"first",
                ordinal * 10,
                ordinal + 1,
                &format!("oversized-turn-{ordinal}"),
            )?;
            // Observed capture arrives through the hook door.
            batch.events[0].header.door = Door::Hook;
            if let Some(large) = text
                && let EventBody::SessionTurn { text, .. } = &mut batch.events[0].body
            {
                *text = InputText::Inline(large);
            }
            direct.append(batch, &*lease)?;
        }
        Ok(Self {
            f,
            direct,
            lease,
            session,
            large,
        })
    }

    fn scope(&self) -> ReadScope {
        let mut scope = self.f.self_scope(&self.f.a);
        scope.admission.session = Some(self.session.clone());
        scope
    }

    fn resume(
        &self,
        limit: u16,
        byte_budget: u32,
    ) -> Result<ResumeOutput, Box<dyn std::error::Error>> {
        let scope = self.scope();
        let admission = scope.admission.clone();
        let mut read = self.direct.snapshot(scope)?;
        let input = Resume {
            source_failure: None,
            limit,
            since: None,
            byte_budget,
            preview_agent: None,
        };
        let at = UnixMicros::new(1_800_000_000_000_000)?;
        let cx = &mut Cx {
            read: &mut read,
            admission: &admission,
        };
        Ok(resume(input, at, cx)?)
    }

    fn handoff(&self, budget: u32) -> Result<handoff::HandoffOutput, Box<dyn std::error::Error>> {
        let scope = self.scope();
        let admission = scope.admission.clone();
        let mut read = self.direct.snapshot(scope)?;
        let input = HandoffExport {
            from: None,
            budget,
            since: None,
        };
        let cx = &mut Cx {
            read: &mut read,
            admission: &admission,
        };
        Ok(handoff::export(input, cx)?)
    }

    fn event_text(&self, id: &se_types::EventId) -> Result<String, Box<dyn std::error::Error>> {
        let scope = self.f.scoped(Visibility::Owner);
        let admission = scope.admission.clone();
        let mut read = self.direct.snapshot(scope)?;
        let input = EventRead {
            event_id: id.to_string(),
        };
        let cx = &mut Cx {
            read: &mut read,
            admission: &admission,
        };
        let EventOutput::Present(event) = se_core::ops::event::read(input, cx)? else {
            return Err("the large turn's event is not present".into());
        };
        let text = event.payload["body"]["text"].as_str().ok_or("event body")?;
        Ok(text.to_owned())
    }

    fn finish(self) -> Check {
        self.direct.close()?;
        drop(self.lease);
        Ok(())
    }
}

/// The large turn's preview is its own start and end within `width`, and the
/// omitted count is exactly the rest of its stored bytes.
fn bounded_preview(turn: &RecentTurn, large: &str, width: usize) {
    assert!(!turn.complete, "a clipped turn reported itself complete");
    assert_eq!(turn.bytes, large.len() as u64);
    assert!(turn.preview.starts_with("LARGE-START"), "{}", turn.preview);
    assert!(turn.tail.ends_with("LARGE-END"), "{}", turn.tail);
    assert!(large.starts_with(&turn.preview) && large.ends_with(&turn.tail));
    let shown = turn.preview.len() + turn.tail.len();
    assert!(shown <= width, "{shown} preview bytes exceed {width}");
    assert_eq!(turn.omitted_bytes, Some(turn.bytes - shown as u64));
}

/// An ordinary turn is unchanged: whole, with no tail or omission fields.
fn whole(turn: &RecentTurn) -> Check {
    assert!(turn.complete);
    assert_eq!(turn.bytes, turn.preview.len() as u64);
    assert!(turn.preview.starts_with("captured oversized-turn-"));
    let value = serde_json::to_value(turn)?;
    assert!(value.get("tail").is_none() && value.get("omitted_bytes").is_none());
    Ok(())
}

fn resume_keeps_a_bounded_preview(large_bytes: usize) -> Check {
    let h = Harness::new(large_bytes)?;
    assert!(h.large.len() > 256 * 1024);
    // A cut 800 bytes from either end would split a character.
    assert!(!h.large.is_char_boundary(800) && !h.large.is_char_boundary(h.large.len() - 800));
    let full = h.resume(20, 32768)?;
    let [older, middle, large] = full.recent_turns.as_slice() else {
        return Err(format!("{} recent turns", full.recent_turns.len()).into());
    };
    whole(older)?;
    whole(middle)?;
    bounded_preview(large, &h.large, 1600);
    let recovery = [
        "history".to_owned(),
        "--event".into(),
        large.event_id.to_string(),
    ];
    assert!(
        large.argv.ends_with(&recovery),
        "the recovery command does not read this exact event: {:?}",
        large.argv
    );
    let omitted = full
        .omissions
        .iter()
        .find(|item| item.section == "recent_turn_content")
        .ok_or("no omission names the previewed turn content")?;
    assert_eq!(
        (omitted.count, omitted.tool.as_str()),
        (Some(1), "stateengine_event_read")
    );
    // The default compact resume previews the same turn within its smaller width.
    let compact = h.resume(3, 8192)?;
    let newest = compact
        .recent_turns
        .last()
        .ok_or("compact resume lost the turn")?;
    assert_eq!(newest.event_id, large.event_id);
    bounded_preview(newest, &h.large, 320);
    // The durable event still holds every byte.
    assert_eq!(h.event_text(&large.event_id)?, h.large);
    h.finish()
}

/// Protects: a newest captured turn past the old 256 KiB continuity page no
/// longer fails resume; normal turns beside it keep their exact shape.
#[test]
fn resume_previews_a_turn_larger_than_a_continuity_page() -> Check {
    resume_keeps_a_bounded_preview(400 * 1024)
}

/// Protects: a turn near the 1 MiB stored cap still resumes.
#[test]
fn resume_previews_a_turn_near_the_stored_cap() -> Check {
    resume_keeps_a_bounded_preview(900 * 1024)
}

/// Protects: handoff export of the same turn succeeds within budget and says
/// how many bytes it left out and which event holds them.
#[test]
fn handoff_export_previews_a_turn_larger_than_a_continuity_page() -> Check {
    let h = Harness::new(900 * 1024)?;
    let event = h
        .resume(20, 32768)?
        .recent_turns
        .last()
        .ok_or("turn")?
        .event_id
        .clone();
    for budget in [8192, 16384] {
        let out = h.handoff(budget)?;
        assert_eq!(out.bytes, out.text.len() as u64);
        assert!(out.bytes <= u64::from(budget), "{} bytes", out.bytes);
        assert!(!out.complete, "a clipped handoff reported itself complete");
        assert!(out.text.contains("LARGE-START") && out.text.contains("LARGE-END"));
        let pointer = format!(
            "bytes omitted; full turn: se --project {} history --event {event}]",
            h.f.project
        );
        assert!(out.text.contains(&pointer), "{}", out.text);
    }
    assert_eq!(h.event_text(&event)?, h.large);
    h.finish()
}
