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
        let large = format!(
            "LARGE-START{}LARGE-END",
            FILL.repeat(large_bytes / FILL.len())
        );
        Self::with_text(large)
    }

    fn with_text(large: String) -> Result<Self, Box<dyn std::error::Error>> {
        let f = Fixture::new()?;
        let (mut direct, lease) = f.direct()?;
        let session = capture::session()?;
        let source = capture::record()?;
        capture::active(&f, &mut direct, &lease, &session, source)?;
        std::fs::write(f.home.join("transcript.jsonl"), b"ten bytes!".repeat(4))?;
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
            offset: None,
            max_bytes: None,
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

struct AgentMcpBackend {
    options: StoreOptions,
    scope: ReadScope,
    limit: usize,
}

impl se_mcp::McpBackend for AgentMcpBackend {
    async fn check_session(&mut self, _capability: Arc<se_types::Secret>) -> se_types::Result<()> {
        Ok(())
    }

    async fn call(
        &mut self,
        _capability: Arc<se_types::Secret>,
        operation: se_core::ops::AnyOp,
    ) -> se_types::Result<serde_json::Value> {
        let admission = self.scope.admission.clone();
        let reader = match SqliteFactory::open_reader(&self.options)
            .map_err(|e| se_core::store_error::store_error(&e))?
        {
            se_types::Read::Present { value } => value,
            _ => {
                return Err(se_core::scope::unreadable(
                    "test reader",
                    "store reader unavailable",
                ));
            }
        };
        let mut read = reader
            .snapshot(self.scope.clone())
            .map_err(|e| se_core::store_error::store_error(&e))?;
        let mut cx = Cx {
            read: &mut read,
            admission: &admission,
        };
        let output = match operation {
            se_core::ops::AnyOp::EventRead(input) => {
                let out = se_core::ops::event::read(input, &mut cx)?;
                serde_json::to_value(out)
                    .map_err(|e| se_core::scope::unreadable("event encode", &e.to_string()))?
            }
            _ => {
                return Err(se_core::scope::unreadable("test backend", "unexpected op"));
            }
        };
        Ok(output)
    }

    fn response_limit(&self) -> usize {
        self.limit
    }
}

/// Protects: a 1 MiB turn made of double quotes (2+ MiB JSON-escaped) still
/// resumes, exports a handoff carrying the selected --home, and pages back
/// whole over real MCP with bound-agent admission under the 1 MiB MCP limit.
#[test]
fn escaped_max_size_turn_survives_resume_handoff_with_home_and_mcp_event_read() -> Check {
    let quotes = "\"".repeat(se_types::SESSION_TURN_MAX_TEXT_BYTES);
    assert_eq!(quotes.len(), se_types::SESSION_TURN_MAX_TEXT_BYTES);
    let h = Harness::with_text(quotes)?;

    let resumed = h.resume(20, 32768)?;
    let large = resumed.recent_turns.last().ok_or("large turn")?;
    assert!(!large.complete);
    assert!(large.omitted_bytes.unwrap_or(0) > 1_000_000);

    let custom_home = h.f.home.join("selected-home");
    let scope = h.scope();
    let admission = scope.admission.clone();
    let mut read = h.direct.snapshot(scope)?;
    let out = handoff::export_at_home(
        HandoffExport {
            from: None,
            budget: 8192,
            since: None,
        },
        Some(&custom_home),
        &mut Cx {
            read: &mut read,
            admission: &admission,
        },
    )?;
    assert!(out.bytes <= 8192);
    assert!(
        out.text.contains("--home") && out.text.contains("selected-home"),
        "handoff recovery lost --home: {}",
        out.text
    );
    assert!(
        out.text
            .contains(&format!("history --event {}", large.event_id)),
        "handoff recovery missing event pointer: {}",
        out.text
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let limit = 1024 * 1024;
    let mut backend = AgentMcpBackend {
        options: h.f.options.clone(),
        scope: h.scope(),
        limit,
    };
    let cap = Some(Arc::new(se_types::Secret::new("test-cap".into())?));
    let mut reassembled = String::new();
    let mut offset: Option<u64> = None;
    let mut pages = 0usize;
    loop {
        pages += 1;
        assert!(pages <= 32, "too many MCP event_read pages");
        let mut args = serde_json::json!({ "event_id": large.event_id.to_string() });
        if let Some(off) = offset {
            args["offset"] = serde_json::json!(off);
        }
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": pages,
            "method": "tools/call",
            "params": {
                "name": "stateengine_event_read",
                "arguments": args
            }
        });
        let body = serde_json::to_vec(&req)?;
        let reply = rt.block_on(se_mcp::dispatch(&body, cap.clone(), &mut backend));
        let se_mcp::McpReply::Json(resp) = reply else {
            return Err("expected JSON MCP reply".into());
        };
        let mut wire = Vec::new();
        se_types::terminal::write_json(&mut wire, &resp)?;
        assert!(
            wire.len() <= limit,
            "MCP event_read reply {} exceeded 1 MiB limit",
            wire.len()
        );
        assert!(
            resp.get("error").is_none(),
            "MCP event_read returned RPC error: {resp}"
        );
        assert_eq!(resp["result"]["isError"], serde_json::json!(false));
        let body_obj = &resp["result"]["structuredContent"]["payload"]["body"];
        let chunk = body_obj["text"].as_str().ok_or("missing chunk text")?;
        reassembled.push_str(chunk);
        match body_obj
            .get("next_offset")
            .and_then(serde_json::Value::as_u64)
        {
            Some(next) => {
                assert!(next > offset.unwrap_or(0), "offset did not advance");
                offset = Some(next);
            }
            None => break,
        }
    }
    assert!(pages >= 2, "1 MiB quoted turn should page across MCP");
    assert_eq!(reassembled, h.large);
    h.finish()
}

/// Protects: DEL, C1 and BiDi characters in a retained turn tail expand under
/// terminal JSON serialization, and packet sizing accounts for those bytes.
#[test]
fn terminal_escaped_tail_stays_within_reported_packet_budget() -> Check {
    let controls = "\u{007f}\u{0085}\u{202e}".repeat(800);
    let large = format!("START{}{controls}", "a".repeat(300 * 1024));
    let h = Harness::with_text(large)?;
    let packet = h.resume(20, 4096)?;
    let mut val = serde_json::to_value(&packet)?;
    val.as_object_mut()
        .ok_or("packet object")?
        .insert("schema".into(), serde_json::json!("se.resume"));
    let mut encoded = Vec::new();
    se_types::terminal::write_json(&mut encoded, &val)?;
    assert!(
        encoded.len() as u64 <= packet.budget.used_bytes,
        "terminal-escaped size {} exceeded reported used_bytes {}",
        encoded.len(),
        packet.budget.used_bytes
    );
    assert!(
        packet.budget.used_bytes <= u64::from(packet.budget.limit_bytes),
        "used_bytes {} exceeded limit_bytes {}",
        packet.budget.used_bytes,
        packet.budget.limit_bytes
    );
    h.finish()
}
