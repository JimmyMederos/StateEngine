//! Reviewer checks for `handoff.export` over the real store and captured turns:
//! owner and self authority, cross-agent refusal, honest byte budgets and
//! cursor continuation. An export never writes.
#![cfg(any(target_os = "linux", windows))]
use se_core::{
    commit::Cx,
    ops::continuity::handoff::{HandoffExport, HandoffOutput, export},
};
use se_store::*;
use se_types::{AgentId, Cursor, Detail, SessionId};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "../../se-store/tests/support/capture_fixture.rs"]
mod capture;
use std::sync::Arc;

const PRIVATE: &str = "private A handoff state 🦊é ";

struct Harness {
    f: Fixture,
    direct: SqliteDirect,
    lease: Arc<Lease>,
    a: SessionId,
    b: SessionId,
    source: RecordId,
}

impl Harness {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let f = Fixture::new()?;
        let (mut direct, lease) = f.direct()?;
        let a = capture::session()?;
        let b = capture::session()?;
        let source = capture::record()?;
        capture::active(&f, &mut direct, &lease, &a, source)?;
        std::fs::write(f.home.join("transcript.jsonl"), b"ten bytes!".repeat(8))?;
        for ordinal in 0..6 {
            direct.append(
                capture::capture(
                    &f,
                    &a,
                    source,
                    b"first",
                    ordinal * 10,
                    ordinal + 1,
                    &format!("handoff-turn-{ordinal}"),
                )?,
                &*lease,
            )?;
        }
        direct.append(
            f.batch(
                f.owner_project(),
                Some(fixture::request(&format!(
                    "fixture-handoff_export_review-b-{}",
                    serial()
                ))?),
                vec![capture::prepared(&f, &b, &f.b), capture::activated(&b)?],
            )?,
            &*lease,
        )?;
        direct.append(
            f.working(&PRIVATE.repeat(300), Expected::Absent, "handoff-state")?,
            &*lease,
        )?;
        Ok(Self {
            f,
            direct,
            lease,
            a,
            b,
            source,
        })
    }

    fn agent_scope(&self, agent: &AgentId, session: &SessionId) -> ReadScope {
        let mut scope = self.f.self_scope(agent);
        scope.admission.session = Some(session.clone());
        scope
    }

    fn export(
        &self,
        scope: ReadScope,
        input: HandoffExport,
    ) -> Result<se_types::Result<HandoffOutput>, Box<dyn std::error::Error>> {
        let admission = scope.admission.clone();
        let mut read = self.direct.snapshot(scope)?;
        Ok(export(
            input,
            &mut Cx {
                read: &mut read,
                admission: &admission,
            },
        ))
    }

    fn owner(
        &self,
        input: HandoffExport,
    ) -> Result<se_types::Result<HandoffOutput>, Box<dyn std::error::Error>> {
        self.export(self.f.scoped(Visibility::Owner), input)
    }

    fn head(&self) -> Result<Option<StorePosition>, Box<dyn std::error::Error>> {
        Ok(self
            .direct
            .snapshot(self.f.scoped(Visibility::Owner))?
            .info()
            .head)
    }

    fn finish(self) -> Check {
        self.direct.close()?;
        drop(self.lease);
        Ok(())
    }
}

fn request(from: Option<&AgentId>, budget: u32, since: Option<Cursor>) -> HandoffExport {
    HandoffExport {
        from: from.map(|agent| agent.as_str().to_owned()),
        budget,
        since,
    }
}

fn honest_bytes(output: &HandoffOutput, budget: u32) {
    assert_eq!(
        output.bytes,
        output.text.len() as u64,
        "byte count is not the text length"
    );
    assert!(
        output.bytes <= u64::from(budget),
        "{} bytes exceed the {budget} budget",
        output.bytes
    );
}

/// Protects: the owner exports any project agent's committed turns and working
/// state, the export names that agent and session, and nothing is written.
#[test]
fn owner_exports_any_project_agent_without_writing() -> Check {
    let h = Harness::new()?;
    let before = h.head()?;
    let out = h.owner(request(Some(&h.f.a), 16384, None))??;
    assert_eq!(out.agent.id, h.f.a);
    assert_eq!(out.session.as_ref(), Some(&h.a));
    honest_bytes(&out, 16384);
    assert!(out.complete, "an export that fits was marked incomplete");
    assert!(
        !out.text.contains("[truncated"),
        "a complete export carries a truncation marker"
    );
    for ordinal in 0..6 {
        assert!(
            out.text
                .contains(&format!("captured handoff-turn-{ordinal}")),
            "committed turn {ordinal} is missing"
        );
    }
    assert!(
        out.text.contains(PRIVATE.trim_end()),
        "working state is missing"
    );

    let other = h.owner(request(Some(&h.f.b), 16384, None))??;
    assert_eq!(other.agent.id, h.f.b);
    assert_eq!(other.session.as_ref(), Some(&h.b));
    assert!(
        !other.text.contains(PRIVATE.trim_end()),
        "agent A's state leaked into B's export"
    );
    assert!(
        !other.text.contains("handoff-turn-"),
        "agent A's turns leaked into B's export"
    );
    assert_eq!(h.head()?, before, "an export wrote to the store");
    h.finish()
}

/// Protects: the owner must name an agent, and the refusal offers a command.
#[test]
fn owner_without_an_agent_is_told_how_to_choose_one() -> Check {
    let h = Harness::new()?;
    let Err(error) = h.owner(request(None, 8192, None))? else {
        return Err("an owner export without --from succeeded".into());
    };
    assert!(
        matches!(error.body.detail(), Detail::UsageMissingArgument(_)),
        "unexpected refusal: {error}"
    );
    assert!(
        error.body.recovery_command().is_some(),
        "the refusal names no command to choose an agent: {error}"
    );
    h.finish()
}

/// Protects: a bound agent exports itself by default or by its own selector,
/// with its bound session, and both spellings give the same packet.
#[test]
fn bound_agent_exports_itself() -> Check {
    let h = Harness::new()?;
    let implicit = h.export(h.agent_scope(&h.f.a, &h.a), request(None, 16384, None))??;
    let explicit = h.export(
        h.agent_scope(&h.f.a, &h.a),
        request(Some(&h.f.a), 16384, None),
    )??;
    assert_eq!(implicit.agent.id, h.f.a);
    assert_eq!(implicit.session.as_ref(), Some(&h.a));
    assert_eq!(
        implicit.text, explicit.text,
        "self selector changed the packet"
    );
    assert!(implicit.text.contains("captured handoff-turn-5"));
    honest_bytes(&implicit, 16384);
    h.finish()
}

/// Protects: an agent can never export another agent's history.
#[test]
fn agent_cannot_export_another_agent() -> Check {
    let h = Harness::new()?;
    let Err(error) = h.export(
        h.agent_scope(&h.f.b, &h.b),
        request(Some(&h.f.a), 16384, None),
    )?
    else {
        return Err("agent B exported agent A's history".into());
    };
    assert!(
        matches!(error.body.detail(), Detail::OwnerRequired(_)),
        "unexpected refusal: {error}"
    );
    assert!(
        !error.to_string().contains(PRIVATE.trim_end()),
        "the refusal leaked A's state"
    );
    h.finish()
}

/// Protects: a tight budget keeps the newest turn, drops the oldest, stays
/// within the byte budget, says it is incomplete, and is deterministic.
#[test]
fn tight_budget_trims_oldest_first_and_reports_incomplete() -> Check {
    let h = Harness::new()?;
    let first = h.owner(request(Some(&h.f.a), 1024, None))??;
    let again = h.owner(request(Some(&h.f.a), 1024, None))??;
    honest_bytes(&first, 1024);
    assert!(!first.complete, "a trimmed export claimed to be complete");
    assert!(
        first.text.contains("[truncated"),
        "a trimmed export has no truncation marker"
    );
    assert!(
        first.text.contains("captured handoff-turn-5"),
        "the newest turn was dropped"
    );
    assert!(
        !first.text.contains("captured handoff-turn-0"),
        "the oldest turn outlived the trim"
    );
    assert_eq!(
        first.text, again.text,
        "the same store state gave two packets"
    );
    assert_eq!(first.cursor, again.cursor);
    h.finish()
}

/// Protects: out-of-range budgets are refused before any read.
#[test]
fn out_of_range_budgets_are_refused() -> Check {
    let h = Harness::new()?;
    for budget in [0u32, 255, 16385] {
        let Err(error) = h.owner(request(Some(&h.f.a), budget, None))? else {
            return Err(format!("budget {budget} was accepted").into());
        };
        assert!(
            matches!(error.body.detail(), Detail::UsageInvalidValue(_)),
            "budget {budget}: unexpected refusal {error}"
        );
    }
    h.finish()
}

/// Protects: a cursor continues after the last export; only newer turns
/// return, and a caught-up export carries no turns.
#[test]
fn cursor_continues_with_only_newer_turns() -> Check {
    let mut h = Harness::new()?;
    let first = h.owner(request(Some(&h.f.a), 16384, None))??;
    h.direct.append(
        capture::capture(&h.f, &h.a, h.source, b"first", 60, 7, "handoff-turn-6")?,
        &*h.lease,
    )?;
    let next = h.owner(request(Some(&h.f.a), 16384, Some(first.cursor.clone())))??;
    assert!(
        next.text.contains("captured handoff-turn-6"),
        "the new turn is missing"
    );
    assert!(
        !next.text.contains("captured handoff-turn-5"),
        "an exported turn repeated"
    );
    assert_ne!(next.cursor, first.cursor, "the cursor did not advance");
    honest_bytes(&next, 16384);

    let caught_up = h.owner(request(Some(&h.f.a), 16384, Some(next.cursor.clone())))??;
    assert!(
        !caught_up.text.contains("handoff-turn-"),
        "a caught-up export repeated turns"
    );
    h.finish()
}

/// Protects: a well-formed cursor that this store never issued is refused,
/// never read as "nothing new".
#[test]
fn foreign_cursor_is_refused() -> Check {
    let h = Harness::new()?;
    let foreign = se_core::ops::continuity::resume_since("not-a-cursor".into())?;
    let Err(error) = h.owner(request(Some(&h.f.a), 16384, Some(foreign)))? else {
        return Err("a foreign cursor exported as caught up".into());
    };
    assert!(
        matches!(error.body.detail(), Detail::CursorInvalid(_)),
        "unexpected refusal: {error}"
    );
    h.finish()
}

/// Protects: a handoff lists published turns beside captured ones and carries
/// no credential-shaped value from working state or any turn.
#[test]
fn published_turns_join_and_credentials_never_leave_in_a_handoff() -> Check {
    let mut h = Harness::new()?;
    let turn = se_store::published_turn::PublishedTurn {
        agent: h.f.a.clone(),
        session: h.a.clone(),
        conversation: "published-conversation".into(),
        harness: "external".into(),
        model_provider: "provider".into(),
        model: "model".into(),
        vendor_turn: "published-turn-1".into(),
        occurred_at_us: 1_700_000_000_000_000,
        role: Role::Assistant,
        body_omitted_bytes: 0,
        content_sha256: None,
        content_verified: false,
        usage: None,
        diff: None,
        nesting: None,
    };
    let prose = serde_json::json!({
        "text": "published handoff marker; ran deploy --token synthetic-published-secret"
    });
    let lease = h.lease.clone();
    h.direct.append(
        h.f.batch(
            h.f.owner_project(),
            Some(fixture::request("handoff-published-turn")?),
            vec![EventBody::SessionTurnPublished {
                turn,
                body: Some(InputText::Inline(prose.to_string())),
            }],
        )?,
        &*lease,
    )?;
    h.direct.append(
        h.f.working(
            "notes: api_key=synthetic-working-secret",
            revision(1)?,
            "handoff-secret-state",
        )?,
        &*lease,
    )?;
    let output = h.owner(request(Some(&h.f.a), 16384, None))??;
    assert!(
        output.text.contains("published handoff marker"),
        "{}",
        output.text
    );
    assert!(output.text.contains("captured handoff-turn-5"));
    for secret in ["synthetic-published-secret", "synthetic-working-secret"] {
        assert!(
            !output.text.contains(secret),
            "{secret} left in the handoff"
        );
    }
    honest_bytes(&output, 16384);
    h.finish()
}

/// Read one canonical Grapt message back into `session`, as the host saves it.
#[cfg(feature = "listener")]
fn save_grapt(
    h: &mut Harness,
    session: &SessionId,
    source: RecordId,
    row: &serde_json::Value,
) -> Result<bool, Box<dyn std::error::Error>> {
    use se_core::commit::OpStep;
    use se_harness::grapt_process::CaptureRow;
    let CaptureRow::Ready(message) = CaptureRow::read(row, 0)? else {
        return Err("a finished message is pending".into());
    };
    let scope = h.agent_scope(&h.f.a, session);
    let mut read = h.direct.snapshot(scope.clone())?;
    let row = present(read.capture_source(source)?)?;
    let saved = match row.current.body {
        EventBody::CaptureProgress { new_offset, .. } => new_offset,
        _ => 0,
    };
    let work = se_grapt_service::MessageRead {
        session: session.clone(),
        conversation: se_types::ProviderSessionId::new(session.as_str())?,
        recovery_owner: None,
        source,
        revision: row.revision,
        incarnation: b"first".to_vec(),
        saved,
        offset: 0,
        message,
    };
    let facts = se_core::ops::hook::CaptureFacts {
        turn: capture::record()?,
        turn_event: event()?,
        progress_event: event()?,
        occurred_at_us: 1_700_000_000_000_000,
    };
    let cx = &mut Cx {
        read: &mut read,
        admission: &scope.admission,
    };
    let step = work.plan(|| Ok(facts), cx)?;
    read.close()?;
    let OpStep::Commit { batch, .. } = step else {
        return Ok(false);
    };
    h.direct.append(batch, &*h.lease)?;
    Ok(true)
}

/// Bug: a new conversation's first message quoted the last one, was saved as a
/// turn with the quote, and gave it back after the owner forgot the original.
#[cfg(feature = "listener")]
#[test]
fn a_forgotten_request_does_not_live_on_in_the_next_launch() -> Check {
    use se_mcp::prompt::{
        ManagedStartupHeader, StartupCount, StartupNote, StartupReadFault,
        initial_input_with_header,
    };
    const SECRET: &str = "the zinc heron flies at noon";
    let mut h = Harness::new()?;
    let open = |h: &mut Harness, ends: &SessionId| {
        let (session, source) = (capture::session()?, capture::record()?);
        let mut prepared = capture::prepared(&h.f, &session, &h.f.a);
        if let EventBody::SessionPrepared {
            provider,
            native_ref,
            ..
        } = &mut prepared
        {
            (*provider, *native_ref) = (Provider::Grapt, session.to_string());
        }
        let ended = EventBody::SessionEnded {
            session: ends.clone(),
            expected: revision(2)?,
            reason: InputText::Inline("done".into()),
            final_turn: None,
            final_cursor: None,
        };
        let opened = capture::source(source, &session, b"first", Expected::Absent);
        let bodies = vec![ended, prepared, capture::activated(&session)?, opened];
        let key = fixture::request(&format!("open-{session}"))?;
        let batch = h.f.batch(h.f.owner_project(), Some(key), bodies)?;
        h.direct.append(batch, &*h.lease)?;
        Ok::<_, Box<dyn std::error::Error>>((session, source))
    };
    let first = h.a.clone();
    let (told, source) = open(&mut h, &first)?;
    let row = serde_json::json!({"type":"user", "id":"m-1", "text":SECRET});
    assert!(save_grapt(&mut h, &told, source, &row)?);

    let (fresh, source) = open(&mut h, &told)?;
    let scope = h.agent_scope(&h.f.a, &fresh);
    let mut read = h.direct.snapshot(scope.clone())?;
    let cx = &mut Cx {
        read: &mut read,
        admission: &scope.admission,
    };
    let earlier = se_core::ops::continuity::last_exchange(&h.f.a, 300, cx)?;
    read.close()?;
    let header = ManagedStartupHeader {
        seat_name: "Sable".into(),
        agent_id: h.f.a.clone(),
        project_name: "Project".into(),
        project_id: h.f.project.clone(),
        unread_mail: StartupCount::Exact(0),
        assignments: se_mcp::prompt::StartupAssignments::Fault(StartupReadFault::Absent),
        saved_note: StartupNote::None,
        earlier: Ok(earlier),
        chief: false,
    };
    let sent = initial_input_with_header(&header, Some("Paint the shed"))?;
    assert!(sent.as_str().contains(SECRET), "the agent is told");
    let row = serde_json::json!({"type":"user", "id":"m-2", "text":sent.as_str()});
    assert!(save_grapt(&mut h, &fresh, source, &row)?);
    assert!(!save_grapt(&mut h, &fresh, source, &row)?, "read again");

    let mut read = h.direct.snapshot(h.f.scoped(Visibility::Owner))?;
    let turns = read.turns(h.f.a.clone(), budget(100, 200_000, None)?)?;
    let holding = turns.items().iter().filter(|turn| {
        matches!(&turn.body, EventBody::SessionTurn { text: StoredText::Present(text), .. }
            if text.contains(SECRET))
    });
    let events: Vec<_> = holding.map(|turn| turn.header.event.clone()).collect();
    assert_eq!(events.len(), 1, "only the request itself holds it");
    read.close()?;

    let Harness {
        f, direct, lease, ..
    } = h;
    direct.close()?;
    drop(lease);
    let lease = Lease::acquire(&f.options.state_directory, LeaseMode::Host, None)?;
    lease.identity.lock().map_err(|_| "lease mutex")?.store = Some(f.store.clone());
    let mut host = present(SqliteFactory::open_host(&f.options, &*lease)?)?;
    let expected = Revision {
        value: std::num::NonZeroU64::MIN,
    };
    let event = events.into_iter().next().ok_or("no event")?;
    let plan =
        SqliteFactory::erasure_plan(&f.options, vec![EraseTarget { event, expected }], &*lease)?;
    let approval = ErasureApproval {
        erasure: plan.id,
        owner: f.owner.clone(),
        request_key: se_types::IdempotencyKey::new("forget-request")?,
        expected_incarnation: 1,
        buffer_witnesses: vec![],
        accept_named_residuals: true,
    };
    host.erase(plan, approval, &*lease)?;
    let scope = f.scoped(Visibility::Owner);
    let admission = scope.admission.clone();
    let mut read = host.snapshot(scope)?;
    let cx = &mut Cx {
        read: &mut read,
        admission: &admission,
    };
    let text = export(request(Some(&f.a), 16384, None), cx)?.text;
    assert!(text.contains("Paint the shed"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    Ok(())
}

/// Bug: a compaction was looked up by its byte offset alone, so an older
/// conversation cut at the same place gave its own marker and summary.
#[test]
fn the_newest_conversation_keeps_its_own_compaction_at_a_shared_offset() -> Check {
    for with_path in [true, false] {
        let f = Fixture::new()?;
        let (mut direct, lease) = f.direct()?;
        let profile = EventBody::ProfileSaved {
            agent: f.a.clone(),
            profile: Profile {
                provider: Provider::Claude,
                named_profile: "default".into(),
                permission: PermissionProfile::WorkspaceWrite,
                provider_settings: Default::default(),
                harness: None,
                model: None,
                effort: None,
                external: false,
            },
            expected: Expected::Absent,
        };
        let key = fixture::request("profile")?;
        direct.append(
            f.batch(f.owner_project(), Some(key), vec![profile])?,
            &*lease,
        )?;
        let mut last = None;
        for name in ["older", "newer"] {
            let (session, source) = (capture::session()?, capture::record()?);
            let mut bodies = vec![
                capture::prepared(&f, &session, &f.a),
                capture::activated(&session)?,
                capture::source(source, &session, b"first", Expected::Absent),
            ];
            if let Some(ended) = last.replace(session.clone()) {
                bodies.insert(
                    0,
                    EventBody::SessionEnded {
                        session: ended,
                        expected: revision(2)?,
                        reason: InputText::Inline("done".into()),
                        final_turn: None,
                        final_cursor: None,
                    },
                );
            }
            let key = fixture::request(&format!("open-{name}"))?;
            direct.append(f.batch(f.owner_project(), Some(key), bodies)?, &*lease)?;
            let marker = {
                let mut record = se_core::ops::transcript::Record::new("compact_boundary", None);
                (record.position.offset, record.position.length) = (180, 10);
                record.body()?.as_str().to_owned()
            };
            let summary = format!(
                "This session is being continued from a previous conversation that ran out of context.\n\n7. Pending Tasks:\n   - Ship the {name} parser"
            );
            // Both start with a turn that ends where the compaction is.
            let place = format!("se.notice.v1/compact/180/compact_boundary/{name}");
            let rows = [
                (0, 180, "opened".to_owned(), Role::User, "Begin".to_owned()),
                (180, 10, place, Role::System, marker),
                (190, 10, "summed".to_owned(), Role::User, summary),
            ];
            for ((offset, length, vendor, said, words), at) in rows.into_iter().zip(1..) {
                let vendor = if said == Role::System {
                    vendor
                } else {
                    format!("{vendor}-{name}")
                };
                let mut batch =
                    capture::capture(&f, &session, source, b"first", offset, at, &vendor)?;
                for event in &mut batch.events {
                    match &mut event.body {
                        EventBody::SessionTurn {
                            role,
                            text,
                            evidence,
                            ..
                        } => {
                            (*role, *text) = (said, InputText::Inline(words.clone()));
                            evidence.length = length;
                            let path = f.home.join(format!("{name}.jsonl"));
                            let path = se_types::NativePath::from_local(path)?;
                            evidence.path = with_path.then_some(path);
                        }
                        EventBody::CaptureProgress { new_offset, .. } => {
                            *new_offset = offset + length
                        }
                        _ => return Err("the fixture captured something else".into()),
                    }
                }
                direct.append(batch, &*lease)?;
            }
        }
        let scope = f.scoped(Visibility::Owner);
        let admission = scope.admission.clone();
        let mut read = direct.snapshot(scope)?;
        let cx = &mut Cx {
            read: &mut read,
            admission: &admission,
        };
        let text = export(request(Some(&f.a), 16384, None), cx)?.text;
        let (_, told) = text
            .split_once("## The Provider's Last Summary")
            .ok_or("no summary")?;
        let told = told.split("## Recent Turns").next().unwrap_or_default();
        assert!(
            told.contains("Ship the newer parser"),
            "{with_path}: {text}"
        );
        let input = serde_json::from_value(serde_json::json!({}))?;
        let input = se_core::ops::continuity::Resume {
            preview_agent: Some(f.a.clone()),
            ..input
        };
        let at = se_types::UnixMicros::new(1_800_000_000_000_000)?;
        let resumed = se_core::ops::continuity::resume(input, at, cx)?;
        let marker = present(resumed.transcript.last_compaction)?;
        assert_eq!(Some(marker.session_id), last, "{with_path}");
        let summary = resumed.provider_summary.ok_or("no summary")?;
        assert!(summary.preview.contains("newer"), "{}", summary.preview);
    }
    Ok(())
}
