//! Automated one-shot completion notices surface failure outcomes and explicitly
//! report when no assistant reply was captured before exit.
#![cfg(any(target_os = "linux", windows))]
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::delegate::{
        CaptureOutcome, CompletionNoticeInput, DelegateWorktreeReport, WorktreeOutcome,
        completion_notice_batch,
    },
};
use se_store::*;
use se_types::{AgentId, Named, NativePath, SessionId};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

type Check = Result<(), Box<dyn std::error::Error>>;

fn seed_worker_session(
    f: &Fixture,
    store: &mut SqliteDirect,
    lease: &Lease,
    worker: &AgentId,
    session: &SessionId,
    with_assistant_turn: bool,
    outcome: &str,
) -> Check {
    let owner_adm = f.owner_project();
    let seed = vec![
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(worker.clone()),
            kind: PrincipalKind::Agent,
            owner: f.owner.clone(),
            created_by: Some(Actor::Agent(f.a.clone())),
            name: "tmp-worker".into(),
            role: "worker".into(),
            ephemeral: Some(EphemeralSpec {
                one_shot: true,
                ttl_seconds: 3_600,
                idle_ttl: false,
                worktree: None,
            }),
            expected: Expected::Absent,
        },
        EventBody::SessionPrepared {
            session: session.clone(),
            agent: worker.clone(),
            provider: Provider::Acp,
            harness: se_store::SessionHarness::Recorded(None),
            surface: None,
            native_ref: "acp-conv-1".into(),
            consent: Consent::Capture,
            generation: 1,
            expected: Expected::Absent,
        },
        EventBody::SessionActivated {
            session: session.clone(),
            expected: revision(1)?,
            incumbent: None,
            process: None,
            containment: ContainmentFact::NotLaunched,
            witnesses: Vec::new(),
        },
    ];
    for (i, ev_body) in seed.into_iter().enumerate() {
        let mut b = f.batch(
            owner_adm.clone(),
            Some(request(&format!("seed-{i}"))?),
            vec![ev_body],
        )?;
        b.events[0].header.door = Door::Host;
        store.append(b, lease)?;
    }
    if with_assistant_turn {
        seed_assistant_turn(f, store, lease, worker, session)?;
    }
    store.append(
        f.batch(
            owner_adm,
            Some(request("seed-end")?),
            vec![EventBody::SessionEnded {
                session: session.clone(),
                expected: revision(2)?,
                reason: InputText::Inline(outcome.into()),
                final_turn: None,
                final_cursor: None,
            }],
        )?,
        lease,
    )?;
    Ok(())
}

fn seed_assistant_turn(
    f: &Fixture,
    store: &mut SqliteDirect,
    lease: &Lease,
    worker: &AgentId,
    session: &SessionId,
) -> Check {
    let mut session_adm = f.owner_project();
    session_adm.session = Some(session.clone());
    let source_id = RecordId::from_parts(1_700_000_000_000 + serial(), [6; 10])?;
    let turn_id = RecordId::from_parts(1_700_000_000_000 + serial(), [8; 10])?;
    let mut turn_batch = f.batch(
        session_adm,
        Some(request("seed-turn")?),
        vec![
            EventBody::CaptureSource {
                source: source_id,
                session: session.clone(),
                consent: Consent::Capture,
                native_ref: "acp-conv-1".into(),
                incarnation: vec![1; 16],
                expected: Expected::Absent,
            },
            EventBody::SessionTurn {
                turn: turn_id,
                agent: worker.clone(),
                session: session.clone(),
                provider: Provider::Acp,
                vendor_ref: "acp-turn-1".into(),
                role: Role::Assistant,
                text: InputText::Inline("All checks passed.".into()),
                evidence: SourceEvidence {
                    path: Some(NativePath::from_local(f.home.join("acp.jsonl"))?),
                    incarnation: vec![1; 16],
                    offset: 0,
                    length: 18,
                    sha256: Some([1; 32]),
                },
            },
            EventBody::CaptureProgress {
                source: source_id,
                expected: revision(1)?,
                incarnation: vec![1; 16],
                old_offset: 0,
                new_offset: 18,
                last_turn: turn_id,
                replay_evidence: None,
            },
        ],
    )?;
    for ev in &mut turn_batch.events {
        ev.header.door = Door::Host;
        ev.header.session = Some(session.clone());
    }
    store.append(turn_batch, lease)?;
    Ok(())
}

fn build_notice_text(
    with_assistant_turn: bool,
    outcome: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    notice_text(with_assistant_turn, outcome, CaptureOutcome::Verified, None)
}

fn notice_text(
    with_assistant_turn: bool,
    outcome: &str,
    capture: CaptureOutcome,
    worktree: Option<DelegateWorktreeReport>,
) -> Result<String, Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let worker = agent()?;
    let session = SessionId::from_parts(1_700_000_000_000 + serial(), [7; 10])?;
    seed_worker_session(
        &f,
        &mut store,
        &lease,
        &worker,
        &session,
        with_assistant_turn,
        outcome,
    )?;
    let owner_adm = f.owner_project();
    let kernel = Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: 1_700_000_000_001_000,
        door: Door::Host,
    })?;
    let mut snap = store.snapshot(f.scoped(Visibility::Owner))?;
    let mut cx = Cx {
        read: &mut snap,
        admission: &owner_adm,
    };
    let (batch, _) = completion_notice_batch(
        &kernel,
        CompletionNoticeInput {
            agent: Named {
                id: worker,
                name: "tmp-worker".into(),
            },
            owner: f.owner.clone(),
            created_by: Some(Actor::Agent(f.a.clone())),
            child_session: session,
            provider: Some(Provider::Acp),
            model: None,
            outcome: outcome.into(),
            capture,
            reason: RetirementReason::Completed,
            worktree,
        },
        &mut cx,
    )?;
    snap.close()?;
    let text = batch
        .events
        .iter()
        .find_map(|event| match &event.body {
            EventBody::MessageSent {
                body: InputText::Inline(text),
                ..
            } => Some(text.clone()),
            _ => None,
        })
        .ok_or("completion notice MessageSent not found")?;
    store.append(batch, &*lease)?;
    store.close()?;
    drop(lease);
    Ok(text)
}

#[test]
fn verified_completion_without_reply_reports_no_reply_and_failure_reason() -> Check {
    let text = build_notice_text(
        false,
        "native scope exit witnessed; permission refused: The default preset does not allow this kind of tool call; it was refused.",
    )?;
    assert!(
        text.contains(
            "permission refused: The default preset does not allow this kind of tool call"
        ),
        "{text}"
    );
    assert!(
        text.contains("No assistant reply was captured before exit."),
        "{text}"
    );
    assert!(!text.contains("Final response excerpt"), "{text}");
    Ok(())
}

#[test]
fn verified_completion_with_reply_includes_excerpt_without_no_reply_note() -> Check {
    let text = build_notice_text(true, "native scope exit witnessed")?;
    assert!(
        text.contains("Final response excerpt:\nAll checks passed."),
        "{text}"
    );
    assert!(!text.contains("No assistant reply was captured"), "{text}");
    Ok(())
}

#[test]
fn the_notice_states_what_the_host_saw_and_what_it_could_not_see() -> Check {
    let seen = notice_text(true, "done", CaptureOutcome::Verified, None)?;
    assert!(
        seen.contains(
            "Session activity: 1 captured turn (1 assistant); no tool calls captured\nHistory:"
        ),
        "{seen}"
    );
    assert!(!seen.contains("Worktree"), "{seen}");
    for (capture, cause) in [
        (CaptureOutcome::Incomplete, "incomplete"),
        (CaptureOutcome::Disabled, "disabled"),
    ] {
        let unseen = notice_text(true, "done", capture, None)?;
        assert!(
            unseen.contains(&format!(
                "Session activity: unobserved (capture is {cause})"
            )),
            "{unseen}"
        );
        assert!(!unseen.contains("captured turn"), "{unseen}");
    }
    let report = |outcome| {
        Some(DelegateWorktreeReport {
            path: "/data/worktrees/project/helper".into(),
            branch: "se/delegate/tmp-worker".into(),
            base_sha: "b".repeat(40),
            outcome,
        })
    };
    let cleaned = notice_text(
        false,
        "done",
        CaptureOutcome::Disabled,
        report(WorktreeOutcome::Cleaned { note: None }),
    )?;
    assert!(
        cleaned.contains("\nWorktree: cleaned (no changes)\nHistory:"),
        "{cleaned}"
    );
    let gone = notice_text(
        false,
        "done",
        CaptureOutcome::Disabled,
        report(WorktreeOutcome::Gone { note: None }),
    )?;
    assert!(
        gone.contains("\nWorktree: already removed (nothing was left to inspect)\n")
            && !gone.contains("no changes"),
        "{gone}"
    );
    let unread = notice_text(
        false,
        "done",
        CaptureOutcome::Disabled,
        report(WorktreeOutcome::Unreadable {
            reason: "its folder is missing".into(),
        }),
    )?;
    for part in [
        "Worktree: unreadable (its folder is missing)",
        "Path: /data/worktrees/project/helper",
        "Branch: se/delegate/tmp-worker",
    ] {
        assert!(unread.contains(part), "missing {part:?} in {unread}");
    }
    Ok(())
}
