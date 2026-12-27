//! What resume tells about a Grapt agent, from the messages its service reads
//! back: the words, the last real request, and the summary of a compaction.
#![cfg(any(target_os = "linux", windows))]
use se_core::{
    commit::{Cx, OpStep},
    ops::continuity::{Resume, ResumeOutput, resume},
};
use se_grapt_service::MessageRead;
use se_harness::grapt_process::{CaptureRow, notice_text};
use se_store::*;
use se_types::{Read, UnixMicros};
use serde_json::{Value, json};
mod support;
use support::{Check, Fixture, Lease};

fn rows() -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let agent = |id: &str, content: Value| json!({"type": "assistant", "id": id, "time": {"completed": 1}, "content": content});
    let tool =
        json!({"type": "tool", "id": "t-1", "name": "shell", "state": {"status": "completed"}});
    let words = |text: &str| json!({"type": "text", "text": text});
    let notice = notice_text(&["msg_9".into()])?;
    Ok(vec![
        json!({"type": "user", "id": "m-1", "text": "Fix the parser"}),
        agent("m-2", json!([tool])),
        agent("m-3", json!([words("The parser works."), tool])),
        json!({"type": "synthetic", "id": "m-4", "text": notice}),
        json!({"type": "compaction", "id": "m-5", "status": "completed", "recent": "",
            "summary": "[Compacted with Grapt summary.]\n## Current State\nParser fixed\n\n## Open Items and Blockers\n- Write the docs"}),
        agent("m-6", json!([tool])),
    ])
}

/// Read all `rows` back as the host does, saving those not saved yet. Returns
/// how many it saved.
fn save(f: &Fixture, direct: &mut SqliteDirect, lease: &Lease, rows: &[Value]) -> Check<usize> {
    let (mut offset, mut count) = (0, 0);
    let mut scope = f.scope(Actor::Agent(f.agent.clone()));
    scope.admission.session = Some(f.session.clone());
    for row in rows {
        let CaptureRow::Ready(message) = CaptureRow::read(row, offset)? else {
            return Err("a finished message is pending".into());
        };
        let end = message.end;
        let mut read = direct.snapshot(scope.clone())?;
        let Read::Present { value: source } = read.capture_source(f.source)? else {
            return Err("no capture source".into());
        };
        let saved = match source.current.body {
            EventBody::CaptureProgress { new_offset, .. } => new_offset,
            _ => 0,
        };
        let work = MessageRead {
            session: f.session.clone(),
            conversation: se_types::ProviderSessionId::new(support::CONVERSATION)?,
            recovery_owner: None,
            source: f.source,
            revision: source.revision,
            incarnation: support::INCARNATION.into(),
            saved,
            offset,
            message,
        };
        let cx = &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        };
        let step = work.plan(support::facts, cx)?;
        read.close()?;
        if let OpStep::Commit { batch, .. } = step {
            direct.append(batch, lease)?;
            count += 1;
        }
        offset = end;
    }
    Ok(count)
}

/// Resume as the agent's own session asks for it, or else its owner.
fn ask<S: ReadStore>(f: &Fixture, store: &S, own: bool, byte_budget: u32) -> Check<ResumeOutput> {
    let mut scope = f.scope(Actor::Human(f.owner.clone()));
    if own {
        scope = f.scope(Actor::Agent(f.agent.clone()));
        scope.admission.session = Some(f.session.clone());
    }
    let admission = scope.admission.clone();
    let input = Resume {
        source_failure: None,
        limit: 3,
        since: None,
        byte_budget,
        preview_agent: (!own).then(|| f.agent.clone()),
    };
    let cx = &mut Cx {
        read: &mut store.snapshot(scope)?,
        admission: &admission,
    };
    Ok(resume(input, UnixMicros::new(1_800_000_000_000_000)?, cx)?)
}

/// Erase `event` as `se forget` does, then ask as the owner.
fn erase(f: &Fixture, event: se_types::EventId) -> Check<ResumeOutput> {
    let lease = f.lease(LeaseMode::Host, Some(f.store.clone()))?;
    let Read::Present { value: mut host } = SqliteFactory::open_host(&f.options, &lease)? else {
        return Err("no store to erase from".into());
    };
    let expected = Revision {
        value: std::num::NonZeroU64::MIN,
    };
    let targets = vec![EraseTarget { event, expected }];
    let plan = SqliteFactory::erasure_plan(&f.options, targets, &lease)?;
    let approval = ErasureApproval {
        erasure: plan.id,
        owner: f.owner.clone(),
        request_key: se_types::IdempotencyKey::new("forget-summary")?,
        expected_incarnation: 1,
        buffer_witnesses: vec![],
        accept_named_residuals: true,
    };
    host.erase(plan, approval, &lease)?;
    ask(f, &host, false, 8192)
}

#[test]
fn resume_shows_what_a_grapt_agent_was_told_said_and_summed_up() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    save(&f, &mut direct, &lease, &rows()?)?;

    let owner = ask(&f, &direct, false, 8192)?;
    let said: Vec<_> = owner
        .recent_turns
        .iter()
        .map(|turn| &*turn.preview)
        .collect();
    assert_eq!(said, ["Fix the parser", "The parser works."]);
    let summary = owner.provider_summary.ok_or("no summary")?;
    assert!(summary.complete && summary.preview.ends_with("- Write the docs"));
    let Read::Present { value } = owner.transcript.last_compaction else {
        return Err("the compaction is not known".into());
    };
    assert_eq!(value.record.message, None, "the summary is told once");
    // The session that wrote the summary still has it.
    let own = ask(&f, &direct, true, 8192)?;
    assert!(own.provider_summary.is_none());
    assert!(matches!(
        own.transcript.last_compaction,
        Read::Present { .. }
    ));

    drop((direct, lease));
    let erased = erase(&f, value.event_id)?;
    assert!(erased.provider_summary.is_none());
    assert!(matches!(
        erased.transcript.last_compaction,
        Read::Absent { .. }
    ));
    assert!(matches!(
        erased.transcript.transcript_events_omitted,
        Read::Present { value: 1 }
    ));
    Ok(())
}

/// Bug: a Grapt summary is no turn, so when it was cut or dropped nothing
/// counted it and the packet still called itself complete.
#[test]
fn a_cut_or_dropped_grapt_summary_is_never_a_complete_packet() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let text = format!(
        "[Compacted with Grapt summary.]\n## Current State\n{}\n## Open Items and Blockers\n{}",
        "Parser fixed.\n".repeat(60),
        "- Write the docs\n".repeat(400)
    );
    let mut rows = vec![rows()?.swap_remove(0), rows()?.swap_remove(4)];
    rows[1]["summary"] = text.into();
    save(&f, &mut direct, &lease, &rows)?;
    let whole = ask(&f, &direct, false, 65536)?;
    let summary = whole.provider_summary.ok_or("no summary")?;
    assert!(whole.complete && summary.complete && whole.omissions.is_empty());
    let mut dropped = false;
    for budget in [2304, 2560, 3072, 4096, 6000, 8192] {
        let packet = ask(&f, &direct, false, budget)?;
        assert!(packet.budget.used_bytes <= u64::from(budget), "{budget}");
        assert!(!packet.complete, "{budget}");
        let left = |left: &&se_core::ops::continuity::Omission| left.section == "provider_summary";
        let left = packet.omissions.iter().find(left).ok_or("cut unsaid")?;
        let shown = packet.provider_summary.as_ref();
        let shown = shown.map_or(0, |it| it.preview.len() + it.tail.len()) as u64;
        assert_eq!(left.count, Some(summary.bytes - shown), "{budget}");
        // The one command that finds it: no listing of turns has it.
        let read = format!("history --event {}", summary.event_id);
        assert!(left.command.contains(&read), "{budget}: {left:?}");
        let argv = left.argv.iter().rev().take(3).rev();
        assert_eq!(argv.map(|it| &**it).collect::<Vec<_>>().join(" "), read);
        dropped |= shown == 0;
    }
    assert!(dropped, "no budget dropped it");
    Ok(())
}

/// Bug: erasing a turn clears its digest, and the capture that asked for it
/// refused every later message.
#[test]
fn capture_goes_on_past_a_message_the_owner_erased() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let mut rows = rows()?;
    assert_eq!(save(&f, &mut direct, &lease, &rows[..3])?, 3);
    let first = ask(&f, &direct, false, 8192)?.recent_turns.swap_remove(0);
    assert_eq!(first.preview, "Fix the parser");
    drop((direct, lease));
    erase(&f, first.event_id)?;

    let lease = f.lease(LeaseMode::DirectClient, Some(f.store.clone()))?;
    let Read::Present { value: mut direct } = SqliteFactory::open_direct(&f.options, &lease)?
    else {
        return Err("no store to capture into".into());
    };
    assert_eq!(
        save(&f, &mut direct, &lease, &rows)?,
        3,
        "only the new ones"
    );
    assert_eq!(save(&f, &mut direct, &lease, &rows)?, 0);
    let shown = ask(&f, &direct, false, 65536)?;
    let text = serde_json::to_string(&shown.recent_turns)?;
    assert!(!text.contains("Fix the parser"), "{text}");
    // A message still saved must be the one that was read.
    rows[2]["content"][0]["text"] = "The parser broke.".into();
    assert!(save(&f, &mut direct, &lease, &rows).is_err());
    Ok(())
}
