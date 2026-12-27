//! What resume tells about a Grapt agent, from the messages its service reads
//! back: the words, the last real request, and the summary of a compaction.
#![cfg(any(target_os = "linux", windows))]
use se_core::{
    commit::Cx,
    ops::continuity::{Resume, ResumeOutput, resume},
};
use se_harness::grapt_process::{CaptureRow, notice_text};
use se_store::*;
use se_types::{Read, UnixMicros};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "../../se-store/tests/support/capture_fixture.rs"]
#[allow(
    dead_code,
    reason = "Shared fixture helpers serve different test binaries."
)]
mod capture;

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

/// Save the rows as the host saves what a Grapt service reads back.
fn save(
    f: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
    session: &se_types::SessionId,
    source: RecordId,
) -> Check {
    let mut offset = 0;
    for (row, revision) in rows()?.iter().zip(1..) {
        let CaptureRow::Ready(message) = CaptureRow::read(row, offset)? else {
            return Err("a finished message is pending".into());
        };
        let mut batch = capture::capture(
            f,
            session,
            source,
            b"first",
            offset,
            revision,
            &message.vendor,
        )?;
        for event in &mut batch.events {
            event.header.door = Door::Host;
            match &mut event.body {
                EventBody::SessionTurn {
                    provider,
                    role,
                    text,
                    evidence,
                    ..
                } => {
                    (*provider, *role) = (Provider::Grapt, message.role);
                    *text = InputText::Inline(message.text.as_str().into());
                    evidence.path = None;
                    evidence.length = message.end - offset;
                    evidence.sha256 = Some(Sha256::digest(&message.bytes).into());
                }
                EventBody::CaptureProgress { new_offset, .. } => *new_offset = message.end,
                _ => return Err("the fixture captured something else".into()),
            }
        }
        direct.append(batch, lease)?;
        offset = message.end;
    }
    Ok(())
}

/// Resume as the agent's own session asks for it, or else its owner.
fn ask<S: ReadStore>(
    f: &Fixture,
    store: &S,
    own: Option<&se_types::SessionId>,
) -> Result<ResumeOutput, Box<dyn std::error::Error>> {
    let mut scope = f.scoped(Visibility::Owner);
    if own.is_some() {
        scope = f.self_scope(&f.a);
        scope.admission.session = own.cloned();
    }
    let admission = scope.admission.clone();
    let input = Resume {
        source_failure: None,
        limit: 3,
        since: None,
        byte_budget: 8192,
        preview_agent: own.is_none().then(|| f.a.clone()),
    };
    let cx = &mut Cx {
        read: &mut store.snapshot(scope)?,
        admission: &admission,
    };
    Ok(resume(input, UnixMicros::new(1_800_000_000_000_000)?, cx)?)
}

/// What the owner's resume shows once `event` is erased.
fn erase(
    f: &Fixture,
    event: se_types::EventId,
) -> Result<ResumeOutput, Box<dyn std::error::Error>> {
    let lease = Lease::acquire(&f.options.state_directory, LeaseMode::Host, None)?;
    lease.identity.lock().map_err(|_| "lease mutex")?.store = Some(f.store.clone());
    let mut host = present(SqliteFactory::open_host(&f.options, &*lease)?)?;
    let expected = Revision {
        value: std::num::NonZeroU64::MIN,
    };
    let targets = vec![EraseTarget { event, expected }];
    let plan = SqliteFactory::erasure_plan(&f.options, targets, &*lease)?;
    let approval = ErasureApproval {
        erasure: plan.id,
        owner: f.owner.clone(),
        request_key: se_types::IdempotencyKey::new("forget-summary")?,
        expected_incarnation: 1,
        buffer_witnesses: vec![],
        accept_named_residuals: true,
    };
    host.erase(plan, approval, &*lease)?;
    ask(f, &host, None)
}

#[test]
fn resume_shows_what_a_grapt_agent_was_told_said_and_summed_up() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let (session, source) = (capture::session()?, capture::record()?);
    let mut start = f.batch(
        f.owner_project(),
        Some(request("grapt-session")?),
        vec![
            EventBody::ProfileSaved {
                agent: f.a.clone(),
                profile: Profile {
                    provider: Provider::Grapt,
                    named_profile: "default".into(),
                    permission: PermissionProfile::WorkspaceWrite,
                    provider_settings: Default::default(),
                    harness: None,
                    model: None,
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            },
            capture::prepared(&f, &session, &f.a),
            capture::activated(&session)?,
            capture::source(source, &session, b"first", Expected::Absent),
        ],
    )?;
    if let EventBody::SessionPrepared { provider, .. } = &mut start.events[1].body {
        *provider = Provider::Grapt;
    }
    direct.append(start, &*lease)?;
    save(&f, &mut direct, &lease, &session, source)?;

    let owner = ask(&f, &direct, None)?;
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
    let own = ask(&f, &direct, Some(&session))?;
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
