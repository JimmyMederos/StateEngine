//! Store-backed verification for `AgentRow.last_reply`:
//! - An oversized newest turn degrades only `last_reply` to `Read::Unreadable`
//!   without failing `agent_status::show`.
//! - Trailing notice/metadata rows do not hide the latest assistant question.
//! - A newer user turn clears the preview to `Read::Absent`.
//! - An erased assistant reply degrades to `Read::Unreadable`.
//! - Owner and self callers see the preview; another agent (including a parent
//!   inspecting its child) receives `None`.
#![cfg(any(target_os = "linux", windows))]
use se_core::{
    commit::Cx,
    ops::{AgentShow, agent_status},
};
use se_store::*;
use se_types::{AgentId, EventId, NativePath, Read, SessionId};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

type Check = Result<(), Box<dyn std::error::Error>>;

struct TurnAppender {
    worker: AgentId,
    session: SessionId,
    source_id: RecordId,
    rev: u64,
    offset: u64,
}

impl TurnAppender {
    fn seed(
        f: &Fixture,
        store: &mut SqliteDirect,
        lease: &Lease,
        created_by: Option<Actor>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let worker = agent()?;
        let session = SessionId::from_parts(1_700_000_000_000 + serial(), [7; 10])?;
        let source_id = RecordId::from_parts(1_700_000_000_000 + serial(), [6; 10])?;
        let owner_adm = f.owner_project();
        let events = vec![
            EventBody::PrincipalRegistered {
                principal: Actor::Agent(worker.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by,
                name: "worker".into(),
                role: "worker".into(),
                ephemeral: None,
                expected: Expected::Absent,
            },
            EventBody::ProfileSaved {
                agent: worker.clone(),
                profile: Profile {
                    provider: Provider::Acp,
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
            EventBody::CaptureSource {
                source: source_id,
                session: session.clone(),
                consent: Consent::Capture,
                native_ref: "acp-conv-1".into(),
                incarnation: vec![1; 16],
                expected: Expected::Absent,
            },
        ];
        for (i, body) in events.into_iter().enumerate() {
            let mut adm = owner_adm.clone();
            if matches!(body, EventBody::CaptureSource { .. }) {
                adm.session = Some(session.clone());
            }
            let mut b = f.batch(
                adm,
                Some(request(&format!("seed-{i}-{}", serial()))?),
                vec![body],
            )?;
            b.events[0].header.door = Door::Host;
            if matches!(b.events[0].body, EventBody::CaptureSource { .. }) {
                b.events[0].header.session = Some(session.clone());
            }
            store.append(b, lease)?;
        }
        Ok(Self {
            worker,
            session,
            source_id,
            rev: 1,
            offset: 0,
        })
    }

    fn push(
        &mut self,
        f: &Fixture,
        store: &mut SqliteDirect,
        lease: &Lease,
        role: Role,
        vendor_ref: &str,
        text: String,
    ) -> Result<EventId, Box<dyn std::error::Error>> {
        let turn_id = RecordId::from_parts(1_700_000_000_000 + serial(), [8; 10])?;
        let mut adm = f.owner_project();
        adm.session = Some(self.session.clone());
        let len = text.len().max(1) as u64;
        let old_offset = self.offset;
        let new_offset = old_offset + len;
        let expected = revision(self.rev)?;
        let mut b = f.batch(
            adm,
            Some(request(&format!("turn-{}", serial()))?),
            vec![
                EventBody::SessionTurn {
                    turn: turn_id,
                    session: self.session.clone(),
                    agent: self.worker.clone(),
                    provider: Provider::Acp,
                    role,
                    vendor_ref: vendor_ref.into(),
                    text: InputText::Inline(text),
                    evidence: SourceEvidence {
                        path: Some(NativePath::from_local(f.home.join("acp.jsonl"))?),
                        incarnation: vec![1; 16],
                        offset: old_offset,
                        length: len,
                        sha256: Some([1; 32]),
                    },
                },
                EventBody::CaptureProgress {
                    source: self.source_id,
                    expected,
                    incarnation: vec![1; 16],
                    old_offset,
                    new_offset,
                    last_turn: turn_id,
                    replay_evidence: None,
                },
            ],
        )?;
        let event_id = b.events[0].header.event.clone();
        for ev in &mut b.events {
            ev.header.door = Door::Host;
            ev.header.session = Some(self.session.clone());
        }
        store.append(b, lease)?;
        self.rev += 1;
        self.offset = new_offset;
        Ok(event_id)
    }
}

fn show_row<S: ReadStore>(
    store: &S,
    worker: &AgentId,
    scope: ReadScope,
) -> Result<se_core::ops::AgentRow, Box<dyn std::error::Error>> {
    let admission = scope.admission.clone();
    let mut snap = store.snapshot(scope)?;
    let mut cx = Cx {
        admission: &admission,
        read: &mut snap,
    };
    let out = agent_status::show(
        AgentShow {
            target_agent_id: Some(worker.clone()),
        },
        &mut cx,
    )?;
    let Read::Present { value } = out.agent else {
        return Err(format!("expected Present AgentRow, got {:?}", out.agent).into());
    };
    Ok(value)
}

#[test]
fn oversized_newest_turn_degrades_only_last_reply_without_failing_status() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let mut turns = TurnAppender::seed(&f, &mut store, &lease, None)?;

    // Over the 256 KiB preview budget, still under the 1 MiB store turn ceiling.
    let _ = turns.push(
        &f,
        &mut store,
        &lease,
        Role::User,
        "v-big",
        "x".repeat(300 * 1024),
    )?;

    let row = show_row(&store, &turns.worker, f.scoped(Visibility::Owner))?;
    assert!(
        matches!(row.last_reply, Some(Read::Unreadable { .. })),
        "oversized newest turn must degrade last_reply to Unreadable, not fail status: {:?}",
        row.last_reply
    );
    Ok(())
}

#[test]
fn trailing_notices_and_caller_privacy_are_respected() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let mut turns = TurnAppender::seed(&f, &mut store, &lease, Some(Actor::Agent(f.a.clone())))?;

    let _ = turns.push(
        &f,
        &mut store,
        &lease,
        Role::Assistant,
        "v-q",
        "Which option should I pick?\n- Option A\n- Option B".into(),
    )?;
    for i in 0..12u8 {
        let _ = turns.push(
            &f,
            &mut store,
            &lease,
            Role::System,
            &format!("se.notice.v1/meta/{i}"),
            format!("{{\"kind\":\"meta\",\"seq\":{i}}}"),
        )?;
    }

    let owner_row = show_row(&store, &turns.worker, f.scoped(Visibility::Owner))?;
    let Some(Read::Present { value: reply }) = owner_row.last_reply else {
        return Err(format!(
            "expected Present last_reply, got {:?}",
            owner_row.last_reply
        )
        .into());
    };
    assert_eq!(reply.text, "Which option should I pick?");
    assert!(reply.ends_with_question && !reply.truncated);

    let self_row = show_row(&store, &turns.worker, f.self_scope(&turns.worker))?;
    assert!(matches!(self_row.last_reply, Some(Read::Present { .. })));

    let parent_scope = f.self_scope(&f.a);
    let parent_adm = parent_scope.admission.clone();
    let mut parent_snap = store.snapshot(parent_scope)?;
    let mut parent_cx = Cx {
        admission: &parent_adm,
        read: &mut parent_snap,
    };
    let parent_reply =
        se_core::ops::last_reply::read(&turns.worker, Some(&turns.session), &mut parent_cx);
    assert!(
        parent_reply.is_none(),
        "parent must not see child last_reply: {parent_reply:?}"
    );
    Ok(())
}

#[test]
fn erasure_reports_unreadable_and_newer_user_turn_clears_preview() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let mut turns = TurnAppender::seed(&f, &mut store, &lease, None)?;
    let q_event = turns.push(
        &f,
        &mut store,
        &lease,
        Role::Assistant,
        "v-q",
        "Proceed?".into(),
    )?;

    drop(store);
    drop(lease);
    let host_lease = Lease::acquire(&f.options.state_directory, LeaseMode::Host, None)?;
    host_lease.identity.lock().map_err(|_| "lease mutex")?.store = Some(f.store.clone());
    let Read::Present { value: mut host } = SqliteFactory::open_host(&f.options, &*host_lease)?
    else {
        return Err("expected Present SqliteHost".into());
    };
    let plan = SqliteFactory::erasure_plan(
        &f.options,
        vec![EraseTarget {
            event: q_event,
            expected: Revision {
                value: std::num::NonZeroU64::MIN,
            },
        }],
        &*host_lease,
    )?;
    let approval = ErasureApproval {
        erasure: plan.id,
        owner: f.owner.clone(),
        request_key: se_types::IdempotencyKey::new(se_types::hex_lower(plan.id.as_bytes()))?,
        expected_incarnation: 1,
        buffer_witnesses: vec![],
        accept_named_residuals: true,
    };
    let _ = host.erase(plan, approval, &*host_lease)?;
    let erased_row = show_row(&host, &turns.worker, f.scoped(Visibility::Owner))?;
    assert!(matches!(
        erased_row.last_reply,
        Some(Read::Unreadable { .. })
    ));

    drop(host);
    drop(host_lease);
    let direct_lease = Lease::acquire(&f.options.state_directory, LeaseMode::DirectClient, None)?;
    direct_lease
        .identity
        .lock()
        .map_err(|_| "lease mutex")?
        .store = Some(f.store.clone());
    let Read::Present { value: mut store } =
        SqliteFactory::open_direct(&f.options, &*direct_lease)?
    else {
        return Err("expected Present SqliteDirect".into());
    };
    let _ = turns.push(
        &f,
        &mut store,
        &direct_lease,
        Role::User,
        "v-ans",
        "Yes, proceed.".into(),
    )?;
    let answered_row = show_row(&store, &turns.worker, f.scoped(Visibility::Owner))?;
    assert!(matches!(answered_row.last_reply, Some(Read::Absent { .. })));
    Ok(())
}

#[test]
fn read_agent_role_honestly_distinguishes_absent_unknown_and_unreadable() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let worker = agent()?;
    let missing = agent()?;
    store.append(
        f.batch(
            f.owner_project(),
            Some(request("role-read-seed")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(worker.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: None,
                name: "role-worker".into(),
                role: "Rust reviewer".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    let mut snap = store.snapshot(ReadScope {
        admission: f.owner_project(),
        visibility: Visibility::Owner,
    })?;
    assert_eq!(
        se_core::ops::agent::read_agent_role(&mut snap, worker)?,
        Some("Rust reviewer".into())
    );
    assert_eq!(
        se_core::ops::agent::read_agent_role(&mut snap, missing)?,
        None
    );
    snap.close()?;
    store.close()?;

    assert_eq!(
        se_core::ops::agent::role_from_principal_read(Read::Absent {
            checked: "absent".into(),
        })?,
        None
    );
    let unknown = se_core::ops::agent::role_from_principal_read(Read::Unknown {
        what: "principal store unavailable".into(),
    })
    .err()
    .ok_or("expected Err on Read::Unknown")?;
    assert!(
        unknown.to_string().contains("principal store unavailable"),
        "{unknown}"
    );

    let unreadable = se_core::ops::agent::role_from_principal_read(Read::Unreadable {
        source: "principals table".into(),
        reason: "corrupt principal payload".into(),
        error: None,
    })
    .err()
    .ok_or("expected Err on Read::Unreadable")?;
    assert!(
        unreadable.to_string().contains("corrupt principal payload"),
        "{unreadable}"
    );
    Ok(())
}
