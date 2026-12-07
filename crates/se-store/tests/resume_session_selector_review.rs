//! Independent judge for the auto-resume session selector: the session it
//! reopens must be a resumable one, the activation probe that decides
//! resumability must seek an index instead of reading every event, and the
//! probe must witness activations only inside the admitted project.
use se_store::*;
use se_types::{ProjectId, SessionId};
use std::{fs, path::Path};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/capture_fixture.rs"]
#[allow(
    dead_code,
    reason = "only the typed session lifecycle helpers are shared"
)]
mod capture;

/// The auto-resume selector exactly as `crates/se-store/src/read/control.rs`
/// spells it; the plan judge below refuses to pass once the two drift apart.
const RESUME_SELECTOR: &str = "project_id=? AND agent_id=? AND first_seq=(SELECT MAX(s2.first_seq) FROM sessions s2 WHERE s2.project_id=? AND s2.agent_id=? AND (s2.state != 'revoked' OR EXISTS (SELECT 1 FROM session_data sd JOIN events e ON e.seq = sd.event_seq WHERE sd.agent_id = s2.agent_id AND sd.event_seq >= s2.first_seq AND sd.event_seq <= s2.last_seq AND sd.session_id = s2.session_id AND sd.state = 'active' AND e.project_id = s2.project_id)))";

/// The owner-door batch shape: no admission session and no header session,
/// so `events.session_id` stays NULL exactly as production `external.approve`
/// commits an activation.
fn append_owner(
    f: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
    label: &str,
    bodies: Vec<EventBody<InputText>>,
) -> Check {
    let batch = f.batch(
        f.owner_project(),
        Some(request(&format!("resume-selector-{label}-{}", serial()))?),
        bodies,
    )?;
    direct.append(batch, lease)?;
    Ok(())
}

/// The agent-delegated shape: the batch is admitted under the caller's
/// session, so every header binds `caller` while the event bodies concern a
/// different session, exactly as production commits a delegated launch.
fn append_delegated(
    f: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
    caller: &SessionId,
    label: &str,
    bodies: Vec<EventBody<InputText>>,
) -> Check {
    let mut admission = f.owner_project();
    admission.session = Some(caller.clone());
    let mut batch = f.batch(
        admission,
        Some(request(&format!("resume-selector-{label}-{}", serial()))?),
        bodies,
    )?;
    for event in &mut batch.events {
        event.header.session = Some(caller.clone());
    }
    direct.append(batch, lease)?;
    Ok(())
}

/// Protects: the activation probe seeks `session_data_agent_seq` on the
/// session's own lifecycle rows, and the witness join on `events` seeks its
/// covering index or primary key instead of scanning. Bound to
/// `events.session_id` the probe would match no production activation, and
/// left unbounded it would read whole tables.
#[test]
fn resume_selector_seeks_the_session_data_index() -> Check {
    let f = Fixture::new()?;
    let (_direct, _lease) = f.direct()?;
    let source =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/read/control.rs"))?;
    assert!(
        source.contains(RESUME_SELECTOR),
        "the judged selector no longer appears in crates/se-store/src/read/control.rs"
    );
    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    let project = f.project.canonical_bytes()?.ok_or("project bytes")?;
    let agent = f.a.canonical_bytes()?.ok_or("agent bytes")?;
    let plan: Vec<String> = db
        .prepare(&format!(
            "EXPLAIN QUERY PLAN SELECT revision,last_seq,first_seq FROM sessions WHERE {RESUME_SELECTOR}"
        ))?
        .query_map(
            rusqlite::params![&project, &agent, &project, &agent],
            |row| row.get(3),
        )?
        .collect::<Result<_, _>>()?;
    assert!(
        plan.iter()
            .any(|step| step.contains("SEARCH sd USING INDEX session_data_agent_seq")),
        "the activation probe no longer seeks session_data_agent_seq: {plan:?}"
    );
    let witness_seek = plan.iter().any(|step| {
        step.contains("SEARCH e USING COVERING INDEX events_scope_seq")
            || step.contains("SEARCH e USING INTEGER PRIMARY KEY")
    });
    assert!(
        witness_seek,
        "the witness project join no longer seeks the events index or primary key: {plan:?}"
    );
    assert!(
        !plan
            .iter()
            .any(|step| step.contains("SCAN sd") || step.contains("SCAN e")),
        "the activation probe reads a whole table instead of the index: {plan:?}"
    );
    Ok(())
}

/// Builds the judged scenario around the caller's live `parent` session: an
/// ended session, an owner-door session activated then revoked (both with
/// NULL `events.session_id`), a delegated session activated under the
/// parent's admission, and a newer revoked preparation that never
/// activated. Returned in first_seq order: ended, owner-door revoked,
/// delegated revoked, shadow.
fn arrange_production_shapes(
    f: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
    parent: &SessionId,
) -> Result<(SessionId, SessionId, SessionId, SessionId), Box<dyn std::error::Error>> {
    let ended = capture::session()?;
    append_owner(
        f,
        direct,
        lease,
        "ended",
        vec![
            capture::prepared(f, &ended, &f.b),
            capture::activated(&ended)?,
            EventBody::SessionEnded {
                session: ended.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("finished before the failed relaunch".into()),
                final_turn: None,
                final_cursor: None,
            },
        ],
    )?;
    let revoked_owner = capture::session()?;
    append_owner(
        f,
        direct,
        lease,
        "revoked-owner",
        vec![
            capture::prepared(f, &revoked_owner, &f.b),
            capture::activated(&revoked_owner)?,
            EventBody::SessionRevoked {
                session: revoked_owner.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("revoked after first use".into()),
            },
        ],
    )?;
    let revoked_delegated = capture::session()?;
    append_delegated(
        f,
        direct,
        lease,
        parent,
        "revoked-delegated",
        vec![
            capture::prepared(f, &revoked_delegated, &f.b),
            capture::activated(&revoked_delegated)?,
            EventBody::SessionRevoked {
                session: revoked_delegated.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("revoked after first use".into()),
            },
        ],
    )?;
    let shadow = capture::session()?;
    append_owner(
        f,
        direct,
        lease,
        "shadow",
        vec![
            capture::prepared(f, &shadow, &f.b),
            EventBody::SessionRevoked {
                session: shadow.clone(),
                expected: revision(1)?,
                reason: InputText::Inline("launch failed before first use".into()),
            },
        ],
    )?;
    Ok((ended, revoked_owner, revoked_delegated, shadow))
}

/// Protects: the store `resume_session` selection contract — the newest
/// session a launch may auto-resume, separate from `process_plan`'s handling
/// of a revoked head. A session is resumable when it is not revoked, or when
/// it actually activated; the activation witness is the `session_data` row
/// inside the session's own event range, because production commits
/// `SessionActivated` under the caller's admission (none for the owner door,
/// the parent session for an agent), so `events.session_id` never identifies
/// the activated session. A newer revoked preparation that never activated
/// must not shadow an older ended or activated session.
#[test]
fn resume_selector_reopens_production_activations() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let parent = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "parent",
        vec![
            capture::prepared(&f, &parent, &f.a),
            capture::activated(&parent)?,
        ],
    )?;
    let (_ended, _revoked_owner, revoked_delegated, shadow) =
        arrange_production_shapes(&f, &mut direct, &lease, &parent)?;
    let mut snapshot = direct.snapshot(f.scoped(Visibility::Owner))?;
    let control = present(snapshot.control_target(f.b.clone())?)?;
    let newest = present(control.latest_session)?;
    assert!(matches!(
        &newest.current.body,
        EventBody::SessionRevoked { session, .. } if session == &shadow
    ));
    let reopened = present(control.resume_session)?;
    assert!(matches!(
        &reopened.current.body,
        EventBody::SessionRevoked { session, .. } if session == &revoked_delegated
    ));
    let activation = present(snapshot.control_target(f.a.clone())?)?;
    let resumed = present(activation.resume_session)?;
    assert!(matches!(
        &resumed.current.body,
        EventBody::SessionActivated { session, .. } if session == &parent
    ));
    snapshot.close()?;
    Ok(())
}

/// Protects: the NULL-header (owner-door) revoked activation wins on its
/// own, with no newer delegated record to shadow it. Its `revoked` state
/// admits it only through the EXISTS probe, so the probe must find the
/// activation the owner door committed with no header session; without the
/// probe the older ended session wins. The newer never-activated shadow
/// must not win.
#[test]
fn resume_selector_reopens_the_owner_door_revoked_header() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let ended = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "owner-door-ended",
        vec![
            capture::prepared(&f, &ended, &f.b),
            capture::activated(&ended)?,
            EventBody::SessionEnded {
                session: ended.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("finished before the failed relaunch".into()),
                final_turn: None,
                final_cursor: None,
            },
        ],
    )?;
    let revoked = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "owner-door-revoked",
        vec![
            capture::prepared(&f, &revoked, &f.b),
            capture::activated(&revoked)?,
            EventBody::SessionRevoked {
                session: revoked.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("revoked after first use".into()),
            },
        ],
    )?;
    let shadow = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "owner-door-shadow",
        vec![
            capture::prepared(&f, &shadow, &f.b),
            EventBody::SessionRevoked {
                session: shadow.clone(),
                expected: revision(1)?,
                reason: InputText::Inline("launch failed before first use".into()),
            },
        ],
    )?;
    let mut snapshot = direct.snapshot(f.scoped(Visibility::Owner))?;
    let control = present(snapshot.control_target(f.b.clone())?)?;
    let reopened = present(control.resume_session)?;
    assert!(matches!(
        &reopened.current.body,
        EventBody::SessionRevoked { session, .. } if session == &revoked
    ));
    snapshot.close()?;
    Ok(())
}

/// Protects: the delegated revoked activation — committed under the caller's
/// admission session, so `events.session_id` names the parent — wins on its
/// own as the newest resumable session. Its `revoked` state admits it only
/// through the EXISTS probe reading `session_data`; without the probe the
/// older ended session wins.
#[test]
fn resume_selector_reopens_the_delegated_revoked_header() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let parent = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "delegated-parent",
        vec![
            capture::prepared(&f, &parent, &f.a),
            capture::activated(&parent)?,
        ],
    )?;
    let ended = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "delegated-ended",
        vec![
            capture::prepared(&f, &ended, &f.b),
            capture::activated(&ended)?,
            EventBody::SessionEnded {
                session: ended.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("finished before the failed relaunch".into()),
                final_turn: None,
                final_cursor: None,
            },
        ],
    )?;
    let revoked = capture::session()?;
    append_delegated(
        &f,
        &mut direct,
        &lease,
        &parent,
        "delegated-revoked",
        vec![
            capture::prepared(&f, &revoked, &f.b),
            capture::activated(&revoked)?,
            EventBody::SessionRevoked {
                session: revoked.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("revoked after first use".into()),
            },
        ],
    )?;
    let shadow = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "delegated-shadow",
        vec![
            capture::prepared(&f, &shadow, &f.b),
            EventBody::SessionRevoked {
                session: shadow.clone(),
                expected: revision(1)?,
                reason: InputText::Inline("launch failed before first use".into()),
            },
        ],
    )?;
    let mut snapshot = direct.snapshot(f.scoped(Visibility::Owner))?;
    let control = present(snapshot.control_target(f.b.clone())?)?;
    let reopened = present(control.resume_session)?;
    assert!(matches!(
        &reopened.current.body,
        EventBody::SessionRevoked { session, .. } if session == &revoked
    ));
    snapshot.close()?;
    Ok(())
}

/// Registers the foreign project and re-registers the fixture's canonical
/// agent `b` inside it, so both projects hold the exact same canonical
/// (agent, session) pair the selector must keep apart.
fn register_foreign_agent(
    f: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
    foreign: &ProjectId,
) -> Check {
    let admission = || {
        f.admission(
            Scope::Project(foreign.clone()),
            Actor::Human(f.owner.clone()),
        )
    };
    direct.append(
        f.batch(
            admission(),
            Some(request(&format!("isolation-project-{}", serial()))?),
            vec![EventBody::ProjectRegistered {
                project: foreign.clone(),
                name: "Foreign project".into(),
                roots: vec![],
                owner: f.owner.clone(),
                history_from: None,
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    direct.append(
        f.batch(
            admission(),
            Some(request(&format!("isolation-agent-{}", serial()))?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(f.b.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: None,
                name: "Juniper abroad".into(),
                role: "builder".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    Ok(())
}

/// Commits the foreign project's preparation and activation of `shared`,
/// landing its activation event inside project A's half-committed
/// preparation range.
fn activate_foreign_session(
    f: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
    foreign: &ProjectId,
    shared: &SessionId,
) -> Check {
    direct.append(
        f.batch(
            f.admission(
                Scope::Project(foreign.clone()),
                Actor::Human(f.owner.clone()),
            ),
            Some(request(&format!("isolation-foreign-{}", serial()))?),
            vec![
                capture::prepared(f, shared, &f.b),
                capture::activated(shared)?,
            ],
        )?,
        lease,
    )?;
    Ok(())
}

/// Protects: cross-project isolation of the activation witness. Canonical
/// ids are scope-independent and `session_data` carries no project column,
/// so a foreign project activating the exact same canonical
/// (agent, session) whose event seq falls inside a revoked preparation's
/// own range once read as that project's witness. Joining the witness event
/// and binding its project keeps the preparation unresumable: the older
/// ended session wins, while the foreign project still resumes its own
/// activated session.
#[test]
fn resume_selector_isolates_activations_across_projects() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let foreign = ProjectId::from_parts(1_700_000_000_000 + serial(), [91; 10])?;
    register_foreign_agent(&f, &mut direct, &lease, &foreign)?;
    let ended = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "isolation-ended",
        vec![
            capture::prepared(&f, &ended, &f.b),
            capture::activated(&ended)?,
            EventBody::SessionEnded {
                session: ended.clone(),
                expected: revision(2)?,
                reason: InputText::Inline("finished before the interleaved preparation".into()),
                final_turn: None,
                final_cursor: None,
            },
        ],
    )?;
    // Project A's never-activated revoked preparation, committed only
    // halfway so the foreign activation below lands inside its event range.
    let shared = capture::session()?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "isolation-prepared",
        vec![capture::prepared(&f, &shared, &f.b)],
    )?;
    activate_foreign_session(&f, &mut direct, &lease, &foreign, &shared)?;
    append_owner(
        &f,
        &mut direct,
        &lease,
        "isolation-revoked",
        vec![EventBody::SessionRevoked {
            session: shared.clone(),
            expected: revision(1)?,
            reason: InputText::Inline("launch failed before first use".into()),
        }],
    )?;
    let mut snapshot = direct.snapshot(f.scoped(Visibility::Owner))?;
    let control = present(snapshot.control_target(f.b.clone())?)?;
    // Project A's newest session is its never-activated revoked preparation.
    let newest = present(control.latest_session)?;
    assert!(matches!(
        &newest.current.body,
        EventBody::SessionRevoked { session, .. } if session == &shared
    ));
    // ... but its range brackets the foreign activation, whose witness event
    // belongs to another project: A must fall back to the older ended
    // session instead of reopening the never-activated preparation.
    let reopened = present(control.resume_session)?;
    assert!(matches!(
        &reopened.current.body,
        EventBody::SessionEnded { session, .. } if session == &ended
    ));
    snapshot.close()?;
    // The foreign project still resumes its own activated session.
    let mut abroad = direct.snapshot(ReadScope {
        admission: f.admission(
            Scope::Project(foreign.clone()),
            Actor::Human(f.owner.clone()),
        ),
        visibility: Visibility::Owner,
    })?;
    let foreign_control = present(abroad.control_target(f.b.clone())?)?;
    let foreign_reopened = present(foreign_control.resume_session)?;
    assert!(matches!(
        &foreign_reopened.current.body,
        EventBody::SessionActivated { session, .. } if session == &shared
    ));
    abroad.close()?;
    Ok(())
}
