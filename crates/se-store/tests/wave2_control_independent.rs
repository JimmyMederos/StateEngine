//! Independent wave-2 store judges. These persist typed store facts; they do
//! not claim native launch custody, provider execution or host authentication.
#![cfg(any(target_os = "linux", windows))]
use se_store::*;
const REV1: Option<Revision> = Some(Revision {
    value: std::num::NonZeroU64::MIN,
});
use se_types::{AgentId, LifecycleId, MessageId, Read, SessionId};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/host_fixture.rs"]
mod native_host;
use native_host::*;
#[path = "support/capture_fixture.rs"]
#[allow(dead_code, reason = "only typed session preparation is shared")]
mod capture;

#[path = "support/wave2_control_fixture.rs"]
#[allow(
    dead_code,
    reason = "checkpoint and creator judges share typed store fixtures"
)]
mod control_fixture;
use control_fixture::*;

/// A launch preparation records the fresh provider reference a real launch
/// does; any other reference reopens a saved conversation.
fn launched(f: &Fixture, id: &SessionId, agent: &AgentId) -> EventBody<InputText> {
    let mut body = capture::prepared(f, id, agent);
    if let EventBody::SessionPrepared { native_ref, .. } = &mut body {
        *native_ref = fresh_reference(Provider::Claude, id);
    }
    body
}
/// Protects: a creator controls only its direct child under a current grant; bounded metadata never widens ordinary private readers.
#[test]
fn creator_control_checks_grant_and_direct_child_in_one_snapshot() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let child = agent()?;
    let grandchild = agent()?;
    let other = agent()?;
    seed_agents(&f, &client, &child, &grandchild, &other)?;
    let session = capture::session()?;
    let admission = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone()));
    let session_receipt = wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-57-{}",
            serial()
        ))?),
        vec![launched(&f, &session, &child)],
    )?)?)??;
    capture_sources_stay_scoped(&f, &client, &admission, &session)?;
    let process = start_child_process(&f, &client, &admission, &child, &session, &session_receipt)?;
    let private_message = seed_child_private_state(&f, &client, &child)?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.self_scope(&f.a))?;
    grant_reads_stay_private(&f, &reader, &mut snapshot)?;
    control_target_is_bounded(&mut snapshot, &child, &session, &process, private_message)?;
    non_children_are_refused(&f, &client, &admission, &mut snapshot, &grandchild, &other)?;
    ungranted_creator_is_refused(&f, &client, &reader, &other)?;
    human_principal_is_refused(&f, &client, &admission, &child)?;
    revoked_grant_refuses_new_control(
        &f,
        &client,
        &admission,
        &reader,
        &mut snapshot,
        &session,
        &child,
    )?;
    revoked_creator_cannot_write(
        &f,
        &client,
        admission,
        &reader,
        process,
        session_receipt,
        child,
    )?;
    drop(snapshot);
    drop(reader);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn delegated_creation_rechecks_grants_and_capacity_in_the_writer() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let change_grant = |active, expected| -> Check {
        wait(client.submit(f.batch(
            f.owner_project(),
            Some(request(&format!("delegated-grant-{}", serial()))?),
            vec![grant(&f.a, active, expected)],
        )?)?)??;
        Ok(())
    };
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("delegated-grant-setup")?),
        vec![grant(&f.a, true, Expected::Absent), default_profile(&f.a)],
    )?)?)??;
    let first = agent()?;
    wait(client.submit(delegated_creation(&f, &first, 1)?)?)??;
    let extra = agent()?;
    let capped = wait(client.submit(delegated_creation(&f, &extra, 1)?)?)?
        .err()
        .ok_or("child limit did not apply in writer")?;
    assert_eq!(capped.code, StoreErrorCode::CreatorControlRefused);
    let planned = delegated_creation(&f, &extra, 4)?;
    change_grant(false, revision(1)?)?;
    let revoked = wait(client.submit(planned)?)?
        .err()
        .ok_or("writer accepted a stale create grant")?;
    assert_eq!(revoked.code, StoreErrorCode::CreatorControlRefused);
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    assert!(matches!(
        snapshot.principal(Actor::Agent(extra))?,
        Read::Absent { .. }
    ));
    let saved = present(snapshot.principal(Actor::Agent(first))?)?;
    let EventBody::PrincipalRegistered { ephemeral, .. } = saved.current.body else {
        return Err("the first child's registration is not its head".into());
    };
    assert_eq!(ephemeral, Some(MINUTE_CHILD));
    drop(snapshot);
    drop(reader);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

fn delegated_creation(
    f: &Fixture,
    child: &AgentId,
    cap: u32,
) -> Result<AtomicBatch, Box<dyn std::error::Error>> {
    let mut identity = request(&format!("delegated-registration-{}", serial()))?;
    identity.intent.operation = "agent.create";
    let mut batch = f.batch(
        f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone())),
        Some(identity),
        vec![
            temporary_child(f, child),
            read_only_profile(child, None, Expected::Absent),
        ],
    )?;
    batch.delegated = Some(DelegatedWrite {
        max_active_children: cap,
        ttl_seconds: 60,
        max_depth: 2,
        launch_profile: None,
        parent_profile: REV1,
        allow_captain_owner_profiles: false,
    });
    Ok(batch)
}

#[test]
fn delegated_reservation_fences_the_profile_revision_and_created_lifetime() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let temporary = agent()?;
    let legacy = agent()?;
    let mut bodies = vec![
        grant(&f.a, true, Expected::Absent),
        temporary_child(&f, &temporary),
        helper(&f, &legacy, Some(&f.a)),
    ];
    for target in [&temporary, &legacy, &f.a] {
        bodies.push(read_only_profile(target, None, Expected::Absent));
    }
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("reservation-policy-fixture-setup")?),
        bodies,
    )?)?)??;

    let first_revision = Revision {
        value: std::num::NonZeroU64::MIN,
    };
    let (stale_session, stale) = delegated_reservation(&f, &temporary, first_revision, 60)?;
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("reservation-policy-fixture-edit")?),
        vec![read_only_profile(
            &temporary,
            Some("updated-model".into()),
            revision(1)?,
        )],
    )?)?)??;
    let conflict = wait(client.submit(stale)?)?
        .err()
        .ok_or("profile change was not fenced")?;
    assert_eq!(conflict.code, StoreErrorCode::RevisionConflict);

    let second_revision = Revision {
        value: std::num::NonZeroU64::new(2).ok_or("revision zero")?,
    };
    let (_, current) = delegated_reservation(&f, &temporary, second_revision, 60)?;
    wait(client.submit(current)?)??;
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut denied = vec![stale_session];
    for (target, rev) in [(&temporary, second_revision), (&legacy, first_revision)] {
        let (session, expired) = delegated_reservation(&f, target, rev, 1)?;
        let error = wait(client.submit(expired)?)?
            .err()
            .ok_or("expired target was prepared")?;
        assert_eq!(error.code, StoreErrorCode::CreatorControlRefused);
        assert!(error.cause.contains("lifetime has expired"));
        denied.push(session);
    }
    let (owner_session, owner_target) = delegated_reservation(&f, &f.a, first_revision, 1)?;
    wait(client.submit(owner_target)?)??;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    for session in denied {
        assert!(matches!(snapshot.session(session)?, Read::Absent { .. }));
    }
    assert!(matches!(
        snapshot.session(owner_session)?,
        Read::Present { .. }
    ));
    drop(snapshot);
    drop(reader);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

const MINUTE_CHILD: EphemeralSpec = EphemeralSpec {
    one_shot: false,
    ttl_seconds: 60,
    idle_ttl: false,
    worktree: None,
};

fn temporary_child(f: &Fixture, child: &AgentId) -> EventBody<InputText> {
    let mut registration = helper(f, child, Some(&f.a));
    if let EventBody::PrincipalRegistered { ephemeral, .. } = &mut registration {
        *ephemeral = Some(MINUTE_CHILD);
    }
    registration
}

fn read_only_profile(
    target: &AgentId,
    model: Option<String>,
    expected: Expected,
) -> EventBody<InputText> {
    EventBody::ProfileSaved {
        agent: target.clone(),
        profile: Profile {
            provider: Provider::Claude,
            named_profile: "default".into(),
            permission: PermissionProfile::ReadOnly,
            provider_settings: Default::default(),
            harness: None,
            model,
            effort: None,
            external: false,
        },
        expected,
    }
}

fn delegated_reservation(
    f: &Fixture,
    target: &AgentId,
    revision: Revision,
    ttl_seconds: u32,
) -> Result<(SessionId, AtomicBatch), Box<dyn std::error::Error>> {
    let session = capture::session()?;
    let mut request = request(&format!("delegated-reservation-{}", serial()))?;
    request.intent.operation = "agent.launch";
    let mut batch = f.batch(
        f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone())),
        Some(request),
        vec![launched(f, &session, target)],
    )?;
    batch.delegated = Some(DelegatedWrite {
        max_active_children: 4,
        ttl_seconds,
        max_depth: 2,
        launch_profile: Some(revision),
        parent_profile: REV1,
        allow_captain_owner_profiles: false,
    });
    Ok((session, batch))
}

fn seed_agents(
    f: &Fixture,
    client: &SqliteClient,
    child: &AgentId,
    grandchild: &AgentId,
    other: &AgentId,
) -> Check {
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!(
            "fixture-wave2_control_independent-34-{}",
            serial()
        ))?),
        vec![
            grant(&f.a, true, Expected::Absent),
            helper(f, child, Some(&f.a)),
            helper(f, grandchild, Some(child)),
            helper(f, other, Some(&f.b)),
            EventBody::ProfileSaved {
                agent: child.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Claude,
                    model: Some("private-model".into()),
                    permission: PermissionProfile::WorkspaceWrite,
                    harness: None,
                    named_profile: "workspace-write".into(),
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            },
        ],
    )?)?)??;
    Ok(())
}

fn capture_sources_stay_scoped(
    f: &Fixture,
    client: &SqliteClient,
    admission: &Admission,
    session: &SessionId,
) -> Check {
    let source = capture::record()?;
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!("creator-capture-source-{}", serial()))?),
        vec![capture::source(source, session, b"child", Expected::Absent)],
    )?)?)??;
    assert_eq!(
        wait(client.submit(f.batch(
            admission.clone(),
            Some(request(&format!(
                "creator-capture-replacement-{}",
                serial()
            ))?),
            vec![capture::source(
                source,
                session,
                b"replacement",
                revision(1)?
            )],
        )?)?)?
        .err()
        .ok_or("creator replaced a child's private capture source")?
        .code,
        StoreErrorCode::ScopeMismatch
    );
    let foreign_session = capture::session()?;
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("foreign-capture-session-{}", serial()))?),
        vec![launched(f, &foreign_session, &f.b)],
    )?)?)??;
    assert_eq!(
        wait(client.submit(f.batch(
            admission.clone(),
            Some(request(&format!("foreign-capture-source-{}", serial()))?),
            vec![capture::source(
                capture::record()?,
                &foreign_session,
                b"foreign",
                Expected::Absent
            )],
        )?)?)?
        .err()
        .ok_or("creator registered capture for an unrelated agent")?
        .code,
        StoreErrorCode::CreatorControlRefused
    );
    Ok(())
}

fn start_child_process(
    f: &Fixture,
    client: &SqliteClient,
    admission: &Admission,
    child: &AgentId,
    session: &SessionId,
    session_receipt: &CommitReceipt,
) -> Result<ProcessIdentityRecord, Box<dyn std::error::Error>> {
    let mut process = identity(child)?;
    process.root_identity = RootIdentityState::NoChildCreated;
    process.session = Some(session.clone());
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-65-{}",
            serial()
        ))?),
        vec![registration(&process, ProcessState::Reserved)],
    )?)?)??;
    process.root_identity = RootIdentityState::Unpublished;
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-71-{}",
            serial()
        ))?),
        vec![transition(
            &process,
            1,
            ProcessState::Reserved,
            ProcessState::Starting,
            session_receipt.primary_event.clone(),
        )?],
    )?)?)??;
    Ok(process)
}

fn seed_child_private_state(
    f: &Fixture,
    client: &SqliteClient,
    child: &AgentId,
) -> Result<MessageId, Box<dyn std::error::Error>> {
    let private_message = message()?;
    wait(client.submit(f.send(
        Actor::Human(f.owner.clone()),
        Actor::Agent(child.clone()),
        private_message.clone(),
        "child private mail",
        "child-mail",
    )?)?)??;
    wait(client.submit(f.batch(
        f.admission(
            Scope::Project(f.project.clone()),
            Actor::Agent(child.clone()),
        ),
        Some(request(&format!(
            "fixture-wave2_control_independent-90-{}",
            serial()
        ))?),
        vec![EventBody::WorkingStateSet {
            agent: child.clone(),
            text: InputText::Inline("child private continuity".into()),
            expected: Expected::Absent,
        }],
    )?)?)??;
    Ok(private_message)
}

fn grant_reads_stay_private(
    f: &Fixture,
    reader: &SqliteReader,
    snapshot: &mut SqliteSnapshot,
) -> Check {
    let own_grant = present(snapshot.grant(
        Actor::Agent(f.a.clone()),
        GrantKey::AgentCanCreate(f.a.clone()),
    )?)?;
    assert!(matches!(
        own_grant.current.body,
        EventBody::GrantRecorded { active: true, .. }
    ));
    assert_eq!(
        snapshot
            .event(own_grant.current.header.event)
            .err()
            .ok_or("permission read widened ordinary event visibility")?
            .code,
        StoreErrorCode::ScopeMismatch
    );
    assert_eq!(
        reader
            .snapshot(f.self_scope(&f.b))?
            .grant(
                Actor::Agent(f.a.clone()),
                GrantKey::AgentCanCreate(f.a.clone()),
            )
            .err()
            .ok_or("other agent's private grant became visible")?
            .code,
        StoreErrorCode::ScopeMismatch
    );
    Ok(())
}

fn control_target_is_bounded(
    snapshot: &mut SqliteSnapshot,
    child: &AgentId,
    session: &SessionId,
    process: &ProcessIdentityRecord,
    private_message: MessageId,
) -> Check {
    let control = present(snapshot.control_target(child.clone())?)?;
    assert!(
        matches!(control.profile, Read::Present { value } if matches!(&value.current.body, EventBody::ProfileSaved { agent, .. } if agent == child))
    );
    assert_eq!(control.sessions.len(), 1);
    assert_eq!(control.processes.len(), 1);
    assert!(
        matches!(&control.sessions[0].current.body, EventBody::SessionPrepared { session: id, .. } if *id == *session)
    );
    assert!(
        matches!(&control.processes[0].current.body, EventBody::ProcessTransition { identity, to: ProcessState::Starting, .. } if identity.record == process.record)
    );
    assert!(snapshot.profile(child.clone()).is_err());
    assert!(snapshot.working_state(child.clone()).is_err());
    assert!(snapshot.message(private_message).is_err());
    assert!(snapshot.session(session.clone()).is_err());
    assert!(
        snapshot
            .turns(child.clone(), budget(10, 32768, None)?)
            .is_err()
    );
    assert!(snapshot.resume_head(Actor::Agent(child.clone())).is_err());
    Ok(())
}

fn non_children_are_refused(
    f: &Fixture,
    client: &SqliteClient,
    admission: &Admission,
    snapshot: &mut SqliteSnapshot,
    grandchild: &AgentId,
    other: &AgentId,
) -> Check {
    for forbidden in [f.b.clone(), grandchild.clone(), other.clone()] {
        assert_eq!(
            snapshot
                .control_target(forbidden.clone())
                .err()
                .ok_or("non-child control read admitted")?
                .code,
            StoreErrorCode::CreatorControlRefused
        );
        let attempted = capture::session()?;
        assert_eq!(
            wait(client.submit(f.batch(
                admission.clone(),
                Some(request(&format!(
                    "judge-nested-wave2_control_independent-152-{}",
                    serial()
                ))?),
                vec![launched(f, &attempted, &forbidden)]
            )?)?)?
            .err()
            .ok_or("non-child session write admitted")?
            .code,
            StoreErrorCode::CreatorControlRefused
        );
        let wrong = identity(&forbidden)?;
        assert_eq!(
            wait(client.submit(f.batch(
                admission.clone(),
                Some(request(&format!(
                    "judge-nested-wave2_control_independent-164-{}",
                    serial()
                ))?),
                vec![registration(&wrong, ProcessState::Starting)]
            )?)?)?
            .err()
            .ok_or("non-child process write admitted")?
            .code,
            StoreErrorCode::CreatorControlRefused
        );
    }
    Ok(())
}

fn ungranted_creator_is_refused(
    f: &Fixture,
    client: &SqliteClient,
    reader: &SqliteReader,
    other: &AgentId,
) -> Check {
    let missing_grant = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.b.clone()));
    assert_eq!(
        reader
            .snapshot(f.self_scope(&f.b))?
            .control_target(other.clone())
            .err()
            .ok_or("creator without a grant read its child")?
            .code,
        StoreErrorCode::CreatorControlRefused
    );
    let ungranted_session = capture::session()?;
    assert_eq!(
        wait(client.submit(f.batch(
            missing_grant.clone(),
            Some(request(&format!(
                "judge-nested-wave2_control_independent-187-{}",
                serial()
            ))?),
            vec![launched(f, &ungranted_session, other)]
        )?)?)?
        .err()
        .ok_or("creator without a grant prepared its child")?
        .code,
        StoreErrorCode::CreatorControlRefused
    );
    assert_eq!(
        wait(client.submit(f.batch(
            missing_grant,
            Some(request(&format!(
                "judge-nested-wave2_control_independent-198-{}",
                serial()
            ))?),
            vec![registration(&identity(other)?, ProcessState::Starting)]
        )?)?)?
        .err()
        .ok_or("creator without a grant wrote its child process")?
        .code,
        StoreErrorCode::CreatorControlRefused
    );
    Ok(())
}

fn human_principal_is_refused(
    f: &Fixture,
    client: &SqliteClient,
    admission: &Admission,
    child: &AgentId,
) -> Check {
    let mut human = identity(child)?;
    human.principal = Actor::Human(f.owner.clone());
    assert!(
        wait(client.submit(f.batch(
            admission.clone(),
            Some(request(&format!(
                "judge-nested-wave2_control_independent-211-{}",
                serial()
            ))?),
            vec![registration(&human, ProcessState::Starting)]
        )?)?)?
        .is_err(),
        "creator controlled a human principal"
    );
    Ok(())
}

fn revoked_grant_refuses_new_control(
    f: &Fixture,
    client: &SqliteClient,
    admission: &Admission,
    reader: &SqliteReader,
    snapshot: &mut SqliteSnapshot,
    session: &SessionId,
    child: &AgentId,
) -> Check {
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!(
            "fixture-wave2_control_independent-204-{}",
            serial()
        ))?),
        vec![grant(&f.a, false, revision(1)?)],
    )?)?)??;
    assert_eq!(
        wait(client.submit(f.batch(
            admission.clone(),
            Some(request(&format!("revoked-capture-source-{}", serial()))?),
            vec![capture::source(
                capture::record()?,
                session,
                b"revoked",
                Expected::Absent
            )],
        )?)?)?
        .err()
        .ok_or("revoked creator registered child capture")?
        .code,
        StoreErrorCode::CreatorControlRefused
    );
    // The already measured snapshot keeps its grant and child facts together.
    assert!(matches!(
        snapshot.control_target(child.clone())?,
        Read::Present { .. }
    ));
    let mut current = reader.snapshot(f.self_scope(&f.a))?;
    assert!(matches!(
        present(current.grant(
            Actor::Agent(f.a.clone()),
            GrantKey::AgentCanCreate(f.a.clone()),
        )?)?
        .current
        .body,
        EventBody::GrantRecorded { active: false, .. }
    ));
    assert!(matches!(
        present(snapshot.grant(
            Actor::Agent(f.a.clone()),
            GrantKey::AgentCanCreate(f.a.clone()),
        )?)?
        .current
        .body,
        EventBody::GrantRecorded { active: true, .. }
    ));
    assert_eq!(
        current
            .control_target(child.clone())
            .err()
            .ok_or("revoked creator read admitted")?
            .code,
        StoreErrorCode::CreatorControlRefused
    );
    drop(current);
    Ok(())
}

fn revoked_creator_cannot_write(
    f: &Fixture,
    client: &SqliteClient,
    admission: Admission,
    reader: &SqliteReader,
    mut process: ProcessIdentityRecord,
    session_receipt: CommitReceipt,
    child: AgentId,
) -> Check {
    let new_session = capture::session()?;
    assert_eq!(
        wait(client.submit(f.batch(
            admission.clone(),
            Some(request(&format!(
                "judge-nested-wave2_control_independent-244-{}",
                serial()
            ))?),
            vec![launched(f, &new_session, &child)]
        )?)?)?
        .err()
        .ok_or("revoked creator session write admitted")?
        .code,
        StoreErrorCode::CreatorControlRefused
    );
    process.root_identity = RootIdentityState::Unpublished;
    assert_eq!(
        wait(client.submit(f.batch(
            admission,
            Some(request(&format!(
                "judge-nested-wave2_control_independent-256-{}",
                serial()
            ))?),
            vec![transition(
                &process,
                2,
                ProcessState::Starting,
                ProcessState::StopRequested,
                session_receipt.primary_event
            )?]
        )?)?)?
        .err()
        .ok_or("revoked creator process write admitted")?
        .code,
        StoreErrorCode::CreatorControlRefused
    );
    assert_eq!(head(f, process.record.clone())?.revision.value.get(), 2);
    assert!(matches!(
        reader
            .snapshot(f.scoped(Visibility::Owner))?
            .session(new_session)?,
        Read::Absent { .. }
    ));
    assert!(matches!(
        reader
            .snapshot(f.self_scope(&child))?
            .control_target(child)?,
        Read::Present { .. }
    ));
    Ok(())
}

/// Protects: control inventory refuses overflow rather than silently omitting a live session, and excludes revoked preparations.
#[test]
fn control_inventory_is_complete_or_refuses() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let child = agent()?;
    let submit = |tag: &str, bodies: Vec<EventBody<InputText>>| {
        let key = format!("fixture-wave2_control_independent-{tag}-{}", serial());
        wait(client.submit(f.batch(f.owner_project(), Some(request(&key)?), bodies)?)?)
    };
    submit(
        "281",
        vec![
            grant(&f.a, true, Expected::Absent),
            helper(&f, &child, Some(&f.a)),
        ],
    )??;
    let sessions: Vec<SessionId> = (0..16)
        .map(|_| capture::session())
        .collect::<Result<_, _>>()?;
    let bodies = sessions.iter().map(|id| launched(&f, id, &child)).collect();
    submit("297", bodies)??;
    // The 17th prepared session is refused at write time so bounded reads never overflow.
    let overflow = capture::session()?;
    let refused = submit("overflow", vec![launched(&f, &overflow, &child)])?
        .err()
        .ok_or("writer accepted a 17th prepared session past the control ceiling")?;
    assert_eq!(refused.code, StoreErrorCode::InvalidTransition);
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    assert_eq!(
        present(
            reader
                .snapshot(f.self_scope(&f.a))?
                .control_target(child.clone())?
        )?
        .sessions
        .len(),
        16
    );
    submit(
        "308",
        vec![EventBody::SessionRevoked {
            session: sessions[0].clone(),
            expected: revision(1)?,
            reason: InputText::Inline("failed preparation revoked by independent fixture".into()),
        }],
    )??;
    let control = present(reader.snapshot(f.self_scope(&f.a))?.control_target(child)?)?;
    assert_eq!(control.sessions.len(), 15);
    assert!(control.sessions.iter().all(|entry| matches!(&entry.current.body, EventBody::SessionPrepared { session, .. } if session != &sessions[0])));
    drop(reader);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

/// Protects: a launch that fails after session preparation revokes that preparation; the revoked
/// never-activated preparation must not shadow an older activated-then-ended session for auto-resume,
/// while latest_session keeps reporting the any-state newest for stop/status.
#[test]
fn resume_selector_skips_revoked_preparation_that_never_activated() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let child = agent()?;
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!(
            "fixture-wave2_control_independent-575-{}",
            serial()
        ))?),
        vec![
            grant(&f.a, true, Expected::Absent),
            helper(&f, &child, Some(&f.a)),
            EventBody::ProfileSaved {
                agent: child.clone(),
                profile: Profile {
                    provider_settings: Default::default(),
                    provider: Provider::Claude,
                    model: None,
                    permission: PermissionProfile::WorkspaceWrite,
                    harness: None,
                    named_profile: "workspace-write".into(),
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            },
        ],
    )?)?)??;
    let admission = f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone()));
    let first = capture::session()?;
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-594-{}",
            serial()
        ))?),
        vec![launched(&f, &first, &child)],
    )?)?)??;
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-602-{}",
            serial()
        ))?),
        vec![capture::activated(&first)?],
    )?)?)??;
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-609-{}",
            serial()
        ))?),
        vec![EventBody::SessionEnded {
            session: first.clone(),
            expected: revision(2)?,
            reason: InputText::Inline("finished before the failed relaunch".into()),
            final_turn: None,
            final_cursor: None,
        }],
    )?)?)??;
    let second = capture::session()?;
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-626-{}",
            serial()
        ))?),
        vec![launched(&f, &second, &child)],
    )?)?)??;
    wait(client.submit(f.batch(
        admission.clone(),
        Some(request(&format!(
            "fixture-wave2_control_independent-633-{}",
            serial()
        ))?),
        vec![EventBody::SessionRevoked {
            session: second.clone(),
            expected: revision(1)?,
            reason: InputText::Inline("launch failed before first use".into()),
        }],
    )?)?)??;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let control = present(reader.snapshot(f.self_scope(&f.a))?.control_target(child)?)?;
    let latest = present(control.latest_session)?;
    assert!(
        matches!(&latest.current.body, EventBody::SessionRevoked { session, .. } if session == &second)
    );
    let resume = present(control.resume_session)?;
    assert!(
        matches!(&resume.current.body, EventBody::SessionEnded { session, .. } if session == &first)
    );
    drop(reader);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

/// Protects: the control target retains every root the project moved away
/// from, newest move first and de-duplicated, so a launch can find a resumed
/// provider transcript under the slug of the root where it was written.
#[test]
fn control_target_retains_every_moved_from_root_newest_first() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let root = |name: &str| -> Result<Root, Box<dyn std::error::Error>> {
        let path = se_types::NativePath::from_local(std::env::temp_dir().join(name))?;
        Ok(Root {
            canonical_key: serde_json::to_vec(&path)?,
            path,
        })
    };
    let moved = |f: &Fixture,
                 from: Root,
                 to: Root,
                 rev: u64|
     -> Result<EventBody<InputText>, Box<dyn std::error::Error>> {
        Ok(EventBody::ProjectMoved {
            project: f.project.clone(),
            name: "Project".into(),
            from: vec![from],
            to,
            head: None,
            branch: None,
            expected: revision(rev)?,
        })
    };
    let read_roots =
        |f: &Fixture| -> Result<Vec<se_types::NativePath>, Box<dyn std::error::Error>> {
            let reader = present(SqliteFactory::open_reader(&f.options)?)?;
            let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
            let control = present(snapshot.launch_control_target(f.a.clone())?)?;
            Ok(control.moved_from_roots)
        };
    assert_eq!(read_roots(&f)?, Vec::<se_types::NativePath>::new());
    let a = root("moved-root-a")?;
    let b = root("moved-root-b")?;
    let c = root("moved-root-c")?;
    let d = root("moved-root-d")?;
    // Reusing a former root puts it back first exactly once.
    for (index, (from, to, expected)) in [
        (&a, &b, vec![a.path.clone()]),
        (&b, &c, vec![b.path.clone(), a.path.clone()]),
        (&c, &a, vec![c.path.clone(), b.path.clone(), a.path.clone()]),
        (&a, &d, vec![a.path.clone(), c.path.clone(), b.path.clone()]),
    ]
    .into_iter()
    .enumerate()
    {
        let rev = u64::try_from(index)? + 1;
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request(&format!("move-{rev}-{}", serial()))?),
                vec![moved(&f, from.clone(), to.clone(), rev)?],
            )?,
            &*lease,
        )?;
        assert_eq!(read_roots(&f)?, expected);
    }

    let mut from = d;
    let mut expected = vec![a.path, c.path, b.path];
    for rev in 5..=65 {
        let next = root(&format!("moved-root-{rev}"))?;
        expected.insert(0, from.path.clone());
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request(&format!("move-{rev}-{}", serial()))?),
                vec![moved(&f, from, next.clone(), rev)?],
            )?,
            &*lease,
        )?;
        from = next;
    }
    assert_eq!(read_roots(&f)?, expected);
    drop(direct);
    Ok(())
}
