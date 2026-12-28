//! A creator or active captain stops and force-relaunches agents another
//! principal launched: the exact process and session heads it needs are read
//! under target control, never through the private point reads, and an
//! ordinary peer is still refused.
#![cfg(any(target_os = "linux", windows))]
use se_store::*;
use se_types::{AgentId, LifecycleId, Read, SessionId};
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
#[allow(dead_code, reason = "only process and principal shapes are shared")]
mod control_fixture;
use control_fixture::*;

type Out<T> = Result<T, Box<dyn std::error::Error>>;

fn submit(
    f: &Fixture,
    client: &SqliteClient,
    events: Vec<EventBody<InputText>>,
) -> Out<CommitReceipt> {
    let admission = f.owner_project();
    let key = request(&format!("fixture-control-reads-{}", serial()))?;
    Ok(wait(client.submit(f.batch(
        admission,
        Some(key),
        events,
    )?)?)??)
}

/// The Owner launches `child` (a session, then a starting process).
fn owner_launch(
    f: &Fixture,
    client: &SqliteClient,
    child: &AgentId,
    session: &SessionId,
) -> Out<ProcessIdentityRecord> {
    let mut prepared = capture::prepared(f, session, child);
    if let EventBody::SessionPrepared { native_ref, .. } = &mut prepared {
        *native_ref = fresh_reference(Provider::Claude, session);
    }
    let launched = submit(f, client, vec![prepared])?;
    let mut process = identity(child)?;
    process.root_identity = RootIdentityState::NoChildCreated;
    process.session = Some(session.clone());
    submit(
        f,
        client,
        vec![registration(&process, ProcessState::Reserved)],
    )?;
    process.root_identity = RootIdentityState::Unpublished;
    let starting = transition(
        &process,
        1,
        ProcessState::Reserved,
        ProcessState::Starting,
        launched.primary_event,
    )?;
    submit(f, client, vec![starting])?;
    Ok(process)
}

#[test]
fn creator_controls_the_owner_launch_of_its_child() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let child = agent()?;
    submit(
        &f,
        &client,
        vec![
            grant(&f.a, true, Expected::Absent),
            helper(&f, &child, Some(&f.a)),
        ],
    )?;
    let session = capture::session()?;
    let process = owner_launch(&f, &client, &child, &session)?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut creator = reader.snapshot(f.self_scope(&f.a))?;
    // The private point reads stay closed to the creator.
    assert!(!matches!(
        creator.process(process.record.clone()),
        Ok(Read::Present { .. })
    ));
    assert!(creator.session(session.clone()).is_err());
    let head = present(creator.control_process(child.clone(), process.record.clone())?)?;
    assert!(
        matches!(&head.current.body, EventBody::ProcessTransition { identity, .. } if identity.record == process.record)
    );
    let binding = present(creator.control_session(child.clone(), session.clone())?)?;
    assert!(
        matches!(&binding.current.body, EventBody::SessionPrepared { session: id, .. } if *id == session)
    );
    let mut peer = reader.snapshot(f.self_scope(&f.b))?;
    assert!(
        peer.control_process(child.clone(), process.record.clone())
            .is_err(),
        "a peer read another agent's process under control"
    );
    assert!(
        peer.control_session(child, session).is_err(),
        "a peer read another agent's session under control"
    );
    drop((creator, peer, reader));
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn control_inventory_distinguishes_caller_refusal_from_an_unrelated_head() -> Check {
    let f = Fixture::new()?;
    let (direct, lease) = f.direct()?;
    direct.close()?;
    drop(lease);
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut guest = reader.snapshot(ReadScope {
        admission: f.admission(Scope::Project(f.project.clone()), Actor::Guest),
        visibility: Visibility::Guest,
    })?;
    assert!(
        matches!(guest.control_target(f.a.clone()), Err(error) if error.code == StoreErrorCode::ScopeMismatch)
    );
    drop(guest);

    // Keep the events intact but point one agent's projection at the other's
    // registration. Even the owner must see a failed inventory read.
    let db = rusqlite::Connection::open(f.options.state_directory.join("state.db"))?;
    assert_eq!(db.execute(
        "UPDATE principals SET last_seq=(SELECT max(last_seq) FROM principals WHERE principal_kind='agent')
         WHERE first_seq=(SELECT min(first_seq) FROM principals WHERE principal_kind='agent')",
        [],
    )?, 1);
    drop(db);
    let mut owner = reader.snapshot(f.scoped(Visibility::Owner))?;
    let error = owner
        .control_target(f.a.clone())
        .err()
        .ok_or("foreign head accepted")?;
    assert_eq!(error.code, StoreErrorCode::Corrupt);
    Ok(())
}
