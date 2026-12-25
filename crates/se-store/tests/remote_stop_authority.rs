#![cfg(any(target_os = "linux", target_os = "macos", windows))]

#[path = "support/store_fixture.rs"]
mod fixture;
#[path = "support/host_fixture.rs"]
mod native_host;

use fixture::*;
use native_host::*;
use rusqlite::{Connection, OpenFlags};
use se_store::{remote::*, *};
use se_types::{Generation, LifecycleId, SessionId, Sha256, remote::*};
use std::{
    future::Future,
    sync::Arc,
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Case<T> = Result<T, Box<dyn std::error::Error>>;

fn now_us() -> Case<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}

fn pairing(
    f: &Fixture,
    remaining_us: i64,
) -> Case<(GrantRecord, RemoteAttribution, RemoteSourceSession)> {
    let expires_at_us = now_us()? + remaining_us;
    let issued_at_us = expires_at_us - GRANT_INACTIVITY_US;
    let grant = GrantRecord {
        grant: RemoteGrantId::from_parts(1, [1; 10])?,
        principal: RemotePrincipalId::from_parts(1, [2; 10])?,
        device: RemoteDeviceId::from_parts(1, [3; 10])?,
        credential_sha256: CredentialDigest([1; 32]),
        host: RemoteHostId(Sha256::from_bytes([2; 32])),
        store: f.store.clone(),
        subject: RemoteSubject::Machine {
            host: RemoteHostId(Sha256::from_bytes([3; 32])),
        },
        scope: RemoteScope {
            targets: vec![],
            verbs: vec![RemoteVerb::List],
        },
        issued_at_us,
        last_use_at_us: issued_at_us,
        expires_at_us,
        state: GrantState::Active,
        authority_revision: Revision {
            value: std::num::NonZeroU64::MIN,
        },
        lease_revision: Revision {
            value: std::num::NonZeroU64::MIN,
        },
    };
    let caller = RemoteAttribution {
        host: grant.host,
        store: grant.store.clone(),
        principal: grant.principal.clone(),
        grant: grant.grant.clone(),
        device: grant.device.clone(),
        authority_revision: 1,
        source: None,
    };
    let RemoteSubject::Machine { host } = grant.subject;
    let source = RemoteSourceSession {
        host,
        project: f.project.clone(),
        agent: f.a.clone(),
        session: SessionId::from_parts(1, [4; 10])?,
        generation: Generation::new(1)?,
        parent: None,
    };
    Ok((grant, caller, source))
}

fn connect(f: &Fixture, client: &SqliteClient, grant: GrantRecord) -> Check {
    wait(client.submit(f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request("connect")?),
        vec![EventBody::RemoteSecurity {
            transition: SecurityTransition::Connect {
                grant: Box::new(grant),
            },
        }],
    )?)?)??;
    Ok(())
}

fn remote_batch(
    f: &Fixture,
    caller: &RemoteAttribution,
    name: &str,
    events: Vec<EventBody<InputText>>,
) -> Case<AtomicBatch> {
    let admission = f.admission(
        Scope::Project(f.project.clone()),
        Actor::Remote(caller.principal.clone()),
    );
    let mut batch = f.batch(admission, Some(request(name)?), events)?;
    for event in &mut batch.events {
        event.header.door = Door::Host;
    }
    Ok(batch)
}

fn saved(permission: PermissionProfile, external: bool) -> Profile {
    Profile {
        provider: Provider::Claude,
        named_profile: "default".into(),
        permission,
        provider_settings: Default::default(),
        harness: None,
        model: None,
        effort: None,
        external,
    }
}

fn save(
    f: &Fixture,
    client: &SqliteClient,
    target: &RemoteTarget,
    profile: Profile,
    expected: Expected,
    key: &str,
) -> Check {
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request(&format!("profile-{key}"))?),
        vec![EventBody::ProfileSaved {
            agent: target.agent.clone(),
            profile,
            expected,
        }],
    )?)?)??;
    Ok(())
}

/// The Owner's launch consent for `target` covering `reviewed`, or its revocation.
fn submit_consent(
    f: &Fixture,
    client: &SqliteClient,
    caller: &RemoteAttribution,
    target: &RemoteTarget,
    (allowed, expected, reviewed): (bool, Option<Revision>, Option<&LaunchReview>),
    key: &str,
) -> Case<StoreResult<CommitReceipt>> {
    wait(client.submit(f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request(&format!("permission-{key}"))?),
        vec![EventBody::RemoteSecurity {
            transition: SecurityTransition::LaunchPermission {
                change: LaunchPermissionChange {
                    grant: caller.grant.clone(),
                    target: target.clone(),
                    allowed,
                    expected,
                    reviewed: reviewed.cloned(),
                },
            },
        }],
    )?)?)
}

fn consent(
    f: &Fixture,
    client: &SqliteClient,
    caller: &RemoteAttribution,
    target: &RemoteTarget,
    change: (bool, Option<Revision>, Option<&LaunchReview>),
    key: &str,
) -> Check {
    submit_consent(f, client, caller, target, change, key)??;
    Ok(())
}

/// What the destination resolves for `profile` saved at `revision`, with
/// `network` access under its configuration and no Git writes.
fn review(profile: &Profile, revision: u64, network: bool) -> Case<LaunchReview> {
    let sandbox = match profile.permission {
        PermissionProfile::ReadOnly => LaunchSandbox::ReadOnly,
        PermissionProfile::WorkspaceWrite => LaunchSandbox::WorkspaceWrite,
        PermissionProfile::NamedFullBypass => LaunchSandbox::FullAccess,
    };
    let access = LaunchAccess {
        sandbox,
        preset: LaunchPreset::Default,
        network,
        git_write: false,
    };
    Ok(launch_review(nth(revision)?, profile, access)?)
}

/// A source agent ceiling that admits every workspace launch.
const WIDE: LaunchAccess = LaunchAccess {
    sandbox: LaunchSandbox::WorkspaceWrite,
    preset: LaunchPreset::Full,
    network: true,
    git_write: true,
};

fn nth(value: u64) -> Case<Revision> {
    Ok(Revision {
        value: std::num::NonZeroU64::new(value).ok_or("revisions start at 1")?,
    })
}

/// The C1 reservation a remote launch of `target` planned at `review`
/// commits; a source agent launches within a ceiling that admits it.
fn reserve(
    f: &Fixture,
    client: &SqliteClient,
    caller: &RemoteAttribution,
    target: RemoteTarget,
    (review, number): (&LaunchReview, u8),
) -> Case<(LaunchAttribution, StoreResult<CommitReceipt>)> {
    let child = caller.source.is_some().then_some(RemoteChild {
        ceiling: WIDE,
        max_preset: None,
    });
    let basis = LaunchBasis {
        review: review.clone(),
        child,
        worker_review: None,
    };
    reserve_within(f, client, caller, target, (basis, number))
}

fn reserve_within(
    f: &Fixture,
    client: &SqliteClient,
    caller: &RemoteAttribution,
    target: RemoteTarget,
    (basis, number): (LaunchBasis, u8),
) -> Case<(LaunchAttribution, StoreResult<CommitReceipt>)> {
    let record = LaunchAttribution {
        target,
        expected_profile: nth(basis.review.profile)?,
        session: SessionId::from_parts(1, [number; 10])?,
        lifecycle: LifecycleId::from_parts(1, [number; 10])?,
        attribution: caller.clone(),
        details: None,
        delegated_from: None,
        basis: Some(Box::new(basis)),
    };
    let committed = wait(client.submit(remote_batch(
        f,
        caller,
        &format!("launch-{number}"),
        vec![
            EventBody::SessionPrepared {
                session: record.session.clone(),
                agent: record.target.agent.clone(),
                provider: Provider::Claude,
                harness: se_store::SessionHarness::Recorded(None),
                surface: None,
                native_ref: "remote-stop-fixture".into(),
                consent: Consent::Capture,
                generation: 1,
                expected: Expected::Absent,
            },
            EventBody::ProcessRegistered {
                initial: ProcessState::Reserved,
                identity: Box::new(ProcessIdentityRecord {
                    record: record.lifecycle.clone(),
                    principal: Actor::Agent(record.target.agent.clone()),
                    session: Some(record.session.clone()),
                    root_identity: RootIdentityState::NoChildCreated,
                    instance: RecordedIdentity::Absent {
                        reason: "reserved fixture".into(),
                    },
                    custody: NativeCustody {
                        format_version: 1,
                        record: vec![1],
                    },
                    containment: ContainmentFact::NotLaunched,
                }),
            },
            EventBody::RemoteLaunchAttributed {
                record: record.clone(),
            },
        ],
    )?)?)?;
    Ok((record, committed))
}

fn launch(
    f: &Fixture,
    client: &SqliteClient,
    caller: &RemoteAttribution,
    target: RemoteTarget,
    number: u8,
) -> Case<LaunchAttribution> {
    let key = number.to_string();
    let profile = saved(PermissionProfile::ReadOnly, false);
    let reviewed = review(&profile, 1, false)?;
    save(f, client, &target, profile, Expected::Absent, &key)?;
    consent(
        f,
        client,
        caller,
        &target,
        (true, None, Some(&reviewed)),
        &key,
    )?;
    let (record, committed) = reserve(f, client, caller, target, (&reviewed, number))?;
    committed?;
    Ok(record)
}

fn submit_stop(
    f: &Fixture,
    writer: &SqliteClient,
    caller: &RemoteAttribution,
    launch: &LaunchAttribution,
    key: &str,
) -> Case<<SqliteClient as WriterClient>::Completion> {
    Ok(writer.submit_with_stop_context(
        remote_batch(
            f,
            caller,
            key,
            vec![EventBody::SessionRevoked {
                session: launch.session.clone(),
                expected: revision(1)?,
                reason: InputText::Inline("fixture stop".into()),
            }],
        )?,
        Some(Arc::new(RemoteStopAuthority {
            caller: caller.clone(),
            target: launch.target.clone(),
            session: launch.session.clone(),
        })),
    )?)
}

fn stop(
    f: &Fixture,
    writer: &SqliteClient,
    caller: &RemoteAttribution,
    launch: &LaunchAttribution,
    key: &str,
) -> Case<StoreResult<CommitReceipt>> {
    wait(submit_stop(f, writer, caller, launch, key)?)
}

#[test]
fn writer_checks_the_source_principal_against_the_durable_launch_in_its_transaction() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, source) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant)?;
    let origin = RemoteAttribution {
        source: Some(source.clone()),
        ..owner.clone()
    };
    let peer = RemoteAttribution {
        source: Some(RemoteSourceSession {
            agent: f.b.clone(),
            ..source
        }),
        ..owner.clone()
    };
    let target = |agent| RemoteTarget {
        project: f.project.clone(),
        agent,
    };
    let owners_launch = launch(&f, &client, &owner, target(f.a.clone()), 10)?;
    let agents_launch = launch(&f, &client, &origin, target(f.b.clone()), 11)?;
    for (record, allowed, key) in [
        (&owners_launch, &owner, "stop-owner"),
        (&agents_launch, &origin, "stop-origin"),
    ] {
        let error = stop(&f, &client, &peer, record, key)?
            .err()
            .ok_or("unrelated source stopped work")?;
        assert_eq!(error.code, StoreErrorCode::ScopeMismatch);
        let receipt = stop(&f, &client, allowed, record, key)??;
        assert_eq!(receipt.state, CommitState::Committed);
        assert_eq!(
            stop(&f, &client, &peer, record, key)?
                .err()
                .ok_or("unrelated source replayed stop")?
                .code,
            StoreErrorCode::ScopeMismatch
        );
    }
    let owner_replay = stop(&f, &client, &owner, &agents_launch, "stop-origin")??;
    assert_eq!(owner_replay.state, CommitState::Replayed);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn writer_refuses_a_stop_that_waited_past_machine_grant_expiry() -> Check {
    let mut f = Fixture::new()?;
    f.options.busy_timeout = Duration::from_millis(5_000);
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let holder = Connection::open_with_flags(
        f.options.state_directory.join("state.db"),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (grant, caller, _) = pairing(&f, 4_000_000)?;
    let expires_at_us = grant.expires_at_us;
    connect(&f, &client, grant)?;
    let record = launch(
        &f,
        &client,
        &caller,
        RemoteTarget {
            project: f.project.clone(),
            agent: f.a.clone(),
        },
        10,
    )?;

    holder.execute_batch("BEGIN IMMEDIATE")?;
    let mut pending = std::pin::pin!(submit_stop(&f, &client, &caller, &record, "stop-expiring")?);
    // Give the idle writer time to reach SQLite while the grant is still active.
    thread::sleep(Duration::from_millis(100));
    let remaining_us = expires_at_us - now_us()?;
    assert!(
        remaining_us > 0,
        "the stop must be pending before grant expiry"
    );
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(pending.as_mut().poll(&mut context), Poll::Pending));

    thread::sleep(Duration::from_micros(u64::try_from(remaining_us)?));
    assert!(now_us()? >= expires_at_us);
    assert!(matches!(pending.as_mut().poll(&mut context), Poll::Pending));
    holder.execute_batch("ROLLBACK")?;

    let error = wait(pending)?
        .err()
        .ok_or("expired grant stopped a session")?;
    assert_eq!(error.code, StoreErrorCode::ScopeMismatch);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn a_source_agent_that_only_launched_is_listed_for_its_owner_to_revoke() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, source) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant)?;
    let origin = RemoteAttribution {
        source: Some(source.clone()),
        ..owner
    };
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.b.clone(),
    };
    // This source agent never sent mail; its launch alone must list it.
    launch(&f, &client, &origin, target, 12)?;
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let (contacts, more) = reader.read_phase()?.remote_source_contacts(None, 10)?;
    assert!(!more);
    assert!(
        contacts.iter().any(|c| c.address == source.address()),
        "a launching source agent is absent from the permissions listing"
    );
    Ok(())
}

fn refused(committed: StoreResult<CommitReceipt>, why: &str, names: &str) -> Check {
    let error = committed.err().ok_or(format!("committed {why}"))?;
    assert_eq!(error.code, StoreErrorCode::ScopeMismatch, "{why}");
    assert!(
        error.cause.contains(names),
        "{why}: refusal does not name {names:?}: {}",
        error.cause
    );
    Ok(())
}

#[test]
fn launch_consent_covers_only_the_saved_profile_the_owner_reviewed() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, _) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant)?;
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let narrow = saved(PermissionProfile::ReadOnly, false);
    let shown = review(&narrow, 1, false)?;
    save(&f, &client, &target, narrow, Expected::Absent, "reviewed")?;
    consent(
        &f,
        &client,
        &owner,
        &target,
        (true, None, Some(&shown)),
        "reviewed",
    )?;
    // A profile widened after consent no longer carries it, even though the
    // reservation names the current profile revision.
    let wide = saved(PermissionProfile::WorkspaceWrite, false);
    let widened = review(&wide, 2, false)?;
    save(&f, &client, &target, wide, revision(1)?, "widened")?;
    let (_, committed) = reserve(&f, &client, &owner, target.clone(), (&widened, 20))?;
    refused(
        committed,
        "a launch past the reviewed profile",
        "allow it again",
    )?;
    let again = (true, Some(nth(1)?), Some(&widened));
    consent(&f, &client, &owner, &target, again, "again")?;
    let (_, committed) = reserve(&f, &client, &owner, target, (&widened, 21))?;
    assert_eq!(committed?.state, CommitState::Committed);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn writer_refuses_an_agent_launch_of_a_profile_remote_delegation_never_admits() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, source) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant)?;
    let origin = RemoteAttribution {
        source: Some(source),
        ..owner.clone()
    };
    for (agent, profile, number) in [
        (
            f.a.clone(),
            saved(PermissionProfile::WorkspaceWrite, true),
            30,
        ),
        (
            f.b.clone(),
            saved(PermissionProfile::NamedFullBypass, false),
            32,
        ),
    ] {
        let target = RemoteTarget {
            project: f.project.clone(),
            agent,
        };
        let key = number.to_string();
        let shown = review(&profile, 1, false)?;
        save(&f, &client, &target, profile, Expected::Absent, &key)?;
        consent(
            &f,
            &client,
            &owner,
            &target,
            (true, None, Some(&shown)),
            &key,
        )?;
        let (_, committed) = reserve(&f, &client, &origin, target.clone(), (&shown, number))?;
        refused(
            committed,
            "an agent launch past remote policy",
            "full access",
        )?;
        // The Owner's own launch keeps the consent-only admission.
        let (_, committed) = reserve(&f, &client, &owner, target, (&shown, number + 1))?;
        assert_eq!(committed?.state, CommitState::Committed);
    }
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn a_recorded_launch_stops_after_its_consent_is_revoked_and_its_profile_changes() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, source) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant)?;
    let origin = RemoteAttribution {
        source: Some(source),
        ..owner.clone()
    };
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let launched = launch(&f, &client, &origin, target.clone(), 40)?;
    consent(
        &f,
        &client,
        &owner,
        &target,
        (false, Some(nth(1)?), None),
        "revoked",
    )?;
    let wide = saved(PermissionProfile::WorkspaceWrite, false);
    let changed = review(&wide, 2, false)?;
    save(&f, &client, &target, wide, revision(1)?, "changed")?;
    let (_, relaunch) = reserve(&f, &client, &origin, target, (&changed, 41))?;
    assert_eq!(
        relaunch.err().ok_or("revoked consent launched")?.code,
        StoreErrorCode::ScopeMismatch
    );
    let receipt = stop(&f, &client, &origin, &launched, "stop-revoked")??;
    assert_eq!(receipt.state, CommitState::Committed);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn an_allow_never_covers_a_profile_saved_after_its_owner_was_shown_it() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, _) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant)?;
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let narrow = saved(PermissionProfile::ReadOnly, false);
    let shown = review(&narrow, 1, false)?;
    save(&f, &client, &target, narrow, Expected::Absent, "shown")?;
    // The profile widens while the Owner reads the narrow one.
    let wide = saved(PermissionProfile::WorkspaceWrite, false);
    save(&f, &client, &target, wide.clone(), revision(1)?, "edited")?;
    for (reviewed, key) in [(Some(&shown), "stale"), (None, "unreviewed")] {
        let error = submit_consent(&f, &client, &owner, &target, (true, None, reviewed), key)?
            .err()
            .ok_or("an allow covered a profile its Owner was not shown")?;
        assert_eq!(error.code, StoreErrorCode::RevisionConflict, "{key}");
    }
    let current = review(&wide, 2, false)?;
    consent(
        &f,
        &client,
        &owner,
        &target,
        (true, None, Some(&current)),
        "current",
    )?;
    let (_, committed) = reserve(&f, &client, &owner, target, (&current, 60))?;
    assert_eq!(committed?.state, CommitState::Committed);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn consent_stops_admitting_launches_once_configuration_changes_the_reviewed_permissions() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, source) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant.clone())?;
    let origin = RemoteAttribution {
        source: Some(source),
        ..owner.clone()
    };
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let profile = saved(PermissionProfile::ReadOnly, false);
    let shown = review(&profile, 1, false)?;
    save(
        &f,
        &client,
        &target,
        profile.clone(),
        Expected::Absent,
        "drift",
    )?;
    consent(
        &f,
        &client,
        &owner,
        &target,
        (true, None, Some(&shown)),
        "drift",
    )?;
    // The same saved revision now resolves with network access.
    let drifted = review(&profile, 1, true)?;
    for (caller, number) in [(&owner, 70), (&origin, 71)] {
        let (_, committed) = reserve(&f, &client, caller, target.clone(), (&drifted, number))?;
        refused(
            committed,
            "a launch under permissions the Owner never reviewed",
            "allow it again",
        )?;
    }
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let (mut candidates, _) =
        reader
            .read_phase()?
            .remote_launch_candidates(&grant.grant, None, 4)?;
    let candidate = candidates
        .iter_mut()
        .find(|c| c.target == target)
        .ok_or("the consented agent is not listed")?;
    candidate.review = Some(drifted);
    assert!(
        !candidate.consent_current(),
        "stale consent is reported as current"
    );
    candidate.review = Some(shown.clone());
    assert!(candidate.consent_current());
    let (_, committed) = reserve(&f, &client, &origin, target, (&shown, 72))?;
    assert_eq!(committed?.state, CommitState::Committed);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn writer_holds_an_agent_launch_to_its_ceiling_in_every_dimension() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let (grant, owner, source) = pairing(&f, GRANT_INACTIVITY_US)?;
    connect(&f, &client, grant)?;
    let origin = RemoteAttribution {
        source: Some(source),
        ..owner.clone()
    };
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let profile = saved(PermissionProfile::WorkspaceWrite, false);
    let shown = launch_review(nth(1)?, &profile, WIDE)?;
    save(&f, &client, &target, profile, Expected::Absent, "ceiling")?;
    consent(
        &f,
        &client,
        &owner,
        &target,
        (true, None, Some(&shown)),
        "ceiling",
    )?;
    let narrower = |sandbox, preset, network, git_write| LaunchAccess {
        sandbox,
        preset,
        network,
        git_write,
    };
    let limits = [
        (
            narrower(LaunchSandbox::ReadOnly, LaunchPreset::Full, true, true),
            None,
        ),
        (
            narrower(
                LaunchSandbox::WorkspaceWrite,
                LaunchPreset::Default,
                true,
                true,
            ),
            None,
        ),
        (
            narrower(
                LaunchSandbox::WorkspaceWrite,
                LaunchPreset::Full,
                false,
                true,
            ),
            None,
        ),
        (
            narrower(
                LaunchSandbox::WorkspaceWrite,
                LaunchPreset::Full,
                true,
                false,
            ),
            None,
        ),
        (WIDE, Some(LaunchPreset::Default)),
    ];
    for (number, (ceiling, max_preset)) in (80..).zip(limits) {
        let child = Some(RemoteChild {
            ceiling,
            max_preset,
        });
        let basis = LaunchBasis {
            review: shown.clone(),
            child,
            worker_review: None,
        };
        let (_, committed) = reserve_within(&f, &client, &origin, target.clone(), (basis, number))?;
        refused(
            committed,
            "an agent launch broader than its ceiling",
            "broader than the calling agent's",
        )?;
    }
    let unstated = LaunchBasis {
        review: shown.clone(),
        child: None,
        worker_review: None,
    };
    let (_, committed) = reserve_within(&f, &client, &origin, target.clone(), (unstated, 90))?;
    refused(
        committed,
        "an agent launch with no ceiling",
        "did not state",
    )?;
    let (_, committed) = reserve(&f, &client, &origin, target, (&shown, 91))?;
    assert_eq!(committed?.state, CommitState::Committed);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}
