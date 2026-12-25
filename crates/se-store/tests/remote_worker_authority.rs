#![cfg(any(target_os = "linux", target_os = "macos", windows))]
//! Write-transaction authority bounds for remote delegated workers.

#[path = "support/store_fixture.rs"]
mod fixture;
#[path = "support/host_fixture.rs"]
mod native_host;

use fixture::*;
use native_host::*;
use se_store::{remote::*, *};
use se_types::{AgentId, Generation, LifecycleId, SessionId, Sha256, remote::*};
use std::time::{SystemTime, UNIX_EPOCH};

type Case<T> = Result<T, Box<dyn std::error::Error>>;

fn now_us() -> Case<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}

fn nth(n: u64) -> Case<Revision> {
    Ok(Revision {
        value: std::num::NonZeroU64::new(n).ok_or("nonzero revision")?,
    })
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
        authority_revision: nth(1)?,
        lease_revision: nth(1)?,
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

fn saved_profile() -> Profile {
    Profile {
        provider: Provider::Claude,
        named_profile: "default".into(),
        permission: PermissionProfile::WorkspaceWrite,
        provider_settings: Default::default(),
        harness: None,
        model: None,
        effort: None,
        external: false,
    }
}

fn refused(result: StoreResult<CommitReceipt>, label: &str, needle: &str) -> Check {
    let err = match result {
        Err(err) => err,
        Ok(receipt) => return Err(format!("{label} unexpectedly committed: {receipt:?}").into()),
    };
    assert_eq!(
        err.code,
        StoreErrorCode::ScopeMismatch,
        "unexpected code for {label}: {err}"
    );
    assert!(
        err.to_string().contains(needle),
        "expected {needle:?} in {label} error, got: {}",
        err
    );
    Ok(())
}

struct AnchorSetup {
    origin: RemoteAttribution,
    anchor: RemoteTarget,
    anchor_access: LaunchAccess,
    anchor_review: LaunchReview,
}

fn setup_anchor(f: &Fixture, client: &SqliteClient) -> Case<AnchorSetup> {
    let (grant, mut origin, source) = pairing(f, 300 * 1_000_000)?;
    origin.source = Some(source);
    wait(client.submit(f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request("connect")?),
        vec![EventBody::RemoteSecurity {
            transition: SecurityTransition::Connect {
                grant: Box::new(grant),
            },
        }],
    )?)?)??;
    let anchor = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let anchor_profile = saved_profile();
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("anchor-profile")?),
        vec![EventBody::ProfileSaved {
            agent: anchor.agent.clone(),
            profile: anchor_profile.clone(),
            expected: Expected::Absent,
        }],
    )?)?)??;
    let anchor_access = LaunchAccess {
        sandbox: LaunchSandbox::WorkspaceWrite,
        preset: LaunchPreset::Default,
        network: false,
        git_write: false,
    };
    let anchor_review = se_store::remote::launch_review(nth(1)?, &anchor_profile, anchor_access)?;
    wait(client.submit(f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request("anchor-consent")?),
        vec![EventBody::RemoteSecurity {
            transition: SecurityTransition::LaunchPermission {
                change: LaunchPermissionChange {
                    grant: origin.grant.clone(),
                    target: anchor.clone(),
                    allowed: true,
                    expected: None,
                    reviewed: Some(anchor_review.clone()),
                },
            },
        }],
    )?)?)??;
    Ok(AnchorSetup {
        origin,
        anchor,
        anchor_access,
        anchor_review,
    })
}

fn worker_create_batch(
    f: &Fixture,
    setup: &AnchorSetup,
    worker_id: &AgentId,
    name: &str,
    worker_access: LaunchAccess,
) -> Case<AtomicBatch> {
    remote_batch(
        f,
        &setup.origin,
        name,
        vec![
            EventBody::PrincipalRegistered {
                principal: Actor::Agent(worker_id.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: Some(Actor::Agent(f.a.clone())),
                name: name.into(),
                role: "helper".into(),
                ephemeral: Some(EphemeralSpec {
                    one_shot: true,
                    ttl_seconds: 600,
                    idle_ttl: false,
                    worktree: None,
                }),
                expected: Expected::Absent,
            },
            EventBody::ProfileSaved {
                agent: worker_id.clone(),
                profile: saved_profile(),
                expected: Expected::Absent,
            },
            EventBody::RemoteDelegateAttributed {
                record: DelegateAttribution {
                    anchor: setup.anchor.clone(),
                    worker: worker_id.clone(),
                    attribution: setup.origin.clone(),
                    review: Some(setup.anchor_review.clone()),
                    worker_access: Some(worker_access),
                },
            },
        ],
    )
}

fn reserve_worker(
    f: &Fixture,
    client: &SqliteClient,
    setup: &AnchorSetup,
    worker_id: &AgentId,
    worker_review: Option<LaunchReview>,
    num: u8,
) -> Case<StoreResult<CommitReceipt>> {
    let session = SessionId::from_parts(2, [num; 10])?;
    let lifecycle = LifecycleId::from_parts(2, [num; 10])?;
    let record = LaunchAttribution {
        target: RemoteTarget {
            project: f.project.clone(),
            agent: worker_id.clone(),
        },
        expected_profile: nth(1)?,
        session: session.clone(),
        lifecycle: lifecycle.clone(),
        attribution: setup.origin.clone(),
        details: None,
        delegated_from: Some(setup.anchor.clone()),
        basis: Some(Box::new(LaunchBasis {
            review: setup.anchor_review.clone(),
            child: None,
            worker_review,
        })),
    };
    let batch = remote_batch(
        f,
        &setup.origin,
        &format!("worker-reserve-{num}"),
        vec![
            EventBody::SessionPrepared {
                session,
                agent: worker_id.clone(),
                provider: Provider::Claude,
                harness: se_store::SessionHarness::Recorded(None),
                surface: None,
                native_ref: "remote-worker-fixture".into(),
                consent: Consent::Capture,
                generation: 1,
                expected: Expected::Absent,
            },
            EventBody::ProcessRegistered {
                initial: ProcessState::Reserved,
                identity: Box::new(ProcessIdentityRecord {
                    record: lifecycle,
                    principal: Actor::Agent(worker_id.clone()),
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
            EventBody::RemoteLaunchAttributed { record },
        ],
    )?;
    wait(client.submit(batch)?)
}

#[test]
fn remote_worker_reservation_refuses_access_broader_than_anchor_review() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(8)?, lease)?;
    let client = writer.client();
    let setup = setup_anchor(&f, &client)?;
    let worker_id = AgentId::from_parts(2, [9; 10])?;
    let widened = [
        LaunchAccess {
            network: true,
            ..setup.anchor_access
        },
        LaunchAccess {
            git_write: true,
            ..setup.anchor_access
        },
        LaunchAccess {
            preset: LaunchPreset::Full,
            ..setup.anchor_access
        },
    ];
    for (idx, bad_access) in widened.into_iter().enumerate() {
        let create =
            worker_create_batch(&f, &setup, &worker_id, &format!("bad-{idx}"), bad_access)?;
        refused(
            wait(client.submit(create)?)?,
            "worker creation broader than anchor review",
            "cannot exceed its anchor's Owner-approved permissions",
        )?;
    }
    let mut isolated =
        worker_create_batch(&f, &setup, &worker_id, "isolated", setup.anchor_access)?;
    if let EventBody::PrincipalRegistered {
        ephemeral: Some(spec),
        ..
    } = &mut isolated.events[0].body
    {
        spec.worktree = Some(DelegateWorktree {
            path: se_types::NativePath::from_local(f.home.join("worktrees"))?,
            branch: "se/delegate/isolated".into(),
            base_sha: "a".repeat(40),
        });
    }
    assert!(
        wait(client.submit(isolated)?)?.is_err(),
        "a remote worker recorded a worktree on this machine"
    );
    let good_create =
        worker_create_batch(&f, &setup, &worker_id, "good-worker", setup.anchor_access)?;
    assert_eq!(
        wait(client.submit(good_create)?)??.state,
        CommitState::Committed
    );
    assert!(reserve_worker(&f, &client, &setup, &worker_id, None, 1)?.is_err());
    for (idx, bad_access) in widened.into_iter().enumerate() {
        let bad_review = se_store::remote::launch_review(nth(1)?, &saved_profile(), bad_access)?;
        refused(
            reserve_worker(
                &f,
                &client,
                &setup,
                &worker_id,
                Some(bad_review),
                (idx + 2) as u8,
            )?,
            "worker reservation broader than anchor review",
            "exceeds its anchor's Owner-approved permissions",
        )?;
    }
    let good_review =
        se_store::remote::launch_review(nth(1)?, &saved_profile(), setup.anchor_access)?;
    assert_eq!(
        reserve_worker(&f, &client, &setup, &worker_id, Some(good_review), 9)??.state,
        CommitState::Committed
    );
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}
