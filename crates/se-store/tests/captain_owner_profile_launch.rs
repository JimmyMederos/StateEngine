//! `[delegation].allow_captain_owner_profiles` in the writer: the current
//! captain may reserve a session for an Owner-registered permanent seat with
//! the bypass profile the Owner saved, and every other shape still refuses
//! inside the same SQLite write transaction.
#![cfg(any(target_os = "linux", windows))]
use se_store::*;
use se_types::{AgentId, SessionId};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;
#[path = "support/host_fixture.rs"]
mod native_host;
use native_host::*;
#[path = "support/capture_fixture.rs"]
#[allow(dead_code, reason = "only typed session preparation is shared")]
mod capture;

type Error = Box<dyn std::error::Error>;

fn seat(f: &Fixture, id: &AgentId, by: Option<&AgentId>, ttl: Option<u32>) -> EventBody<InputText> {
    EventBody::PrincipalRegistered {
        principal: Actor::Agent(id.clone()),
        kind: PrincipalKind::Agent,
        owner: f.owner.clone(),
        created_by: by.cloned().map(Actor::Agent),
        name: id.as_str().into(),
        role: "seat".into(),
        ephemeral: ttl.map(|ttl_seconds| EphemeralSpec {
            one_shot: false,
            ttl_seconds,
            idle_ttl: false,
            worktree: None,
        }),
        expected: Expected::Absent,
    }
}

fn workspace_profile(target: &AgentId) -> EventBody<InputText> {
    EventBody::ProfileSaved {
        agent: target.clone(),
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
    }
}

fn bypass(target: &AgentId, external: bool) -> EventBody<InputText> {
    EventBody::ProfileSaved {
        agent: target.clone(),
        profile: Profile {
            provider: Provider::Claude,
            named_profile: "full".into(),
            permission: PermissionProfile::NamedFullBypass,
            provider_settings: Default::default(),
            harness: None,
            model: None,
            effort: None,
            external,
        },
        expected: Expected::Absent,
    }
}

fn captain(f: &Fixture, captain: Option<&AgentId>, expected: Expected) -> EventBody<InputText> {
    EventBody::ProjectCaptainChanged {
        project: f.project.clone(),
        captain: captain.cloned().map(Actor::Agent),
        expected,
    }
}

/// One `agent.launch` reservation of `target` by `caller` against its first
/// saved profile revision.
fn reservation(
    f: &Fixture,
    caller: &AgentId,
    target: &AgentId,
    opt_in: bool,
) -> Result<(SessionId, AtomicBatch), Error> {
    let session = capture::session()?;
    let mut request = request(&format!("captain-owner-launch-{}", serial()))?;
    request.intent.operation = "agent.launch";
    let mut prepared = capture::prepared(f, &session, target);
    if let EventBody::SessionPrepared { native_ref, .. } = &mut prepared {
        *native_ref = fresh_reference(Provider::Claude, &session);
    }
    let mut batch = f.batch(
        f.admission(
            Scope::Project(f.project.clone()),
            Actor::Agent(caller.clone()),
        ),
        Some(request),
        vec![prepared],
    )?;
    batch.delegated = Some(DelegatedWrite {
        max_active_children: 4,
        ttl_seconds: 3_600,
        max_depth: 2,
        launch_profile: Some(Revision {
            value: std::num::NonZeroU64::MIN,
        }),
        parent_profile: Some(Revision {
            value: std::num::NonZeroU64::MIN,
        }),
        allow_captain_owner_profiles: opt_in,
    });
    Ok((session, batch))
}

fn refused(client: &SqliteClient, batch: AtomicBatch, what: &str) -> Result<(), Error> {
    let error = wait(client.submit(batch)?)?
        .err()
        .ok_or_else(|| format!("{what} was reserved"))?;
    assert_eq!(error.code, StoreErrorCode::CreatorControlRefused, "{what}");
    assert!(
        error
            .cause
            .contains("exceed its parent's permission profile")
            || error.cause.contains("external"),
        "{what}: unexpected refusal cause: {}",
        error.cause
    );
    Ok(())
}

#[test]
fn only_the_current_captain_launches_owner_authored_permanent_bypass_seats() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let [owned, later, temporary, agent_made, external, agent_saved] =
        [agent()?, agent()?, agent()?, agent()?, agent()?, agent()?];
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("captain-owner-launch-setup")?),
        vec![
            seat(&f, &owned, None, None),
            seat(&f, &later, None, None),
            seat(&f, &temporary, None, Some(600)),
            seat(&f, &agent_made, Some(&f.b), None),
            seat(&f, &external, None, None),
            seat(&f, &agent_saved, None, None),
            bypass(&owned, false),
            bypass(&later, false),
            bypass(&temporary, false),
            bypass(&agent_made, false),
            bypass(&external, true),
            workspace_profile(&f.a),
            workspace_profile(&f.b),
            captain(&f, Some(&f.a), Expected::Absent),
        ],
    )?)?)??;
    let denied_save = f.batch(
        f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.b.clone())),
        Some(request("captain-owner-launch-agent-profile")?),
        vec![bypass(&agent_saved, false)],
    )?;
    let error = wait(client.submit(denied_save)?)?
        .err()
        .ok_or("the agent saved a bypass profile on an Owner seat")?;
    assert_eq!(error.code, StoreErrorCode::ScopeMismatch);

    let mut history = f.batch(
        f.owner_project(),
        Some(request("captain-owner-launch-imported-profile")?),
        vec![bypass(&agent_saved, false)],
    )?;
    history.events[0].header.door = Door::Import;
    history.events[0].header.actor = Actor::Agent(f.b.clone());
    wait(client.submit(history)?)??;

    let mut denied = Vec::new();
    for (caller, target, opt_in, what) in [
        (&f.a, &owned, false, "the default policy"),
        (&f.b, &owned, true, "a non-captain caller"),
        (&f.a, &temporary, true, "a temporary seat"),
        (&f.a, &agent_made, true, "an agent-created seat"),
        (&f.a, &external, true, "an external seat"),
        (&f.a, &agent_saved, true, "an agent-saved profile"),
    ] {
        let (session, batch) = reservation(&f, caller, target, opt_in)?;
        refused(&client, batch, what)?;
        denied.push(session);
    }

    let (launched, batch) = reservation(&f, &f.a, &owned, true)?;
    wait(client.submit(batch)?)??;

    // Captaincy is re-read in the write transaction, not taken from the plan.
    let (cleared, stale) = reservation(&f, &f.a, &later, true)?;
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("captain-owner-launch-clear")?),
        vec![captain(&f, None, revision(1)?)],
    )?)?)??;
    refused(&client, stale, "a cleared captain")?;
    denied.push(cleared);

    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut snapshot = reader.snapshot(f.scoped(Visibility::Owner))?;
    for session in denied {
        assert!(matches!(
            snapshot.session(session)?,
            se_types::Read::Absent { .. }
        ));
    }
    assert!(matches!(
        snapshot.session(launched)?,
        se_types::Read::Present { .. }
    ));
    drop(snapshot);
    drop(reader);
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

#[test]
fn the_opt_in_never_admits_a_bypassed_delegated_child() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("captain-owner-create-setup")?),
        vec![
            EventBody::GrantRecorded {
                principal: Actor::Agent(f.a.clone()),
                key: GrantKey::AgentCanCreate(f.a.clone()),
                active: true,
                expected: Expected::Absent,
            },
            workspace_profile(&f.a),
            captain(&f, Some(&f.a), Expected::Absent),
        ],
    )?)?)??;
    let child = agent()?;
    for operation in ["agent.create", "delegate.start"] {
        let mut request = request(&format!("captain-owner-create-{}", serial()))?;
        request.intent.operation = operation;
        let mut batch = f.batch(
            f.admission(Scope::Project(f.project.clone()), Actor::Agent(f.a.clone())),
            Some(request),
            vec![
                seat(&f, &child, Some(&f.a), Some(60)),
                bypass(&child, false),
            ],
        )?;
        batch.delegated = Some(DelegatedWrite {
            max_active_children: 4,
            ttl_seconds: 3_600,
            max_depth: 2,
            launch_profile: None,
            parent_profile: Some(Revision {
                value: std::num::NonZeroU64::MIN,
            }),
            allow_captain_owner_profiles: true,
        });
        refused(&client, batch, operation)?;
    }
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}

/// Protects: a temporary external agent the Owner made captain launches saved
/// seats in the writer as a saved captain does, without a create grant, and
/// stops being able to once it is retired.
#[test]
fn a_temporary_external_captain_launches_saved_seats_until_it_retires() -> Check {
    let f = Fixture::new()?;
    let (host, lease) = host(&f)?;
    let writer = host.start_writer(options(256)?, lease)?;
    let client = writer.client();
    let [desk, owned, later] = [agent()?, agent()?, agent()?];
    let mut external = seat(&f, &desk, None, Some(600));
    if let EventBody::PrincipalRegistered {
        ephemeral: Some(spec),
        ..
    } = &mut external
    {
        spec.idle_ttl = true;
    }
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("external-captain-setup")?),
        vec![
            external,
            seat(&f, &owned, None, None),
            seat(&f, &later, None, None),
            workspace_profile(&desk),
            workspace_profile(&f.b),
            bypass(&owned, false),
            workspace_profile(&later),
            captain(&f, Some(&desk), Expected::Absent),
        ],
    )?)?)??;
    for (target, opt_in) in [(&f.b, false), (&owned, true)] {
        let (_, batch) = reservation(&f, &desk, target, opt_in)?;
        wait(client.submit(batch)?)??;
    }
    wait(client.submit(f.batch(
        f.owner_project(),
        Some(request("external-captain-retired")?),
        vec![EventBody::AgentRetired {
            agent: desk.clone(),
            reason: RetirementReason::Cancelled,
            final_session: None,
        }],
    )?)?)??;
    let (_, batch) = reservation(&f, &desk, &later, false)?;
    let error = wait(client.submit(batch)?)?
        .err()
        .ok_or("a retired captain launched a saved seat")?;
    assert_eq!(
        error.code,
        StoreErrorCode::CreatorControlRefused,
        "{error:?}"
    );
    drop(wait_drained(writer.drain(DRAIN_DEADLINE))??);
    Ok(())
}
