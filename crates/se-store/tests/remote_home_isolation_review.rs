//! Bug: a wildcard remote grant allows any target, so a remote peer could
//! inspect and stream the Chief of Staff's coordination home by exact ID.
#![cfg(any(target_os = "linux", windows))]
use se_store::remote::*;
use se_store::*;
use se_types::{AgentId, ProjectId, remote::*};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

fn rev(n: u64) -> Result<Revision, Box<dyn std::error::Error>> {
    Ok(Revision {
        value: std::num::NonZeroU64::new(n).ok_or("zero revision")?,
    })
}

fn now() -> Result<i64, Box<dyn std::error::Error>> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros()
        .try_into()?)
}

/// Create the coordination home with a designated Chief of Staff.
fn coordination_home(
    f: &Fixture,
    d: &mut SqliteDirect,
    l: &Lease,
) -> Result<(ProjectId, AgentId), Box<dyn std::error::Error>> {
    let home = ProjectId::from_parts(1_700_000_000_000, [41; 10])?;
    let chief = AgentId::from_parts(1_700_000_000_000, [42; 10])?;
    let owner = || f.admission(Scope::Project(home.clone()), Actor::Human(f.owner.clone()));
    d.append(
        f.batch(
            owner(),
            Some(request("home")?),
            vec![EventBody::CoordinationHomeCreated {
                home: home.clone(),
                name: "Chief of Staff".into(),
                owner: f.owner.clone(),
                expected: Expected::Absent,
            }],
        )?,
        l,
    )?;
    d.append(
        f.batch(
            owner(),
            Some(request("chief")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(chief.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: None,
                name: "chief".into(),
                role: "chief of staff".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        l,
    )?;
    d.append(
        f.batch(
            owner(),
            Some(request("designate")?),
            vec![EventBody::ChiefDesignated {
                home: home.clone(),
                chief: chief.clone(),
                expected: revision(1)?,
            }],
        )?,
        l,
    )?;
    Ok((home, chief))
}

/// A connected wildcard grant: no explicit targets, list and watch verbs.
fn wildcard_grant(
    f: &Fixture,
    d: &mut SqliteDirect,
    l: &Lease,
) -> Result<GrantRecord, Box<dyn std::error::Error>> {
    let at = now()?;
    let grant = GrantRecord {
        grant: RemoteGrantId::from_parts(1_700_000_000_000, [44; 10])?,
        principal: RemotePrincipalId::from_parts(1_700_000_000_000, [45; 10])?,
        device: RemoteDeviceId::from_parts(1_700_000_000_000, [46; 10])?,
        credential_sha256: CredentialDigest([47; 32]),
        host: RemoteHostId(se_types::Sha256::from_bytes([48; 32])),
        store: f.store.clone(),
        subject: RemoteSubject::Machine {
            host: RemoteHostId(se_types::Sha256::from_bytes([49; 32])),
        },
        scope: RemoteScope {
            targets: Vec::new(),
            verbs: vec![RemoteVerb::List, RemoteVerb::Watch],
        },
        issued_at_us: at,
        last_use_at_us: at,
        expires_at_us: at + GRANT_INACTIVITY_US,
        authority_revision: rev(1)?,
        lease_revision: rev(1)?,
        state: GrantState::Active,
    };
    d.append(
        f.batch(
            f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            Some(request("connect")?),
            vec![EventBody::RemoteSecurity {
                transition: SecurityTransition::Connect {
                    grant: Box::new(grant.clone()),
                },
            }],
        )?,
        l,
    )?;
    Ok(grant)
}

#[test]
fn wildcard_grant_never_reaches_the_coordination_home() -> Check {
    let f = Fixture::new()?;
    let (mut d, l) = f.direct()?;
    let (home, chief) = coordination_home(&f, &mut d, &l)?;
    let g = wildcard_grant(&f, &mut d, &l)?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut phase = reader.read_phase()?;
    let at = now()?;
    // A repository agent stays visible through the same wildcard grant.
    let repository = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    phase.remote_target(&g.grant, rev(1)?, RemoteVerb::List, &repository, at)?;
    let target = RemoteTarget {
        project: home,
        agent: chief,
    };
    for verb in [RemoteVerb::List, RemoteVerb::Watch] {
        assert!(
            phase
                .remote_target(&g.grant, rev(1)?, verb, &target, at)
                .is_err(),
            "{verb:?} inspected the coordination home through a wildcard grant"
        );
    }
    assert!(
        phase
            .remote_watch_position(&g.grant, rev(1)?, &target, at)
            .is_err(),
        "a watch started on the coordination home"
    );
    let changes = phase.remote_changes(
        &g.grant,
        rev(1)?,
        &target,
        ChangeRequest {
            after: None,
            limit: 100,
            budget: 65536,
        },
        at,
    );
    assert!(changes.is_err(), "the coordination home's changes streamed");
    let listed = phase.remote_list_targets(&g.grant, rev(1)?, None, 101, at)?;
    assert!(listed.contains(&repository));
    assert!(!listed.contains(&target));
    phase.close()?;
    Ok(())
}
