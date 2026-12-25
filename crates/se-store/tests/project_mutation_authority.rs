//! Project metadata authority through the public store writer.
use se_store::*;
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

#[test]
fn project_metadata_mutations_require_its_owner() -> Check {
    let f = Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let other = se_types::HumanId::from_parts(1_700_000_000_000 + serial(), [42; 10])?;
    store.append(
        f.batch(
            f.admission(Scope::Registry, Actor::Human(other.clone())),
            Some(request("other-registered-owner")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Human(other.clone()),
                kind: PrincipalKind::Human,
                owner: other.clone(),
                created_by: None,
                name: "Other owner".into(),
                role: "owner".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    let actors = [
        (Actor::Agent(f.a.clone()), StoreErrorCode::ScopeMismatch),
        (Actor::Agent(f.a.clone()), StoreErrorCode::ScopeMismatch),
        (Actor::Human(other), StoreErrorCode::CreatorControlRefused),
    ];
    for (((actor, expected_error), denied_body), allowed_body) in
        actors.into_iter().zip(mutations(&f)?).zip(mutations(&f)?)
    {
        let head = store.info()?.head;
        let denied = f.batch(
            f.admission(Scope::Project(f.project.clone()), actor),
            Some(request(&format!("denied-edit-{}", serial()))?),
            vec![denied_body],
        )?;
        let error = store
            .append(denied, &*lease)
            .err()
            .ok_or("an unauthorized edit committed")?;
        assert_eq!(error.code, expected_error);
        assert_eq!(store.info()?.head, head);
        let allowed = f.batch(
            f.owner_project(),
            Some(request(&format!("owner-edit-{}", serial()))?),
            vec![allowed_body],
        )?;
        store.append(allowed, &*lease)?;
    }
    store.close()?;
    Ok(())
}

fn mutations(f: &Fixture) -> Result<[EventBody<InputText>; 3], Box<dyn std::error::Error>> {
    Ok([
        EventBody::PrincipalRenamed {
            principal: Actor::Agent(f.b.clone()),
            name: "Renamed seat".into(),
            role: None,
            expected: revision(1)?,
        },
        EventBody::ProfileSaved {
            agent: f.b.clone(),
            profile: Profile {
                provider: Provider::Claude,
                named_profile: "default".into(),
                permission: PermissionProfile::ReadOnly,
                provider_settings: Default::default(),
                harness: None,
                model: None,
                effort: None,
                external: false,
            },
            expected: Expected::Absent,
        },
        EventBody::GrantRecorded {
            principal: Actor::Agent(f.b.clone()),
            key: GrantKey::AgentCanCreate(f.b.clone()),
            active: true,
            expected: Expected::Absent,
        },
    ])
}
