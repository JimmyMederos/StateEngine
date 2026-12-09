use se_store::*;
use se_types::{ProjectId, Read};
#[path = "support/store_fixture.rs"]
mod fixture;
use fixture::*;

/// Bug: 4b063489 — a session could commit a message but its receipt continuation refused the same project's public registration metadata at SelfOnly scope.
#[test]
fn self_only_reads_registered_public_project_metadata_after_later_writes() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let mut before = direct.snapshot(f.self_scope(&f.a))?;
    let registered = present(before.project(f.project.clone())?)?;
    assert!(
        matches!(&registered.current.body, EventBody::ProjectRegistered {name,..} if name=="Project")
    );
    direct.append(
        f.working(
            "later unrelated state",
            Expected::Absent,
            "later-metadata-read",
        )?,
        &*lease,
    )?;
    assert_eq!(
        present(before.project(f.project.clone())?)?
            .current
            .header
            .event,
        registered.current.header.event
    );
    before.close()?;
    for scope in [
        f.self_scope(&f.a),
        f.self_scope(&f.b),
        f.scoped(Visibility::Owner),
        f.scoped(Visibility::SharedProject(f.a.clone())),
    ] {
        let mut read = direct.snapshot(scope)?;
        let project = present(read.project(f.project.clone())?)?;
        assert_eq!(project.revision.value.get(), 1);
        assert!(
            matches!(project.current.body, EventBody::ProjectRegistered {ref name,..} if name=="Project")
        );
        assert_eq!(
            project.current.header.event,
            registered.current.header.event
        );
        assert!(project.original.is_none());
        read.close()?;
    }
    Ok(())
}

/// Protects: project metadata scope — knowing another registered project ID cannot expand a SelfOnly snapshot beyond its admitted project.
#[test]
fn public_metadata_cannot_cross_admitted_projects() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let foreign = ProjectId::from_parts(1_700_000_000_000 + serial(), [83; 10])?;
    direct.append(
        f.batch(
            f.admission(
                Scope::Project(foreign.clone()),
                Actor::Human(f.owner.clone()),
            ),
            Some(request(&format!(
                "fixture-project_metadata-62-{}",
                serial()
            ))?),
            vec![EventBody::ProjectRegistered {
                project: foreign.clone(),
                name: "Other project".into(),
                roots: vec![],
                owner: f.owner.clone(),
                history_from: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    let mut read = direct.snapshot(f.self_scope(&f.a))?;
    assert_eq!(
        read.project(foreign)
            .err()
            .ok_or("foreign project metadata leaked")?
            .code,
        StoreErrorCode::ScopeMismatch
    );
    assert!(matches!(
        read.project(f.project.clone())?,
        Read::Present { .. }
    ));
    read.close()?;
    Ok(())
}

/// Protects: metadata is a narrow public view — direct event/history reads and other agents' private message/working-state bodies retain their SelfOnly visibility rules.
#[test]
fn metadata_access_does_not_open_event_or_private_body_visibility() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let mut owner = direct.snapshot(f.scoped(Visibility::Owner))?;
    let registration = present(owner.project(f.project.clone())?)?
        .current
        .header
        .event;
    owner.close()?;
    let mail = message()?;
    let sent = direct.append(
        f.send(
            Actor::Human(f.owner.clone()),
            Actor::Agent(f.b.clone()),
            mail,
            "private beta message",
            "beta-only",
        )?,
        &*lease,
    )?;
    let mut alpha = direct.snapshot(f.self_scope(&f.a))?;
    assert!(matches!(
        alpha.project(f.project.clone())?,
        Read::Present { .. }
    ));
    for id in [registration, sent.primary_event] {
        assert_eq!(
            alpha
                .event(id)
                .err()
                .ok_or("public metadata opened event body visibility")?
                .code,
            StoreErrorCode::ScopeMismatch
        );
    }
    assert_eq!(alpha.message_count(query(None, false))?, 0);
    let history = alpha.history(
        HistoryQuery {
            agent: None,
            session: None,
            kinds: vec![],
            families: vec![],
            transcript: se_store::TranscriptFilter::All,
            since: None,
            direction: HistoryDirection::OldestFirst,
        },
        budget(20, 65536, None)?,
    )?;
    assert!(
        history.items().is_empty(),
        "metadata exception expanded history bodies"
    );
    assert!(
        alpha
            .messages(query(None, false), budget(10, 65536, None)?)?
            .items()
            .is_empty()
    );
    alpha.close()?;
    Ok(())
}

fn register_other_owner(
    fixture: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
) -> Result<Admission, Box<dyn std::error::Error>> {
    let other = se_types::HumanId::from_parts(1_700_000_000_000 + serial(), [42; 10])?;
    let other_admission = fixture.admission(Scope::Registry, Actor::Human(other.clone()));
    direct.append(
        fixture.batch(
            other_admission.clone(),
            Some(request("register-other-owner")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Human(other.clone()),
                kind: PrincipalKind::Human,
                owner: other,
                created_by: None,
                name: "Other owner".into(),
                role: "owner".into(),
                ephemeral: None,
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    Ok(other_admission)
}

#[test]
fn historical_project_facts_decode_through_the_retained_registry() -> Check {
    const HISTORICAL: &str = "alpha..beta";
    struct ArchivedRegistry;
    impl se_types::LegacyIdRegistry for ArchivedRegistry {
        fn contains(&self, kind: se_types::IdKind, text: &str) -> se_types::Result<bool> {
            Ok(kind == se_types::IdKind::ProjectId && text == HISTORICAL)
        }
    }
    let mut fixture = Fixture::new()?;
    // Seed a registration the old spelling rules admitted. The real writer
    // persists its exact dictionary entry and the original project facts.
    fixture.project = ProjectId::from_registered_legacy(HISTORICAL, &ArchivedRegistry)?;
    let root = |name: &str| -> Result<Root, Box<dyn std::error::Error>> {
        let path = se_types::NativePath::from_local(fixture.home.join(name))?;
        Ok(Root {
            canonical_key: serde_json::to_vec(&path)?,
            path,
        })
    };
    let (old, new) = (root("original")?, root("moved")?);
    let (mut direct, lease) = fixture.direct()?;
    let registry = fixture.admission(Scope::Registry, Actor::Human(fixture.owner.clone()));
    let update = |admission| -> Result<AtomicBatch, Box<dyn std::error::Error>> {
        let mut batch = fixture.batch(
            admission,
            Some(request("legacy-project-update")?),
            vec![EventBody::ProjectUpdated {
                project: fixture.project.clone(),
                name: "Project".into(),
                roots: vec![old.clone()],
                expected: revision(1)?,
            }],
        )?;
        batch.events[0].header.door = Door::Import;
        batch.events[0].header.actor = registry.actor.clone();
        Ok(batch)
    };
    let other_admission = register_other_owner(&fixture, &mut direct, &lease)?;
    let refusal = direct
        .append(update(other_admission)?, &*lease)
        .err()
        .ok_or("an unrelated admitted owner updated a project through its historical actor")?;
    assert_eq!(refusal.code, StoreErrorCode::ScopeMismatch);
    let revision_event = direct
        .append(update(registry.clone())?, &*lease)?
        .primary_event;
    direct.append(
        fixture.batch(
            fixture.owner_project(),
            Some(request("legacy-project-move")?),
            vec![EventBody::ProjectMoved {
                project: fixture.project.clone(),
                name: "Project".into(),
                from: vec![old],
                to: new,
                head: None,
                branch: None,
                expected: revision(2)?,
            }],
        )?,
        &*lease,
    )?;
    drop(direct);
    drop(lease);

    let reader = present(SqliteFactory::open_reader(&fixture.options)?)?;
    let mut snapshot = reader.snapshot(ReadScope {
        admission: registry,
        visibility: Visibility::Owner,
    })?;
    let projects = snapshot.projects(budget(20, 65536, None)?)?;
    let [projection] = projects.items() else {
        return Err("expected one readable project".into());
    };
    let EventBody::ProjectMoved { project, .. } = &projection.current.body else {
        return Err("expected the persisted move head".into());
    };
    assert_eq!(project.as_str(), HISTORICAL);
    assert!(matches!(
        projection.original.as_deref().map(|event| &event.body),
        Some(EventBody::ProjectRegistered { project, .. }) if project.as_str() == HISTORICAL
    ));
    assert!(matches!(
        present(snapshot.event(revision_event)?)?.body,
        EventBody::ProjectUpdated { project, .. } if project.as_str() == HISTORICAL
    ));
    snapshot.close()?;
    assert!(ProjectId::from_legacy(HISTORICAL).is_err());
    assert!(se_types::validate_id_filename(HISTORICAL, "project ID").is_err());
    Ok(())
}
