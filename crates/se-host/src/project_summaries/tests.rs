//! Real store reads retain a broken project row alongside usable projects.
use super::*;
use crate::runtime::test_support::fixture;
use se_store::{DirectStore, EventBody, Expected, ReadStore, Root};
use se_types::{NativePath, ProjectId};

fn summaries<'a, R: ReadStore>(
    store: &'a R,
    admission: &'a Admission,
    home: &'a Path,
) -> Summaries<'a, impl Fn(ReadScope) -> StoreResult<R::Snapshot>> {
    Summaries {
        open: |scope| store.snapshot(scope),
        admission,
        home,
        deadline: std::time::Instant::now() + Duration::from_secs(10),
    }
}

#[test]
fn unreadable_project_root_does_not_hide_other_projects() -> fixture::Check {
    se_proc::initialize_file_creation_owner()?;
    let f = fixture::Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    // The fixture's original project has a retained but absent root. A second
    // project has valid native metadata; both must survive the owner listing.
    let other = ProjectId::from_parts(1_700_000_000_100, [9; 10])?;
    let admission = f.admission(Scope::Project(other.clone()), Actor::Human(f.owner.clone()));
    store.append(
        f.batch(
            admission,
            Some(fixture::request("readable-status-project")?),
            vec![EventBody::ProjectRegistered {
                project: other.clone(),
                name: "Readable project".into(),
                roots: vec![Root {
                    path: NativePath::from_local(f.home.clone())?,
                    canonical_key: b"owned-readable-root".to_vec(),
                }],
                owner: f.owner.clone(),
                history_from: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    let admission = f.admission(Scope::Registry, Actor::Human(f.owner.clone()));
    let rows = summaries(&store, &admission, &f.home).page(None, None)?;
    assert_eq!(rows.items().len(), 2);
    let broken = rows
        .items()
        .iter()
        .find(|row| row.id == f.project)
        .ok_or("broken row was hidden")?;
    assert!(broken.root.is_none());
    assert!(broken.agents_running.is_none());
    assert!(broken.agents_total.is_none());
    assert!(!broken.errors.is_empty());
    let readable = rows
        .items()
        .iter()
        .find(|row| row.id == other)
        .ok_or("readable row was hidden")?;
    assert!(readable.root.is_some() && readable.errors.is_empty());
    assert_eq!(readable.agents_running, Some(0));
    assert_eq!(readable.agents_total, Some(0));
    assert_eq!(readable.owner_unread, Some(0));
    store.close()?;
    Ok(())
}

#[test]
fn unreadable_agent_profile_refuses_a_running_total() -> fixture::Check {
    se_proc::initialize_file_creation_owner()?;
    let f = fixture::Fixture::new()?;
    let (store, _lease) = f.direct()?;
    // The real store contains saved principals without their profile rows.
    // Counting only sessions would incorrectly call these unreadable rows zero.
    let admission = f.owner_project();
    let mut snap = store.snapshot(read_scope(&admission))?;
    let result = prepare_running(
        &mut snap,
        &admission,
        fixture::budget(100, 1024 * 1024, None)?,
    );
    snap.close()?;
    let error = result
        .err()
        .ok_or("missing profiles supplied a running count")?;
    assert!(error.to_string().contains("profile"));
    store.close()?;
    Ok(())
}

#[test]
fn partial_agent_page_refuses_a_running_total() -> fixture::Check {
    se_proc::initialize_file_creation_owner()?;
    let f = fixture::Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    for agent in [&f.a, &f.b] {
        store.append(
            f.batch(
                f.owner_project(),
                Some(fixture::request(&format!("status-count-profile-{agent}"))?),
                vec![se_store::EventBody::ProfileSaved {
                    agent: agent.clone(),
                    profile: se_store::Profile {
                        provider_settings: Default::default(),
                        provider: se_store::Provider::Claude,
                        model: None,
                        permission: se_store::PermissionProfile::WorkspaceWrite,
                        harness: None,
                        named_profile: "default".into(),
                        effort: None,
                        external: false,
                    },
                    expected: Expected::Absent,
                }],
            )?,
            &*lease,
        )?;
    }
    let admission = f.owner_project();
    let mut snap = store.snapshot(read_scope(&admission))?;
    let result = prepare_running(
        &mut snap,
        &admission,
        fixture::budget(1, 1024 * 1024, None)?,
    );
    snap.close()?;
    let error = result
        .err()
        .ok_or("partial page supplied an exact running count")?;
    assert!(error.to_string().contains("incomplete"));
    store.close()?;
    Ok(())
}

fn mixed_agent_events(
    owner: &se_types::HumanId,
) -> se_types::Result<Vec<EventBody<se_store::InputText>>> {
    let saved_one = se_types::AgentId::from_parts(1_700_000_000_201, [1; 10])?;
    let saved_two = se_types::AgentId::from_parts(1_700_000_000_202, [2; 10])?;
    let temp_helper = se_types::AgentId::from_parts(1_700_000_000_203, [3; 10])?;
    let temp_external = se_types::AgentId::from_parts(1_700_000_000_204, [4; 10])?;
    let retired_helper = se_types::AgentId::from_parts(1_700_000_000_205, [5; 10])?;
    let one_shot = se_store::EphemeralSpec {
        one_shot: true,
        ttl_seconds: 300,
        idle_ttl: false,
        worktree: None,
    };
    let idle_ext = se_store::EphemeralSpec {
        one_shot: false,
        ttl_seconds: 300,
        idle_ttl: true,
        worktree: None,
    };
    let mut events = vec![EventBody::PrincipalRegistered {
        principal: Actor::Human(owner.clone()),
        kind: se_store::PrincipalKind::Human,
        owner: owner.clone(),
        created_by: None,
        name: "Owner".into(),
        role: "owner".into(),
        ephemeral: None,
        expected: Expected::Absent,
    }];
    for (agent, name, ephemeral, external) in [
        (&saved_one, "saved-one", None, false),
        (&saved_two, "saved-two", None, false),
        (&temp_helper, "temp-helper", Some(one_shot.clone()), false),
        (&temp_external, "temp-external", Some(idle_ext), true),
        (&retired_helper, "retired-helper", Some(one_shot), false),
    ] {
        events.push(EventBody::PrincipalRegistered {
            principal: Actor::Agent(agent.clone()),
            kind: se_store::PrincipalKind::Agent,
            owner: owner.clone(),
            created_by: Some(Actor::Human(owner.clone())),
            name: name.into(),
            role: "worker".into(),
            ephemeral,
            expected: Expected::Absent,
        });
        events.push(EventBody::ProfileSaved {
            agent: agent.clone(),
            profile: se_store::Profile {
                provider_settings: Default::default(),
                provider: se_store::Provider::Claude,
                model: None,
                permission: se_store::PermissionProfile::WorkspaceWrite,
                harness: None,
                named_profile: "default".into(),
                effort: None,
                external,
            },
            expected: Expected::Absent,
        });
    }
    events.push(EventBody::AgentRetired {
        agent: retired_helper,
        reason: se_store::RetirementReason::Cancelled,
        final_session: None,
    });
    Ok(events)
}

#[test]
fn agents_total_counts_lasting_agents_and_excludes_temporary_agents() -> fixture::Check {
    se_proc::initialize_file_creation_owner()?;
    let f = fixture::Fixture::new()?;
    let (mut store, lease) = f.direct()?;
    let project = ProjectId::from_parts(1_700_000_000_200, [7; 10])?;
    let project_admission = f.admission(
        Scope::Project(project.clone()),
        Actor::Human(f.owner.clone()),
    );
    store.append(
        f.batch(
            project_admission.clone(),
            Some(fixture::request("lasting-count-project")?),
            vec![EventBody::ProjectRegistered {
                project: project.clone(),
                name: "Mixed agents".into(),
                roots: vec![Root {
                    path: NativePath::from_local(f.home.clone())?,
                    canonical_key: b"mixed-agents-root".to_vec(),
                }],
                owner: f.owner.clone(),
                history_from: None,
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    store.append(
        f.batch(
            project_admission,
            Some(fixture::request("lasting-count-agents")?),
            mixed_agent_events(&f.owner)?,
        )?,
        &*lease,
    )?;
    let registry = f.admission(Scope::Registry, Actor::Human(f.owner.clone()));
    let rows = summaries(&store, &registry, &f.home).page(None, None)?;
    let row = rows
        .items()
        .iter()
        .find(|row| row.id == project)
        .ok_or("mixed-agents project row missing")?;
    assert!(row.errors.is_empty(), "{:?}", row.errors);
    assert_eq!(row.agents_total, Some(2));
    assert_eq!(row.agents_running, Some(0));
    store.close()?;
    Ok(())
}
