//! Planner-level verification for the delegation preset ceiling:
//! - locked < default < full across delegate.start, nested delegation,
//!   agent.create, and agent.launch.
//! - Owner-initiated delegation with --profile full stays allowed.
#![cfg(any(target_os = "linux", windows))]
use se_config::config_policy::{
    ConfigFile, DelegationAllowEntry, Preset, Profile as ConfigProfile, Provider as ConfigProvider,
};
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::{
        agent,
        agent_launch::AgentLaunch,
        delegate::{DelegateStart, DelegateStartPlan, plan_start},
        process_plan,
    },
};
use se_store::*;
use se_types::{AgentId, Detail, Read};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

type Boxed<T> = Result<T, Box<dyn std::error::Error>>;

fn now_us() -> Boxed<i64> {
    Ok(i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros(),
    )?)
}

fn session_id() -> Boxed<se_types::SessionId> {
    Ok(se_types::SessionId::from_parts(
        1_700_000_000_000 + serial(),
        [7; 10],
    )?)
}

fn kernel() -> Boxed<Kernel> {
    Ok(Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: now_us()?,
        door: Door::Cli,
    })?)
}

fn config_allowing_all_presets() -> ConfigFile {
    let mut config = ConfigFile::default();
    for preset in [Preset::Locked, Preset::Full] {
        config
            .profiles
            .insert(preset.name().into(), ConfigProfile::for_preset(preset));
    }
    config.delegation.allow = ["locked", "default", "full"]
        .into_iter()
        .map(|profile| DelegationAllowEntry {
            provider: ConfigProvider::Claude,
            profile: profile.into(),
        })
        .collect();
    config
}

fn save_profile(
    direct: &mut SqliteDirect,
    lease: &Lease,
    f: &Fixture,
    agent_id: &AgentId,
    named_profile: &str,
    permission: PermissionProfile,
) -> Boxed<()> {
    let mut snap = direct.snapshot(f.scoped(Visibility::Owner))?;
    let expected = match snap.profile(agent_id.clone())? {
        Read::Present { value } => Expected::Revision(value.revision),
        Read::Absent { .. } => Expected::Absent,
        _ => return Err("unexpected profile read".into()),
    };
    snap.close()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request(&format!("ceiling-prof-{}", serial()))?),
            vec![EventBody::ProfileSaved {
                agent: agent_id.clone(),
                profile: Profile {
                    provider: Provider::Claude,
                    named_profile: named_profile.into(),
                    permission,
                    provider_settings: Default::default(),
                    harness: None,
                    model: None,
                    effort: None,
                    external: false,
                },
                expected,
            }],
        )?,
        lease,
    )?;
    Ok(())
}

fn plan_delegate_as_agent(
    direct: &SqliteDirect,
    f: &Fixture,
    caller: &AgentId,
    config: &ConfigFile,
    profile: &str,
) -> Boxed<se_types::Result<DelegateStartPlan>> {
    let mut scope = f.self_scope(caller);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    let input = DelegateStart {
        task: "inspect module".into(),
        role: None,
        provider: Some(ConfigProvider::Claude),
        harness: None,
        model: None,
        profile: Some(profile.into()),
        handoff: None,
        ttl_seconds: Some(300),
        idempotency_key: format!("ceiling-plan-{}", serial()).parse()?,
    };
    Ok(plan_start(
        &kernel()?,
        input,
        Some(config),
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    ))
}

fn create_as_agent(
    direct: &SqliteDirect,
    f: &Fixture,
    caller: &AgentId,
    config: &ConfigFile,
    profile: &str,
) -> Boxed<se_types::Result<AtomicBatch>> {
    let mut scope = f.self_scope(caller);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    let input = serde_json::from_value(serde_json::json!({
        "name": format!("child-{}", serial()),
        "provider": "claude",
        "profile": profile,
        "idempotency_key": format!("ceiling-create-{}", serial()),
    }))?;
    Ok(agent::create(
        &kernel()?,
        input,
        config,
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    )
    .map(|(batch, _)| batch))
}

fn assert_preset_refused<T>(res: se_types::Result<T>, child: &str, parent: &str) -> Boxed<()> {
    let err = res.err().ok_or("expected preset ceiling refusal, got Ok")?;
    assert!(
        matches!(err.body.detail(), Detail::CapabilityInvalid(_)),
        "expected CapabilityInvalid, got {:?}",
        err.body.detail()
    );
    let msg = err.body.message();
    assert!(
        msg.contains(&format!("preset '{child}'")) && msg.contains(&format!("preset '{parent}'")),
        "unexpected message: {msg}"
    );
    Ok(())
}

fn register_ephemeral(
    f: &Fixture,
    child: &AgentId,
    name: &str,
    named_profile: &str,
    permission: PermissionProfile,
) -> Vec<EventBody<InputText>> {
    vec![
        EventBody::PrincipalRegistered {
            principal: Actor::Agent(child.clone()),
            kind: PrincipalKind::Agent,
            owner: f.owner.clone(),
            created_by: Some(Actor::Agent(f.a.clone())),
            name: name.into(),
            role: "helper".into(),
            ephemeral: Some(EphemeralSpec {
                one_shot: true,
                ttl_seconds: 600,
            }),
            expected: Expected::Absent,
        },
        EventBody::ProfileSaved {
            agent: child.clone(),
            profile: Profile {
                provider: Provider::Claude,
                named_profile: named_profile.into(),
                permission,
                provider_settings: Default::default(),
                harness: None,
                model: None,
                effort: None,
                external: false,
            },
            expected: Expected::Absent,
        },
    ]
}

fn init_rooted_fixture() -> Boxed<(Fixture, SqliteDirect, std::sync::Arc<Lease>)> {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let path = se_types::NativePath::from_local(f.home.join("workspace"))?;
    let root = Root {
        canonical_key: serde_json::to_vec(&path)?,
        path,
    };
    let mut rooted = f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request("ceiling-root")?),
        vec![EventBody::ProjectUpdated {
            project: f.project.clone(),
            name: "Project".into(),
            roots: vec![root],
            expected: revision(1)?,
        }],
    )?;
    rooted.events[0].header.door = Door::Import;
    direct.append(rooted, &*lease)?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("ceiling-grant")?),
            vec![
                EventBody::PrincipalRegistered {
                    principal: Actor::Human(f.owner.clone()),
                    kind: PrincipalKind::Human,
                    owner: f.owner.clone(),
                    created_by: None,
                    name: "Owner".into(),
                    role: "owner".into(),
                    ephemeral: None,
                    expected: Expected::Absent,
                },
                EventBody::GrantRecorded {
                    principal: Actor::Agent(f.a.clone()),
                    key: GrantKey::AgentCanCreate(f.a.clone()),
                    active: true,
                    expected: Expected::Absent,
                },
            ],
        )?,
        &*lease,
    )?;
    Ok((f, direct, lease))
}

#[test]
fn direct_delegation_and_creation_obey_parent_preset_while_owner_allows_full() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let config = config_allowing_all_presets();

    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "locked",
        PermissionProfile::ReadOnly,
    )?;
    for wider in ["default", "full"] {
        assert_preset_refused(
            plan_delegate_as_agent(&direct, &f, &f.a, &config, wider)?,
            wider,
            "locked",
        )?;
        assert_preset_refused(
            create_as_agent(&direct, &f, &f.a, &config, wider)?,
            wider,
            "locked",
        )?;
    }
    let locked_plan = plan_delegate_as_agent(&direct, &f, &f.a, &config, "locked")??;
    assert_eq!(locked_plan.named_profile, "locked");
    assert!(locked_plan.parent_profile.is_some());
    assert!(
        create_as_agent(&direct, &f, &f.a, &config, "locked")??
            .delegated
            .is_some_and(|d| d.parent_profile.is_some())
    );

    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "default",
        PermissionProfile::WorkspaceWrite,
    )?;
    assert_preset_refused(
        plan_delegate_as_agent(&direct, &f, &f.a, &config, "full")?,
        "full",
        "default",
    )?;
    assert_preset_refused(
        create_as_agent(&direct, &f, &f.a, &config, "full")?,
        "full",
        "default",
    )?;
    assert_eq!(
        plan_delegate_as_agent(&direct, &f, &f.a, &config, "default")??.named_profile,
        "default"
    );
    assert_eq!(
        plan_delegate_as_agent(&direct, &f, &f.a, &config, "locked")??.named_profile,
        "locked"
    );
    let _ = create_as_agent(&direct, &f, &f.a, &config, "default")??;

    let owner_scope = f.scoped(Visibility::Owner);
    let mut owner_read = direct.snapshot(owner_scope.clone())?;
    let owner_plan = plan_start(
        &kernel()?,
        DelegateStart {
            task: "owner full delegation".into(),
            role: None,
            provider: Some(ConfigProvider::Claude),
            harness: None,
            model: None,
            profile: Some("full".into()),
            handoff: None,
            ttl_seconds: Some(300),
            idempotency_key: format!("ceiling-owner-full-{}", serial()).parse()?,
        },
        Some(&config),
        &mut Cx {
            read: &mut owner_read,
            admission: &owner_scope.admission,
        },
    )?;
    assert_eq!(owner_plan.named_profile, "full");
    assert!(owner_plan.parent_profile.is_none());
    Ok(())
}

#[test]
fn nested_delegation_and_downgraded_parent_launch_obey_preset_ceiling() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let config = config_allowing_all_presets();
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "default",
        PermissionProfile::WorkspaceWrite,
    )?;

    let (locked_child, default_child) = (agent()?, agent()?);
    let mut events = register_ephemeral(
        &f,
        &locked_child,
        "tmp-locked-child",
        "locked",
        PermissionProfile::ReadOnly,
    );
    events.extend(register_ephemeral(
        &f,
        &default_child,
        "tmp-default-child",
        "default",
        PermissionProfile::WorkspaceWrite,
    ));
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("ceiling-nested-children")?),
            events,
        )?,
        &*lease,
    )?;

    assert_preset_refused(
        plan_delegate_as_agent(&direct, &f, &locked_child, &config, "default")?,
        "default",
        "locked",
    )?;
    assert_eq!(
        plan_delegate_as_agent(&direct, &f, &locked_child, &config, "locked")??.named_profile,
        "locked"
    );

    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "locked",
        PermissionProfile::ReadOnly,
    )?;
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    let launch_input: AgentLaunch = serde_json::from_value(serde_json::json!({
        "target_agent_id": default_child,
        "task": "work",
        "detach": true,
        "idempotency_key": format!("ceiling-launch-{}", serial()),
    }))?;
    assert_preset_refused(
        process_plan::launch(
            &kernel()?,
            launch_input,
            &config,
            &mut Cx {
                read: &mut read,
                admission: &scope.admission,
            },
        ),
        "default",
        "locked",
    )?;
    Ok(())
}
