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

/// An allowlist entry that names no harness.
fn allowing(provider: ConfigProvider, profile: &str) -> DelegationAllowEntry {
    DelegationAllowEntry {
        provider,
        harness: None,
        profile: profile.into(),
    }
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
        .map(|profile| allowing(ConfigProvider::Claude, profile))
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
        worktree: false,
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
                idle_ttl: false,
                worktree: None,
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
            worktree: false,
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

fn make_remote_grant(
    direct: &mut SqliteDirect,
    lease: &dyn RuntimeLease,
    f: &Fixture,
    target: &se_types::remote::RemoteTarget,
    now: i64,
) -> Boxed<(
    se_store::remote::GrantRecord,
    se_store::remote::LaunchPermission,
    se_types::remote::RemoteAttribution,
)> {
    use se_store::remote::{GRANT_INACTIVITY_US, GrantRecord, GrantState, LaunchPermission};
    use se_types::{
        RemoteDeviceId, RemoteGrantId, RemotePrincipalId,
        remote::{
            CredentialDigest, RemoteAttribution, RemoteHostId, RemoteScope, RemoteSubject,
            RemoteVerb,
        },
    };
    let grant = GrantRecord {
        grant: RemoteGrantId::from_parts(1_700_000_000_000, [31; 10])?,
        principal: RemotePrincipalId::from_parts(1_700_000_000_000, [32; 10])?,
        device: RemoteDeviceId::from_parts(1_700_000_000_000, [33; 10])?,
        credential_sha256: CredentialDigest([34; 32]),
        host: RemoteHostId(se_types::Sha256::from_bytes([35; 32])),
        store: f.store.clone(),
        subject: RemoteSubject::Machine {
            host: RemoteHostId(se_types::Sha256::from_bytes([36; 32])),
        },
        scope: RemoteScope {
            targets: vec![target.clone()],
            verbs: vec![RemoteVerb::List, RemoteVerb::Watch, RemoteVerb::Send],
        },
        issued_at_us: now,
        last_use_at_us: now,
        expires_at_us: now + GRANT_INACTIVITY_US,
        authority_revision: Revision {
            value: std::num::NonZeroU64::MIN,
        },
        lease_revision: Revision {
            value: std::num::NonZeroU64::MIN,
        },
        state: GrantState::Active,
    };
    let permission = LaunchPermission {
        grant: grant.grant.clone(),
        target: target.clone(),
        allowed: true,
        revision: Revision {
            value: std::num::NonZeroU64::MIN,
        },
        reviewed: None,
    };
    let reviewed = current_review(&present(SqliteFactory::open_reader(&f.options)?)?, target)?;
    let attribution = RemoteAttribution {
        host: grant.host,
        store: grant.store.clone(),
        principal: grant.principal.clone(),
        grant: grant.grant.clone(),
        device: grant.device.clone(),
        authority_revision: grant.authority_revision.value.get(),
        source: None,
    };
    direct.append(
        f.batch(
            f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
            Some(request("remote-ceiling-grant")?),
            vec![
                EventBody::RemoteSecurity {
                    transition: se_store::remote::SecurityTransition::Connect {
                        grant: Box::new(grant.clone()),
                    },
                },
                EventBody::RemoteSecurity {
                    transition: se_store::remote::SecurityTransition::LaunchPermission {
                        change: se_store::remote::LaunchPermissionChange {
                            grant: grant.grant.clone(),
                            target: target.clone(),
                            allowed: true,
                            expected: None,
                            reviewed: Some(reviewed),
                        },
                    },
                },
            ],
        )?,
        lease,
    )?;
    Ok((grant, permission, attribution))
}

/// The review an Owner is shown for `target`'s current saved profile.
fn current_review(
    reader: &SqliteReader,
    target: &se_types::remote::RemoteTarget,
) -> Result<se_types::remote::LaunchReview, Box<dyn std::error::Error>> {
    use se_types::remote::{LaunchAccess, LaunchPreset, LaunchSandbox};
    let (revision, profile) = reader.read_phase()?.remote_launch_profile(target)?;
    let access = LaunchAccess {
        sandbox: LaunchSandbox::WorkspaceWrite,
        preset: LaunchPreset::Default,
        network: false,
        git_write: false,
    };
    Ok(se_store::remote::launch_review(revision, &profile, access)?)
}

#[test]
fn remote_delegate_refuses_wider_preset_than_default_anchor() -> Check {
    use se_core::remote::{authorize_launch, plan_delegate};
    use se_types::{
        IdempotencyKey,
        remote::{RemoteDelegate, RemoteTarget},
    };

    let (f, mut direct, lease) = init_rooted_fixture()?;
    let mut config = config_allowing_all_presets();
    config.delegation.remote_allow = config.delegation.allow.clone();
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "default",
        PermissionProfile::WorkspaceWrite,
    )?;

    let now = now_us()?;
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let (grant, permission, attribution) =
        make_remote_grant(&mut direct, &*lease, &f, &target, now)?;
    let admission = f.admission(
        Scope::Project(f.project.clone()),
        Actor::Remote(grant.principal.clone()),
    );
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;

    // Requesting `full` under a `default` anchor must be refused even when `remote_allow` permits `full`.
    let admitted = authorize_launch(grant.clone(), &target, permission.clone(), now)?;
    let mut read = reader
        .read_phase()?
        .into_remote_launch_snapshot(admission.clone())?;
    let full_input = RemoteDelegate {
        target: target.clone(),
        task: "escalate remotely".into(),
        role: None,
        provider: Some(se_types::Provider::Claude),
        profile: Some("full".into()),
        ttl_seconds: Some(300),
        idempotency_key: IdempotencyKey::new(format!("remote-full-{}", serial()))?,
    };
    assert_preset_refused(
        plan_delegate(
            admitted,
            full_input,
            attribution.clone(),
            &kernel()?,
            &config,
            &mut Cx {
                read: &mut read,
                admission: &admission,
            },
        ),
        "full",
        "default",
    )?;
    read.close()?;

    // Requesting `default` or `locked` under a `default` anchor succeeds.
    for allowed in ["default", "locked"] {
        let admitted = authorize_launch(grant.clone(), &target, permission.clone(), now)?;
        let mut read = reader
            .read_phase()?
            .into_remote_launch_snapshot(admission.clone())?;
        let input = RemoteDelegate {
            target: target.clone(),
            task: "valid remote task".into(),
            role: None,
            provider: Some(se_types::Provider::Claude),
            profile: Some(allowed.into()),
            ttl_seconds: Some(300),
            idempotency_key: IdempotencyKey::new(format!("remote-{allowed}-{}", serial()))?,
        };
        let plan = plan_delegate(
            admitted,
            input,
            attribution.clone(),
            &kernel()?,
            &config,
            &mut Cx {
                read: &mut read,
                admission: &admission,
            },
        )?;
        read.close()?;
        assert_eq!(plan.named_profile, allowed);
    }
    Ok(())
}

fn plan_delegate_with(
    direct: &SqliteDirect,
    f: &Fixture,
    caller: &AgentId,
    config: &ConfigFile,
    provider: Option<ConfigProvider>,
    harness: Option<&str>,
    profile: Option<&str>,
) -> Boxed<se_types::Result<DelegateStartPlan>> {
    let mut scope = f.self_scope(caller);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    let input = DelegateStart {
        task: "inspect module".into(),
        role: None,
        provider,
        harness: harness.map(str::to_owned),
        model: None,
        profile: profile.map(str::to_owned),
        handoff: None,
        ttl_seconds: Some(300),
        worktree: false,
        idempotency_key: format!("inherit-plan-{}", serial()).parse()?,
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

fn config_with_harness_gaps() -> ConfigFile {
    let mut config = config_allowing_all_presets();
    config.providers.set_default_profile("full");
    config.delegation.allow.extend([
        allowing(ConfigProvider::Codex, "full"),
        allowing(ConfigProvider::Acp, "full"),
    ]);
    let mut default_only = se_config::config_policy::harness::HarnessDescriptor {
        driver: se_config::config_policy::harness::Driver::AcpStdio,
        command: "/usr/bin/env".into(),
        arguments: vec![],
        model_arguments: vec![],
        environment: vec![],
        model_environment: None,
        unadvertised_http_mcp: false,
        permissions: Default::default(),
    };
    default_only
        .permissions
        .insert("default".into(), Default::default());
    config.harnesses.insert("default-only".into(), default_only);
    let mut no_locked = config.harnesses["default-only"].clone();
    no_locked
        .permissions
        .insert("full".into(), Default::default());
    config.harnesses.insert("no-locked".into(), no_locked);
    config
}

#[test]
fn full_parent_inherits_to_codex_and_steps_down_on_harness_gap() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let config = config_with_harness_gaps();
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "full",
        PermissionProfile::NamedFullBypass,
    )?;
    let codex_plan = plan_delegate_with(
        &direct,
        &f,
        &f.a,
        &config,
        Some(ConfigProvider::Codex),
        None,
        None,
    )??;
    assert_eq!(codex_plan.named_profile, "full");
    assert_eq!(codex_plan.permission, PermissionProfile::NamedFullBypass);

    let stepped =
        plan_delegate_with(&direct, &f, &f.a, &config, None, Some("default-only"), None)??;
    assert_eq!(stepped.named_profile, "default");
    assert_eq!(stepped.permission, PermissionProfile::WorkspaceWrite);
    assert!(
        plan_delegate_with(
            &direct,
            &f,
            &f.a,
            &config,
            None,
            Some("default-only"),
            Some("full"),
        )?
        .is_err(),
        "explicit full on default-only harness must refuse"
    );
    Ok(())
}

#[test]
fn default_and_locked_parents_inherit_and_locked_fails_closed_on_missing_mapping() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let config = config_with_harness_gaps();

    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "default",
        PermissionProfile::WorkspaceWrite,
    )?;
    let inherited = plan_delegate_with(
        &direct,
        &f,
        &f.a,
        &config,
        Some(ConfigProvider::Codex),
        None,
        None,
    )??;
    assert_eq!(inherited.named_profile, "default");
    assert_eq!(inherited.permission, PermissionProfile::WorkspaceWrite);
    assert_preset_refused(
        plan_delegate_with(
            &direct,
            &f,
            &f.a,
            &config,
            Some(ConfigProvider::Codex),
            None,
            Some("full"),
        )?,
        "full",
        "default",
    )?;

    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "locked",
        PermissionProfile::ReadOnly,
    )?;
    let locked = plan_delegate_with(
        &direct,
        &f,
        &f.a,
        &config,
        Some(ConfigProvider::Codex),
        None,
        None,
    )??;
    assert_eq!(locked.named_profile, "locked");
    assert_eq!(locked.permission, PermissionProfile::ReadOnly);
    assert!(
        plan_delegate_with(&direct, &f, &f.a, &config, None, Some("no-locked"), None)?.is_err(),
        "locked parent delegating to harness without locked must fail closed"
    );
    Ok(())
}

fn assert_max_preset_refused<T>(res: se_types::Result<T>, cap: &str) -> Boxed<()> {
    let err = res.err().ok_or("expected max_preset refusal, got Ok")?;
    assert!(
        matches!(err.body.detail(), Detail::CapabilityInvalid(_)),
        "expected CapabilityInvalid, got {:?}",
        err.body.detail()
    );
    let text = format!("{:?} {}", err.body.detail(), err.body.message());
    assert!(
        text.contains("max_preset")
            && text.contains(cap)
            && text.contains("--profile")
            && !text.to_ascii_lowercase().contains("choose a preset"),
        "unexpected max_preset refusal wording: {text}"
    );
    Ok(())
}

fn assert_agent_ops_capped_by_max_preset(
    f: &Fixture,
    direct: &mut SqliteDirect,
    lease: &Lease,
    config: &ConfigFile,
) -> Boxed<()> {
    let full_child = AgentId::from_parts(1_700_000_000_099, [0x77; 10])?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request(&format!("full-child-{}", serial()))?),
            register_ephemeral(
                f,
                &full_child,
                "full-child",
                "full",
                PermissionProfile::NamedFullBypass,
            ),
        )?,
        lease,
    )?;
    let mut agent_scope = f.self_scope(&f.a);
    agent_scope.admission.session = Some(session_id()?);
    let agent_adm = agent_scope.admission.clone();
    let mut read = direct.snapshot(agent_scope)?;
    let mut cx = Cx {
        read: &mut read,
        admission: &agent_adm,
    };
    let agent_create: se_core::ops::AgentCreate = serde_json::from_value(serde_json::json!({
        "name": "agent-capped", "provider": "codex", "profile": "full",
        "idempotency_key": format!("agent-create-{}", serial()),
    }))?;
    assert_max_preset_refused(
        agent::create(&kernel()?, agent_create, config, &mut cx),
        "default",
    )?;
    let agent_del = DelegateStart {
        task: "agent capped".into(),
        role: None,
        provider: Some(ConfigProvider::Claude),
        harness: None,
        model: None,
        profile: Some("full".into()),
        handoff: None,
        ttl_seconds: Some(300),
        worktree: false,
        idempotency_key: format!("agent-del-{}", serial()).parse()?,
    };
    assert_max_preset_refused(
        plan_start(&kernel()?, agent_del, Some(config), &mut cx),
        "default",
    )?;
    let agent_launch: AgentLaunch = serde_json::from_value(serde_json::json!({
        "target_agent_id": full_child, "detach": true,
        "idempotency_key": format!("agent-launch-{}", serial()),
    }))?;
    assert_max_preset_refused(
        process_plan::launch(&kernel()?, agent_launch, config, &mut cx),
        "default",
    )?;
    read.close()?;
    Ok(())
}

#[test]
fn delegation_max_preset_caps_agents_not_owner_launch_or_resume() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let mut config = config_allowing_all_presets();
    config.delegation.max_preset = Some(Preset::Default);
    let owner_adm = f.owner_project();
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "default",
        PermissionProfile::WorkspaceWrite,
    )?;

    let mut read = direct.snapshot(f.scoped(Visibility::Owner))?;
    let mut cx = Cx {
        read: &mut read,
        admission: &owner_adm,
    };
    let create_input: se_core::ops::AgentCreate = serde_json::from_value(serde_json::json!({
        "name": "owner-full-worker", "provider": "codex", "profile": "full",
        "idempotency_key": format!("owner-create-{}", serial()),
    }))?;
    agent::create(&kernel()?, create_input, &config, &mut cx)?;
    let set_input: se_core::ops::ConfigSet = serde_json::from_value(serde_json::json!({
        "key": format!("agent.{}.profile", f.a), "value": "full",
        "idempotency_key": format!("owner-set-{}", serial()),
    }))?;
    se_core::ops::agent_config::set(&kernel()?, set_input, &config, &mut cx)?;
    let owner_del = DelegateStart {
        task: "owner full task".into(),
        role: None,
        provider: Some(ConfigProvider::Claude),
        harness: None,
        model: None,
        profile: Some("full".into()),
        handoff: None,
        ttl_seconds: Some(300),
        worktree: false,
        idempotency_key: format!("owner-del-{}", serial()).parse()?,
    };
    plan_start(&kernel()?, owner_del, Some(&config), &mut cx)?;
    read.close()?;

    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "full",
        PermissionProfile::NamedFullBypass,
    )?;
    let mut read = direct.snapshot(f.scoped(Visibility::Owner))?;
    let launch_input: AgentLaunch = serde_json::from_value(serde_json::json!({
        "target_agent_id": f.a, "detach": true,
        "idempotency_key": format!("owner-launch-{}", serial()),
    }))?;
    let planned = process_plan::launch(
        &kernel()?,
        launch_input,
        &config,
        &mut Cx {
            read: &mut read,
            admission: &owner_adm,
        },
    )?;
    assert_eq!(
        (planned.resolved.name.as_str(), planned.resolved.preset),
        ("full", Preset::Full)
    );
    read.close()?;
    assert_agent_ops_capped_by_max_preset(&f, &mut direct, &lease, &config)
}

#[test]
fn inherited_delegation_obeys_max_preset_and_refuses_drifted_parent_profile() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let mut config = config_with_harness_gaps();
    config.delegation.max_preset = Some(Preset::Default);

    // Full parent inheriting under max_preset = default steps down to default.
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "full",
        PermissionProfile::NamedFullBypass,
    )?;
    let capped = plan_delegate_with(
        &direct,
        &f,
        &f.a,
        &config,
        Some(ConfigProvider::Codex),
        None,
        None,
    )??;
    assert_eq!(capped.named_profile, "default");
    assert_eq!(capped.permission, PermissionProfile::WorkspaceWrite);

    // Drifted config: parent saved as ReadOnly ("locked") while config removed [profiles.locked]
    // and only has WorkspaceWrite "default" -> must fail closed instead of falling back unchecked.
    let mut drifted = ConfigFile::default();
    let codex_default = allowing(ConfigProvider::Codex, "default");
    drifted.delegation.allow.push(codex_default);
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "default",
        PermissionProfile::ReadOnly,
    )?;
    let err = plan_delegate_with(
        &direct,
        &f,
        &f.a,
        &drifted,
        Some(ConfigProvider::Codex),
        None,
        None,
    )?
    .err()
    .ok_or("drifted ReadOnly parent must fail closed when no ReadOnly profile exists")?;
    assert!(
        matches!(err.body.detail(), Detail::CapabilityInvalid(_)),
        "{err:?}"
    );
    Ok(())
}
