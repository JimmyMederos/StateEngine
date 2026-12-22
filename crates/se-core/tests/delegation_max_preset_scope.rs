//! Verification that `[delegation].max_preset` caps managed agents and
//! remote actors while leaving local Owner `se init --preset full` and
//! `se agent add --profile full` uncapped.
#![cfg(any(target_os = "linux", windows))]
use se_config::config_policy::{ConfigFile, Preset, Provider as ConfigProvider};
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::{agent, agent_launch::AgentLaunch, process_plan, project},
    remote::{authorize_launch, plan_launch},
};
use se_store::*;
use se_types::{
    Detail, IdempotencyKey, Read,
    remote::{RemoteLaunch, RemoteTarget},
};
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

fn save_profile(
    direct: &mut SqliteDirect,
    lease: &Lease,
    f: &Fixture,
    agent_id: &se_types::AgentId,
    named_profile: &str,
    permission: PermissionProfile,
) -> Boxed<()> {
    let mut read = direct.snapshot(f.scoped(Visibility::Owner))?;
    let expected = match read.profile(agent_id.clone())? {
        Read::Present { value } => Expected::Revision(value.revision),
        _ => Expected::Absent,
    };
    read.close()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request(&format!(
                "save-profile-{}-{}",
                named_profile,
                serial()
            ))?),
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
        Some(request("max-preset-scope-root")?),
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
            Some(request("max-preset-scope-grant")?),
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

fn assert_max_preset_refused<T>(res: se_types::Result<T>, cap: &str) -> Boxed<()> {
    let err = res.err().ok_or("expected max_preset refusal, got Ok")?;
    assert!(
        matches!(err.body.detail(), Detail::CapabilityInvalid(_)),
        "expected CapabilityInvalid, got {:?}",
        err.body.detail()
    );
    let text = format!("{:?} {}", err.body.detail(), err.body.message());
    assert!(
        text.contains("max_preset") && text.contains(cap) && text.contains("--profile"),
        "unexpected max_preset refusal wording: {text}"
    );
    Ok(())
}

fn present<T>(read: Read<T>) -> Boxed<T> {
    match read {
        Read::Present { value } => Ok(value),
        _ => Err("expected present store reader".into()),
    }
}

fn make_remote_grant(
    direct: &mut SqliteDirect,
    lease: &Lease,
    f: &Fixture,
    target: &RemoteTarget,
    cfg: &ConfigFile,
    now: i64,
) -> Boxed<(
    se_store::remote::GrantRecord,
    se_store::remote::LaunchPermission,
    se_types::remote::RemoteAttribution,
)> {
    use se_store::remote::{
        GRANT_INACTIVITY_US, GrantRecord, GrantState, LaunchPermission, LaunchPermissionChange,
    };
    use se_types::{
        RemoteDeviceId, RemoteGrantId, RemotePrincipalId,
        remote::{
            CredentialDigest, RemoteAttribution, RemoteHostId, RemoteScope, RemoteSubject,
            RemoteVerb,
        },
    };
    let grant = GrantRecord {
        grant: RemoteGrantId::from_parts(1_700_000_000_000, [41; 10])?,
        principal: RemotePrincipalId::from_parts(1_700_000_000_000, [42; 10])?,
        device: RemoteDeviceId::from_parts(1_700_000_000_000, [43; 10])?,
        credential_sha256: CredentialDigest([44; 32]),
        host: RemoteHostId(se_types::Sha256::from_bytes([45; 32])),
        store: f.store.clone(),
        subject: RemoteSubject::Machine {
            host: RemoteHostId(se_types::Sha256::from_bytes([46; 32])),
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
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let (rev, prof) = reader.read_phase()?.remote_launch_profile(target)?;
    let reviewed = se_core::remote::launch_review(cfg, rev, &prof)?;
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
            Some(request("remote-max-preset-grant")?),
            vec![
                EventBody::RemoteSecurity {
                    transition: se_store::remote::SecurityTransition::Connect {
                        grant: Box::new(grant.clone()),
                    },
                },
                EventBody::RemoteSecurity {
                    transition: se_store::remote::SecurityTransition::LaunchPermission {
                        change: LaunchPermissionChange {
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

#[test]
fn owner_init_preset_full_succeeds_while_agent_create_refuses_under_max_preset() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let mut cfg = ConfigFile::default();
    cfg.delegation.max_preset = Some(Preset::Default);

    // Managed agent requesting --profile full is refused with max_preset even before [profiles.full] exists.
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "default",
        PermissionProfile::WorkspaceWrite,
    )?;
    let mut agent_scope = f.self_scope(&f.a);
    agent_scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(agent_scope.clone())?;
    let agent_create: se_core::ops::AgentCreate = serde_json::from_value(serde_json::json!({
        "name": "agent-absent-full", "provider": "claude", "profile": "full",
        "idempotency_key": format!("agent-absent-full-{}", serial()),
    }))?;
    assert_max_preset_refused(
        agent::create(
            &kernel()?,
            agent_create,
            &cfg,
            &mut Cx {
                read: &mut read,
                admission: &agent_scope.admission,
            },
        ),
        "default",
    )?;
    read.close()?;

    // Owner ensure_preset_profile(Full) succeeds under max_preset=default and inserts [profiles.full].
    assert!(project::ensure_preset_profile(
        &mut cfg,
        Some(ConfigProvider::Claude),
        Preset::Full,
    )?);
    assert!(cfg.profiles.contains_key("full"));
    assert_eq!(cfg.delegation.max_preset, Some(Preset::Default));

    // Managed agent requesting --profile full is STILL refused once [profiles.full] exists.
    let mut read = direct.snapshot(agent_scope.clone())?;
    let agent_create_present: se_core::ops::AgentCreate =
        serde_json::from_value(serde_json::json!({
            "name": "agent-present-full", "provider": "claude", "profile": "full",
            "idempotency_key": format!("agent-present-full-{}", serial()),
        }))?;
    assert_max_preset_refused(
        agent::create(
            &kernel()?,
            agent_create_present,
            &cfg,
            &mut Cx {
                read: &mut read,
                admission: &agent_scope.admission,
            },
        ),
        "default",
    )?;
    read.close()?;
    Ok(())
}

#[test]
fn remote_actor_direct_launch_is_capped_by_destination_max_preset() -> Boxed<()> {
    let (f, mut direct, lease) = init_rooted_fixture()?;
    let mut cfg = ConfigFile::default();
    cfg.delegation.max_preset = Some(Preset::Default);
    project::ensure_builtin_profiles(&mut cfg);
    save_profile(
        &mut direct,
        &lease,
        &f,
        &f.a,
        "full",
        PermissionProfile::NamedFullBypass,
    )?;

    // Local Owner launch stays uncapped by [delegation].max_preset.
    let owner_adm = f.owner_project();
    let mut read = direct.snapshot(f.scoped(Visibility::Owner))?;
    let owner_launch: AgentLaunch = serde_json::from_value(serde_json::json!({
        "target_agent_id": f.a, "detach": true,
        "idempotency_key": format!("owner-launch-full-{}", serial()),
    }))?;
    let planned = process_plan::launch(
        &kernel()?,
        owner_launch,
        &cfg,
        &mut Cx {
            read: &mut read,
            admission: &owner_adm,
        },
    )?;
    assert_eq!(planned.resolved.preset, Preset::Full);
    read.close()?;

    // Actor::Remote direct launch (attribution.source = None) is capped by destination max_preset.
    let now = now_us()?;
    let target = RemoteTarget {
        project: f.project.clone(),
        agent: f.a.clone(),
    };
    let (grant, permission, attribution) =
        make_remote_grant(&mut direct, &lease, &f, &target, &cfg, now)?;
    let remote_adm = f.admission(
        Scope::Project(f.project.clone()),
        Actor::Remote(grant.principal.clone()),
    );
    let admitted = authorize_launch(grant, &target, permission, now)?;
    let reader = present(SqliteFactory::open_reader(&f.options)?)?;
    let mut read = reader
        .read_phase()?
        .into_remote_launch_snapshot(remote_adm.clone())?;
    let remote_input = RemoteLaunch {
        target,
        resume: None,
        idempotency_key: IdempotencyKey::new(format!("remote-launch-full-{}", serial()))?,
        ceiling: None,
    };
    assert_max_preset_refused(
        plan_launch(
            admitted,
            remote_input,
            attribution,
            &kernel()?,
            &cfg,
            &mut Cx {
                read: &mut read,
                admission: &remote_adm,
            },
        ),
        "default",
    )?;
    read.close()?;
    Ok(())
}
