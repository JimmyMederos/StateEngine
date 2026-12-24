//! Author check: the source machine refuses `remote.launch` from a temporary
//! worker or a saved agent without its create grant before the request leaves
//! it, and stamps an admitted agent's ceiling, while the Owner passes unstamped.
//! A real store snapshot supplies the caller's registration.
#![cfg(any(target_os = "linux", windows))]
use se_config::config_policy::{ConfigFile, Preset};
use se_core::{commit::Cx, remote::admit_source_launch};
use se_store::*;
use se_types::{
    Detail, IdempotencyKey,
    remote::{LaunchAccess, LaunchPreset, LaunchSandbox, RemoteLaunch, RemoteTarget},
};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

type Admitted = Result<se_types::Result<RemoteLaunch>, Box<dyn std::error::Error>>;

fn admit(
    direct: &SqliteDirect,
    f: &Fixture,
    scope: ReadScope,
    configuration: &ConfigFile,
) -> Admitted {
    let mut request = RemoteLaunch {
        target: RemoteTarget {
            project: f.project.clone(),
            agent: f.b.clone(),
        },
        resume: None,
        idempotency_key: IdempotencyKey::new(format!("source-launch-{}", serial()))?,
        // A caller cannot choose its own ceiling.
        ceiling: Some(access(
            LaunchSandbox::WorkspaceWrite,
            LaunchPreset::Full,
            true,
            true,
        )),
    };
    let mut read = direct.snapshot(scope.clone())?;
    let admitted = admit_source_launch(
        Some(configuration),
        &mut request,
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    );
    read.close()?;
    Ok(admitted.map(|()| request))
}

fn access(
    sandbox: LaunchSandbox,
    preset: LaunchPreset,
    network: bool,
    git_write: bool,
) -> LaunchAccess {
    LaunchAccess {
        sandbox,
        preset,
        network,
        git_write,
    }
}

fn save_caller(
    direct: &mut SqliteDirect,
    lease: &dyn RuntimeLease,
    f: &Fixture,
    (named_profile, permission): (&str, PermissionProfile),
    expected: Expected,
) -> Check {
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request(&format!("caller-profile-{}", serial()))?),
            vec![EventBody::ProfileSaved {
                agent: f.a.clone(),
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

fn grant_create(direct: &mut SqliteDirect, lease: &dyn RuntimeLease, f: &Fixture) -> Check {
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("caller-create-grant")?),
            vec![EventBody::GrantRecorded {
                principal: Actor::Agent(f.a.clone()),
                key: GrantKey::AgentCanCreate(f.a.clone()),
                active: true,
                expected: Expected::Absent,
            }],
        )?,
        lease,
    )?;
    Ok(())
}

#[test]
fn a_temporary_worker_is_refused_remote_launch_at_the_source() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let config = ConfigFile::default();
    let worker = agent()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("temporary-worker")?),
            vec![EventBody::PrincipalRegistered {
                principal: Actor::Agent(worker.clone()),
                kind: PrincipalKind::Agent,
                owner: f.owner.clone(),
                created_by: Some(Actor::Agent(f.a.clone())),
                name: "Helper".into(),
                role: String::new(),
                ephemeral: Some(EphemeralSpec {
                    one_shot: false,
                    ttl_seconds: 3600,
                    idle_ttl: false,
                    worktree: None,
                }),
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    let refused = admit(&direct, &f, f.self_scope(&worker), &config)?
        .err()
        .ok_or("a temporary worker was admitted to remote.launch")?;
    assert!(
        matches!(refused.body.detail(), Detail::StateConflict(_)),
        "unexpected refusal: {}",
        refused.body.message()
    );
    save_caller(
        &mut direct,
        &*lease,
        &f,
        ("default", PermissionProfile::WorkspaceWrite),
        Expected::Absent,
    )?;
    grant_create(&mut direct, &*lease, &f)?;
    admit(&direct, &f, f.self_scope(&f.a), &config)??;
    let owner = admit(&direct, &f, f.scoped(Visibility::Owner), &config)??;
    assert_eq!(
        owner.ceiling, None,
        "the Owner's request carries no ceiling"
    );
    Ok(())
}

#[test]
fn a_saved_agent_needs_its_create_grant_to_launch_remotely() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let config = ConfigFile::default();
    save_caller(
        &mut direct,
        &*lease,
        &f,
        ("default", PermissionProfile::WorkspaceWrite),
        Expected::Absent,
    )?;
    let refused = admit(&direct, &f, f.self_scope(&f.a), &config)?
        .err()
        .ok_or("a saved agent without its create grant was admitted to remote.launch")?;
    assert!(
        matches!(refused.body.detail(), Detail::OwnerRequired(_)),
        "unexpected refusal: {}",
        refused.body.message()
    );
    grant_create(&mut direct, &*lease, &f)?;
    admit(&direct, &f, f.self_scope(&f.a), &config)??;
    Ok(())
}

#[test]
fn the_source_stamps_its_callers_ceiling_below_full_access_and_max_preset() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let mut config = ConfigFile::default();
    grant_create(&mut direct, &*lease, &f)?;
    let full = access(
        LaunchSandbox::WorkspaceWrite,
        LaunchPreset::Full,
        true,
        true,
    );
    for (saved, (permission, ceiling)) in [
        (
            PermissionProfile::ReadOnly,
            access(LaunchSandbox::ReadOnly, LaunchPreset::Locked, false, false),
        ),
        (
            PermissionProfile::WorkspaceWrite,
            access(
                LaunchSandbox::WorkspaceWrite,
                LaunchPreset::Default,
                false,
                false,
            ),
        ),
        // Like local delegation, full bypass passes on network and Git writes.
        (PermissionProfile::NamedFullBypass, full),
    ]
    .into_iter()
    .enumerate()
    {
        let expected = match saved {
            0 => Expected::Absent,
            n => revision(u64::try_from(n)?)?,
        };
        save_caller(&mut direct, &*lease, &f, ("default", permission), expected)?;
        let admitted = admit(&direct, &f, f.self_scope(&f.a), &config)??;
        assert_eq!(admitted.ceiling, Some(ceiling), "caller {permission:?}");
    }
    config.delegation.max_preset = Some(Preset::Locked);
    let capped = admit(&direct, &f, f.self_scope(&f.a), &config)??;
    assert_eq!(
        capped.ceiling,
        Some(access(
            LaunchSandbox::ReadOnly,
            LaunchPreset::Locked,
            true,
            true
        ))
    );
    Ok(())
}

/// Protects: an offline caller, or one without Git writes, stamps a ceiling
/// that denies both, as its resolved profile grants them.
#[test]
fn the_source_ceiling_carries_its_callers_network_and_git_writes() -> Check {
    use se_config::config_policy::Profile as ConfigProfile;
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let mut config = ConfigFile::default();
    let workspace = ConfigProfile::for_preset(Preset::Default);
    for (name, network, git_write) in [("online", true, false), ("git", false, true)] {
        let profile = ConfigProfile {
            network,
            git_write,
            ..workspace.clone()
        };
        config.profiles.insert(name.into(), profile);
    }
    grant_create(&mut direct, &*lease, &f)?;
    for (saved, (named, ceiling)) in [
        (
            "default",
            access(
                LaunchSandbox::WorkspaceWrite,
                LaunchPreset::Default,
                false,
                false,
            ),
        ),
        (
            "online",
            access(
                LaunchSandbox::WorkspaceWrite,
                LaunchPreset::Default,
                true,
                false,
            ),
        ),
        (
            "git",
            access(
                LaunchSandbox::WorkspaceWrite,
                LaunchPreset::Default,
                false,
                true,
            ),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let expected = match saved {
            0 => Expected::Absent,
            n => revision(u64::try_from(n)?)?,
        };
        let profile = (named, PermissionProfile::WorkspaceWrite);
        save_caller(&mut direct, &*lease, &f, profile, expected)?;
        let admitted = admit(&direct, &f, f.self_scope(&f.a), &config)??;
        assert_eq!(admitted.ceiling, Some(ceiling), "caller {named}");
    }
    Ok(())
}

/// Protects: a workspace-write caller with preset = full (bypass = false)
/// stamps Full, [delegation].max_preset = Default lowers it to Default, and
/// widening the saved caller's profile to bypass fails closed.
#[test]
fn the_source_ceiling_carries_effective_preset_and_refuses_widened_profiles() -> Check {
    use se_config::config_policy::Profile as ConfigProfile;
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let mut config = ConfigFile::default();
    let workspace = ConfigProfile::for_preset(Preset::Default);
    let full_workspace = ConfigProfile {
        preset: Some(Preset::Full),
        ..workspace
    };
    config
        .profiles
        .insert("full_workspace".into(), full_workspace);
    grant_create(&mut direct, &*lease, &f)?;
    save_caller(
        &mut direct,
        &*lease,
        &f,
        ("full_workspace", PermissionProfile::WorkspaceWrite),
        Expected::Absent,
    )?;
    let full_ws = admit(&direct, &f, f.self_scope(&f.a), &config)??;
    assert_eq!(
        full_ws.ceiling,
        Some(access(
            LaunchSandbox::WorkspaceWrite,
            LaunchPreset::Full,
            false,
            false,
        ))
    );
    config.delegation.max_preset = Some(Preset::Default);
    let capped = admit(&direct, &f, f.self_scope(&f.a), &config)??;
    assert_eq!(
        capped.ceiling,
        Some(access(
            LaunchSandbox::WorkspaceWrite,
            LaunchPreset::Default,
            false,
            false,
        ))
    );
    config.delegation.max_preset = None;
    config.profiles.insert(
        "full_workspace".into(),
        ConfigProfile::for_preset(Preset::Full),
    );
    let widened = admit(&direct, &f, f.self_scope(&f.a), &config)?;
    assert!(
        widened.is_err(),
        "widening a saved WorkspaceWrite caller's profile to bypass must fail closed"
    );
    Ok(())
}

fn admit_omitted_remote(
    direct: &SqliteDirect,
    f: &Fixture,
    config: &se_config::config_policy::ConfigFile,
    key: &str,
) -> Result<se_types::remote::RemoteDelegate, Box<dyn std::error::Error>> {
    use se_core::remote::admit_source_delegate;
    use se_types::remote::RemoteDelegate;
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(se_types::SessionId::from_parts(
        1_700_000_000_000 + serial(),
        [9; 10],
    )?);
    let mut read = direct.snapshot(scope.clone())?;
    let mut req = RemoteDelegate {
        target: RemoteTarget {
            project: f.project.clone(),
            agent: f.a.clone(),
        },
        task: "remote omitted".into(),
        role: None,
        provider: None,
        profile: None,
        ttl_seconds: Some(300),
        idempotency_key: IdempotencyKey::new(format!("{key}-{}", serial()))?,
    };
    admit_source_delegate(
        Some(config),
        &mut req,
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    )?;
    read.close()?;
    Ok(req)
}

#[test]
fn remote_delegate_omitted_profile_steps_down_below_bypass_and_obeys_max_preset() -> Check {
    use se_config::config_policy::{
        ConfigFile, DelegationAllowEntry, Preset, Profile as ConfigProfile,
        Provider as ConfigProvider,
    };

    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("remote-omit-setup")?),
            vec![
                EventBody::GrantRecorded {
                    principal: Actor::Agent(f.a.clone()),
                    key: GrantKey::AgentCanCreate(f.a.clone()),
                    active: true,
                    expected: Expected::Absent,
                },
                EventBody::ProfileSaved {
                    agent: f.a.clone(),
                    profile: Profile {
                        provider: Provider::Claude,
                        named_profile: "full".into(),
                        permission: PermissionProfile::NamedFullBypass,
                        provider_settings: Default::default(),
                        harness: None,
                        model: None,
                        effort: None,
                        external: false,
                    },
                    expected: Expected::Absent,
                },
            ],
        )?,
        &*lease,
    )?;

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
            harness: None,
            profile: profile.into(),
        })
        .collect();

    let req = admit_omitted_remote(&direct, &f, &config, "rem-omit-default")?;
    assert_eq!(req.provider, Some(se_types::Provider::Claude));
    assert_eq!(req.profile.as_deref(), Some("default"));

    config.delegation.max_preset = Some(Preset::Locked);
    let capped = admit_omitted_remote(&direct, &f, &config, "rem-omit-locked")?;
    assert_eq!(capped.profile.as_deref(), Some("locked"));
    Ok(())
}
