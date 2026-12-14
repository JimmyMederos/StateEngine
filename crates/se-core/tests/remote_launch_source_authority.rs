//! Author check: the source machine refuses `remote.launch` from a temporary
//! worker before the request leaves it, while a saved agent and the Owner pass.
//! A real store snapshot supplies the caller's registration.
#![cfg(any(target_os = "linux", windows))]
use se_core::{commit::Cx, remote::admit_source_launch};
use se_store::*;
use se_types::Detail;
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

#[test]
fn a_temporary_worker_is_refused_remote_launch_at_the_source() -> Check {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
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
                }),
                expected: Expected::Absent,
            }],
        )?,
        &*lease,
    )?;
    type Admitted = Result<se_types::Result<()>, Box<dyn std::error::Error>>;
    let admit = |direct: &SqliteDirect, scope: ReadScope| -> Admitted {
        let mut read = direct.snapshot(scope.clone())?;
        Ok(admit_source_launch(&mut Cx {
            read: &mut read,
            admission: &scope.admission,
        }))
    };
    let refused = admit(&direct, f.self_scope(&worker))?
        .err()
        .ok_or("a temporary worker was admitted to remote.launch")?;
    assert!(
        matches!(refused.body.detail(), Detail::StateConflict(_)),
        "unexpected refusal: {}",
        refused.body.message()
    );
    admit(&direct, f.self_scope(&f.a))??;
    admit(&direct, f.scoped(Visibility::Owner))??;
    Ok(())
}

fn admit_omitted_remote(
    direct: &SqliteDirect,
    f: &Fixture,
    config: &se_config::config_policy::ConfigFile,
    key: &str,
) -> Result<se_types::remote::RemoteDelegate, Box<dyn std::error::Error>> {
    use se_core::remote::admit_source_delegate;
    use se_types::{
        IdempotencyKey,
        remote::{RemoteDelegate, RemoteTarget},
    };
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
