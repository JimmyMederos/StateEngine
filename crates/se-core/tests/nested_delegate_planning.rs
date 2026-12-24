//! Author check: `delegate.start` plans a nested temporary helper only within
//! `[delegation].max_depth`, below a root that still holds its create grant,
//! and never past a temporary ancestor's remaining lifetime; `agent.create`
//! still refuses a temporary caller. A real store snapshot supplies lineage.
#![cfg(any(target_os = "linux", windows))]
use se_config::config_policy::{ConfigFile, DelegationAllowEntry, Provider as ConfigProvider};
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    ops::{
        agent,
        delegate::{DelegateStart, DelegateStartPlan, plan_start},
    },
};
use se_store::*;
use se_types::AgentId;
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

/// The live session an admitted agent call is bound to.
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

fn configuration(max_depth: Option<u32>) -> ConfigFile {
    let mut config = ConfigFile::default();
    config.delegation.allow = vec![DelegationAllowEntry {
        provider: ConfigProvider::Claude,
        harness: None,
        profile: "default".into(),
    }];
    config.delegation.max_depth = max_depth;
    config
}

fn default_profile(id: &AgentId) -> EventBody<InputText> {
    EventBody::ProfileSaved {
        agent: id.clone(),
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

fn temporary(f: &Fixture, id: &AgentId, by: &AgentId, ttl: u32) -> EventBody<InputText> {
    EventBody::PrincipalRegistered {
        principal: Actor::Agent(id.clone()),
        kind: PrincipalKind::Agent,
        owner: f.owner.clone(),
        created_by: Some(Actor::Agent(by.clone())),
        name: id.as_str().into(),
        role: "helper".into(),
        ephemeral: Some(EphemeralSpec {
            one_shot: true,
            ttl_seconds: ttl,
            idle_ttl: false,
            worktree: None,
        }),
        expected: Expected::Absent,
    }
}

fn grant(f: &Fixture, active: bool, expected: Expected) -> EventBody<InputText> {
    EventBody::GrantRecorded {
        principal: Actor::Agent(f.a.clone()),
        key: GrantKey::AgentCanCreate(f.a.clone()),
        active,
        expected,
    }
}

fn plan(
    direct: &SqliteDirect,
    f: &Fixture,
    caller: &AgentId,
    config: &ConfigFile,
) -> Boxed<se_types::Result<DelegateStartPlan>> {
    let mut scope = f.self_scope(caller);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    let input = DelegateStart {
        task: "summarize the module".into(),
        role: None,
        provider: Some(ConfigProvider::Claude),
        harness: None,
        model: None,
        profile: Some("default".into()),
        handoff: None,
        ttl_seconds: Some(3_600),
        worktree: false,
        idempotency_key: format!("nested-plan-{}", serial()).parse()?,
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

fn plan_request(
    direct: &SqliteDirect,
    f: &Fixture,
    config: &ConfigFile,
    input: serde_json::Value,
) -> Boxed<se_types::Result<DelegateStartPlan>> {
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    Ok(plan_start(
        &kernel()?,
        serde_json::from_value(input)?,
        Some(config),
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    ))
}

fn refusal(result: se_types::Result<DelegateStartPlan>) -> Boxed<String> {
    Ok(result
        .err()
        .ok_or("a nested delegation was planned that the policy refuses")?
        .body
        .message())
}

#[test]
fn nested_delegation_plans_follow_depth_grant_and_lifetime() -> Boxed<()> {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let (child, grandchild) = (agent()?, agent()?);
    let path = se_types::NativePath::from_local(f.home.join("workspace"))?;
    let root = Root {
        canonical_key: serde_json::to_vec(&path)?,
        path,
    };
    // A project root, recorded as the Owner's import records one: the planner
    // starts helpers there.
    let mut rooted = f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request("nested-plan-root")?),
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
            Some(request("nested-plan-tree")?),
            vec![
                grant(&f, true, Expected::Absent),
                temporary(&f, &child, &f.a, 600),
                default_profile(&child),
                temporary(&f, &grandchild, &child, 300),
                default_profile(&grandchild),
            ],
        )?,
        &*lease,
    )?;
    let config = configuration(None);

    let planned = plan(&direct, &f, &child, &config)??;
    assert_eq!(planned.max_depth, 2);
    assert!(
        (500..600).contains(&planned.ephemeral.ttl_seconds),
        "a depth-2 helper outlives its parent: {}",
        planned.ephemeral.ttl_seconds
    );
    let deep = refusal(plan(&direct, &f, &grandchild, &config)?)?;
    assert!(deep.contains("depth limit is 2"), "{deep}");
    let shallow = refusal(plan(&direct, &f, &child, &configuration(Some(1)))?)?;
    assert!(shallow.contains("depth limit is 1"), "{shallow}");

    let mut scope = f.self_scope(&child);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    let create = agent::create(
        &kernel()?,
        serde_json::from_value(serde_json::json!({
            "name": "permanent-seat",
            "idempotency_key": "nested-plan-create"
        }))?,
        &config,
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    )
    .err()
    .ok_or("a temporary agent planned agent.create")?
    .body
    .message();
    assert!(
        create.contains("temporary agents cannot use agent.create"),
        "{create}"
    );
    drop(read);

    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("nested-plan-revoke")?),
            vec![grant(&f, false, revision(1)?)],
        )?,
        &*lease,
    )?;
    let revoked = refusal(plan(&direct, &f, &child, &config)?)?;
    assert!(revoked.contains("create grant"), "{revoked}");
    Ok(())
}

#[test]
fn offline_default_parent_cannot_delegate_network_or_git_write_child() -> Boxed<()> {
    use se_config::config_policy::{Preset, Profile as ConfigProfile, Sandbox};
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let path = se_types::NativePath::from_local(f.home.join("workspace"))?;
    let root = Root {
        canonical_key: serde_json::to_vec(&path)?,
        path,
    };
    let mut rooted = f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request("offline-parent-root")?),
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
            Some(request("offline-parent-setup")?),
            vec![
                EventBody::GrantRecorded {
                    principal: Actor::Agent(f.a.clone()),
                    key: GrantKey::AgentCanCreate(f.a.clone()),
                    active: true,
                    expected: Expected::Absent,
                },
                default_profile(&f.a),
            ],
        )?,
        &*lease,
    )?;
    let mut config = ConfigFile::default();
    for (name, network, git_write) in [("net-ws", true, false), ("git-ws", false, true)] {
        config.profiles.insert(
            name.into(),
            ConfigProfile {
                sandbox: Sandbox::WorkspaceWrite,
                network,
                git_write,
                preset: Some(Preset::Default),
                ..Default::default()
            },
        );
        config.delegation.allow.push(DelegationAllowEntry {
            provider: ConfigProvider::Codex,
            harness: None,
            profile: name.into(),
        });
    }
    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session_id()?);
    for profile in ["net-ws", "git-ws"] {
        let mut read = direct.snapshot(scope.clone())?;
        let err = plan_start(
            &kernel()?,
            DelegateStart {
                task: "widen network or git".into(),
                role: None,
                provider: Some(ConfigProvider::Codex),
                harness: None,
                model: None,
                profile: Some(profile.into()),
                handoff: None,
                ttl_seconds: Some(300),
                worktree: false,
                idempotency_key: format!("offline-{profile}-{}", serial()).parse()?,
            },
            Some(&config),
            &mut Cx {
                read: &mut read,
                admission: &scope.admission,
            },
        )
        .err()
        .ok_or("offline default parent must refuse network or git_write child")?;
        assert!(
            matches!(err.body.detail(), se_types::Detail::CapabilityInvalid(_)),
            "{err:?}"
        );
        read.close()?;
    }
    Ok(())
}

#[test]
fn custom_bypass_profile_with_full_preset_still_requires_human_terminal() -> Boxed<()> {
    use se_config::config_policy::{Preset, Profile as ConfigProfile, Sandbox};
    let mut config = ConfigFile::default();
    config
        .profiles
        .insert("full".into(), ConfigProfile::for_preset(Preset::Full));
    config.profiles.insert(
        "custom-full".into(),
        ConfigProfile {
            sandbox: Sandbox::WorkspaceWrite,
            bypass: true,
            preset: Some(Preset::Full),
            ..Default::default()
        },
    );
    let canonical = se_core::ops::AnyOp::ConfigSet(se_core::ops::ConfigSet {
        key: "agent.main.profile".into(),
        value: "full".into(),
        idempotency_key: format!("canon-full-{}", serial()).parse()?,
    });
    assert!(!canonical.requires_human_terminal_with(Some(&config))?);
    let custom = se_core::ops::AnyOp::ConfigSet(se_core::ops::ConfigSet {
        key: "agent.main.profile".into(),
        value: "custom-full".into(),
        idempotency_key: format!("custom-full-{}", serial()).parse()?,
    });
    assert!(custom.requires_human_terminal_with(Some(&config))?);
    Ok(())
}

fn add_project_root(direct: &mut SqliteDirect, lease: &Lease, f: &Fixture, key: &str) -> Boxed<()> {
    let path = se_types::NativePath::from_local(f.home.join("workspace"))?;
    let root = Root {
        canonical_key: serde_json::to_vec(&path)?,
        path,
    };
    let mut rooted = f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request(key)?),
        vec![EventBody::ProjectUpdated {
            project: f.project.clone(),
            name: "Project".into(),
            roots: vec![root],
            expected: revision(1)?,
        }],
    )?;
    rooted.events[0].header.door = Door::Import;
    direct.append(rooted, lease)?;
    Ok(())
}

#[test]
fn omitted_profile_inheritance_from_offline_parent_never_widens_network_or_git_write() -> Boxed<()>
{
    use se_config::config_policy::{Preset, Profile as ConfigProfile, Sandbox};
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    add_project_root(&mut direct, &lease, &f, "omit-offline-root")?;
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("omit-offline-setup")?),
            vec![
                grant(&f, true, Expected::Absent),
                EventBody::ProfileSaved {
                    agent: f.a.clone(),
                    profile: Profile {
                        provider: Provider::Codex,
                        named_profile: "legacy-full".into(),
                        permission: PermissionProfile::WorkspaceWrite,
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
    config.profiles.insert(
        "legacy-full".into(),
        ConfigProfile {
            sandbox: Sandbox::WorkspaceWrite,
            network: false,
            git_write: false,
            preset: Some(Preset::Full),
            ..Default::default()
        },
    );
    config.profiles.insert(
        "default".into(),
        ConfigProfile {
            sandbox: Sandbox::WorkspaceWrite,
            network: true,
            git_write: false,
            preset: Some(Preset::Default),
            ..Default::default()
        },
    );
    config
        .profiles
        .insert("locked".into(), ConfigProfile::for_preset(Preset::Locked));
    config.delegation.max_preset = Some(Preset::Default);
    config.delegation.allow = ["default", "locked"]
        .into_iter()
        .map(|profile| DelegationAllowEntry {
            provider: ConfigProvider::Codex,
            harness: None,
            profile: profile.into(),
        })
        .collect();

    let mut scope = f.self_scope(&f.a);
    scope.admission.session = Some(session_id()?);
    let mut read = direct.snapshot(scope.clone())?;
    let plan = plan_start(
        &kernel()?,
        DelegateStart {
            task: "inherit offline under max_preset".into(),
            role: None,
            provider: Some(ConfigProvider::Codex),
            harness: None,
            model: None,
            profile: None,
            handoff: None,
            ttl_seconds: Some(300),
            worktree: false,
            idempotency_key: format!("omit-offline-{}", serial()).parse()?,
        },
        Some(&config),
        &mut Cx {
            read: &mut read,
            admission: &scope.admission,
        },
    )?;
    assert_eq!(plan.named_profile, "locked");
    read.close()?;
    Ok(())
}

/// A request saved before worktrees existed must keep its identity, and a
/// profile that may write `.git` must never get a worktree sharing it.
#[test]
fn a_worktree_is_opt_in_and_never_planned_for_a_git_write_profile() -> Boxed<()> {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    // The parent may write `.git` itself, so its own ceiling allows the child
    // and only the worktree rule is left to refuse it.
    let mut parent = default_profile(&f.a);
    if let EventBody::ProfileSaved { profile, .. } = &mut parent {
        profile.named_profile = "commits".into();
    }
    direct.append(
        f.batch(
            f.owner_project(),
            Some(request("worktree-policy-seed")?),
            vec![grant(&f, true, Expected::Absent), parent],
        )?,
        &*lease,
    )?;
    add_project_root(&mut direct, &lease, &f, "worktree-policy-root")?;
    let mut config = configuration(None);
    config.delegation.allow.push(DelegationAllowEntry {
        provider: ConfigProvider::Claude,
        harness: None,
        profile: "commits".into(),
    });
    config.profiles.insert(
        "commits".into(),
        serde_json::from_value(serde_json::json!({"preset": "default", "git_write": true}))?,
    );
    let ask = |profile: &str, worktree: Option<bool>| {
        let mut input = serde_json::json!({
            "task": "summarize the module",
            "provider": "claude",
            "profile": profile,
            "idempotency_key": format!("worktree-plan-{}", serial()),
        });
        if let Some(worktree) = worktree {
            input["worktree"] = worktree.into();
        }
        input
    };

    let omitted: DelegateStart = serde_json::from_value(ask("default", None))?;
    assert!(!omitted.worktree);
    assert_eq!(serde_json::to_value(&omitted)?.get("worktree"), None);
    let plain = plan_request(&direct, &f, &config, ask("default", None))??;
    assert!(!plain.worktree && plain.ephemeral.worktree.is_none());
    let isolated = plan_request(&direct, &f, &config, ask("default", Some(true)))??;
    assert!(isolated.worktree);

    plan_request(&direct, &f, &config, ask("commits", None))??;
    let refused = refusal(plan_request(
        &direct,
        &f,
        &config,
        ask("commits", Some(true)),
    )?)?;
    assert!(refused.contains("git_write = true"), "{refused}");
    direct.close()?;
    Ok(())
}
