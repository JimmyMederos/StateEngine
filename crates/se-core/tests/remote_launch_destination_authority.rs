//! Destination planning of an agent-initiated `remote.launch` of a saved agent:
//! the target must be a non-external pair in `[delegation].remote_allow`,
//! within `max_preset`, below full access, and no broader than the source's
//! stamped ceiling in sandbox, network or Git writes. The Owner's own launch
//! keeps its consent-only admission. Every plan carries the target's review
//! under the configuration it was planned with, for the writer to recheck.
#![cfg(any(target_os = "linux", windows))]
use se_config::config_policy::{
    ConfigFile, DelegationAllowEntry, Preset, Profile as ConfigProfile, Provider as ConfigProvider,
};
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    remote::{authorize_launch, launch_review, plan_launch},
};
use se_store::{
    remote::{GRANT_INACTIVITY_US, GrantRecord, GrantState, LaunchBasis, LaunchPermission},
    *,
};
use se_types::{
    Generation, IdempotencyKey, RemoteDeviceId, RemoteGrantId, RemotePrincipalId, SessionId,
    remote::{
        CredentialDigest, LaunchAccess, LaunchPreset, LaunchReview, LaunchSandbox,
        RemoteAttribution, RemoteHostId, RemoteLaunch, RemoteScope, RemoteSourceSession,
        RemoteSubject, RemoteTarget, RemoteVerb,
    },
};
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
use fixture::*;

type Boxed<T> = Result<T, Box<dyn std::error::Error>>;

struct Destination {
    f: Fixture,
    _direct: SqliteDirect,
    _lease: std::sync::Arc<Lease>,
    grant: GrantRecord,
    target: RemoteTarget,
    now: i64,
    /// What the Owner was shown and allowed.
    reviewed: LaunchReview,
}

fn now_us() -> Boxed<i64> {
    Ok(i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros(),
    )?)
}

fn kernel(now: i64) -> Boxed<Kernel> {
    Ok(Kernel::new(CallFacts {
        event: event()?,
        message: message()?,
        agent: agent()?,
        profile_event: event()?,
        notification_event: event()?,
        notification_message: message()?,
        occurred_at_us: now,
        door: Door::Host,
    })?)
}

/// Remote delegation admits every preset for Claude, and workspace profiles
/// with network access or Git writes, so each refusal below comes from the
/// rule under test rather than a missing allowlist entry.
fn remote_config() -> ConfigFile {
    let mut config = ConfigFile::default();
    for preset in [Preset::Locked, Preset::Full] {
        config
            .profiles
            .insert(preset.name().into(), ConfigProfile::for_preset(preset));
    }
    let workspace = ConfigProfile::for_preset(Preset::Default);
    for (name, network, git_write) in [("online", true, false), ("git", false, true)] {
        let profile = ConfigProfile {
            network,
            git_write,
            ..workspace.clone()
        };
        config.profiles.insert(name.into(), profile);
    }
    config.profiles.insert(
        "full_workspace".into(),
        ConfigProfile {
            preset: Some(Preset::Full),
            ..workspace.clone()
        },
    );
    config.delegation.remote_allow = [
        "locked",
        "default",
        "full",
        "online",
        "git",
        "full_workspace",
    ]
    .into_iter()
    .map(|profile| DelegationAllowEntry {
        provider: ConfigProvider::Claude,
        harness: None,
        profile: profile.into(),
    })
    .collect();
    config
}

fn rooted() -> Boxed<(Fixture, SqliteDirect, std::sync::Arc<Lease>)> {
    let f = Fixture::new()?;
    let (mut direct, lease) = f.direct()?;
    let path = se_types::NativePath::from_local(f.home.join("workspace"))?;
    let mut rooted = f.batch(
        f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
        Some(request("destination-root")?),
        vec![EventBody::ProjectUpdated {
            project: f.project.clone(),
            name: "Project".into(),
            roots: vec![Root {
                canonical_key: serde_json::to_vec(&path)?,
                path,
            }],
            expected: revision(1)?,
        }],
    )?;
    rooted.events[0].header.door = Door::Import;
    direct.append(rooted, &*lease)?;
    Ok((f, direct, lease))
}

impl Destination {
    /// A saved target whose profile the Owner reviewed, then allowed.
    fn new(named_profile: &str, permission: PermissionProfile, external: bool) -> Boxed<Self> {
        let (f, mut direct, lease) = rooted()?;
        let now = now_us()?;
        let target = RemoteTarget {
            project: f.project.clone(),
            agent: f.b.clone(),
        };
        let profile = Profile {
            provider: Provider::Claude,
            named_profile: named_profile.into(),
            permission,
            provider_settings: Default::default(),
            harness: None,
            model: None,
            effort: None,
            external,
        };
        let first = Revision {
            value: std::num::NonZeroU64::MIN,
        };
        let reviewed = launch_review(&remote_config(), first, &profile)?;
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request("destination-profile")?),
                vec![EventBody::ProfileSaved {
                    agent: f.b.clone(),
                    profile,
                    expected: Expected::Absent,
                }],
            )?,
            &*lease,
        )?;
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
        direct.append(
            f.batch(
                f.admission(Scope::Registry, Actor::Human(f.owner.clone())),
                Some(request("destination-consent")?),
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
                                reviewed: Some(reviewed.clone()),
                            },
                        },
                    },
                ],
            )?,
            &*lease,
        )?;
        Ok(Self {
            f,
            _direct: direct,
            _lease: lease,
            grant,
            target,
            now,
            reviewed,
        })
    }

    /// The source attribution; `agent` marks a launch an agent there started.
    fn attribution(&self, agent: bool) -> Boxed<RemoteAttribution> {
        let RemoteSubject::Machine { host } = self.grant.subject;
        Ok(RemoteAttribution {
            host: self.grant.host,
            store: self.grant.store.clone(),
            principal: self.grant.principal.clone(),
            grant: self.grant.grant.clone(),
            device: self.grant.device.clone(),
            authority_revision: 1,
            source: agent
                .then(|| -> Boxed<RemoteSourceSession> {
                    Ok(RemoteSourceSession {
                        host,
                        project: self.f.project.clone(),
                        agent: self.f.a.clone(),
                        session: SessionId::from_parts(1_700_000_000_000, [47; 10])?,
                        generation: Generation::new(1)?,
                        parent: None,
                    })
                })
                .transpose()?,
        })
    }

    /// The basis the writer will recheck, once planning admits the launch.
    fn plan(
        &self,
        config: &ConfigFile,
        agent: bool,
        ceiling: Option<LaunchAccess>,
    ) -> Boxed<se_types::Result<Option<LaunchBasis>>> {
        let permission = LaunchPermission {
            grant: self.grant.grant.clone(),
            target: self.target.clone(),
            allowed: true,
            revision: Revision {
                value: std::num::NonZeroU64::MIN,
            },
            reviewed: Some(self.reviewed.clone()),
        };
        let admitted = authorize_launch(self.grant.clone(), &self.target, permission, self.now)?;
        let admission = self.f.admission(
            Scope::Project(self.f.project.clone()),
            Actor::Remote(self.grant.principal.clone()),
        );
        let reader = present(SqliteFactory::open_reader(&self.f.options)?)?;
        let mut read = reader
            .read_phase()?
            .into_remote_launch_snapshot(admission.clone())?;
        let input = RemoteLaunch {
            target: self.target.clone(),
            resume: None,
            idempotency_key: IdempotencyKey::new(format!("destination-{}", serial()))?,
            ceiling,
        };
        let planned = plan_launch(
            admitted,
            input,
            self.attribution(agent)?,
            &kernel(self.now)?,
            config,
            &mut Cx {
                read: &mut read,
                admission: &admission,
            },
        );
        read.close()?;
        Ok(planned.map(|plan| plan.remote_basis))
    }
}

/// The refusal names the rule that refused it.
fn refused<T>(planned: se_types::Result<T>, why: &str, names: &str) -> Check {
    let error = planned.err().ok_or(format!("admitted {why}"))?;
    let message = error.body.message();
    assert!(
        message.contains(names),
        "{why}: refusal does not name {names:?}: {message}"
    );
    Ok(())
}

const fn ceiling(
    sandbox: LaunchSandbox,
    preset: LaunchPreset,
    network: bool,
    git_write: bool,
) -> Option<LaunchAccess> {
    Some(LaunchAccess {
        sandbox,
        preset,
        network,
        git_write,
    })
}

const WIDE: Option<LaunchAccess> = ceiling(
    LaunchSandbox::WorkspaceWrite,
    LaunchPreset::Full,
    true,
    true,
);

#[test]
fn an_agent_cannot_launch_a_saved_pair_outside_remote_allow() -> Check {
    let d = Destination::new("default", PermissionProfile::WorkspaceWrite, false)?;
    let mut config = remote_config();
    d.plan(&config, true, WIDE)??;
    config.delegation.remote_allow.clear();
    config.delegation.allow = remote_config().delegation.remote_allow;
    refused(
        d.plan(&config, true, WIDE)?,
        "a pair outside remote_allow",
        "remote_allow",
    )?;
    // The Owner's consent alone admits the Owner's own launch.
    d.plan(&config, false, None)??;
    Ok(())
}

#[test]
fn an_agent_cannot_launch_full_access_or_beyond_its_ceiling_or_max_preset() -> Check {
    let full = Destination::new("full", PermissionProfile::NamedFullBypass, false)?;
    let mut config = remote_config();
    refused(
        full.plan(&config, true, WIDE)?,
        "a full-access saved agent",
        "full access",
    )?;
    full.plan(&config, false, None)??;

    let write = Destination::new("default", PermissionProfile::WorkspaceWrite, false)?;
    refused(
        write.plan(
            &config,
            true,
            ceiling(LaunchSandbox::ReadOnly, LaunchPreset::Locked, true, true),
        )?,
        "a target broader than the calling agent",
        "broader than the calling agent",
    )?;
    refused(
        write.plan(&config, true, None)?,
        "an unstamped agent launch",
        "ceiling",
    )?;
    config.delegation.max_preset = Some(Preset::Locked);
    refused(
        write.plan(&config, true, WIDE)?,
        "a target above max_preset",
        "max_preset",
    )?;

    let locked = Destination::new("locked", PermissionProfile::ReadOnly, false)?;
    let offline = ceiling(LaunchSandbox::ReadOnly, LaunchPreset::Locked, false, false);
    locked.plan(&config, true, offline)??;
    Ok(())
}

/// Protects: a Default workspace-write parent cannot launch a destination
/// workspace-write agent whose effective preset is Full (bypass disabled).
#[test]
fn a_default_agent_cannot_launch_a_full_preset_workspace_target() -> Check {
    let config = remote_config();
    let full_ws = Destination::new("full_workspace", PermissionProfile::WorkspaceWrite, false)?;
    let default_parent = ceiling(
        LaunchSandbox::WorkspaceWrite,
        LaunchPreset::Default,
        true,
        true,
    );
    refused(
        full_ws.plan(&config, true, default_parent)?,
        "a Default parent launching a Full-preset workspace target",
        "broader than the calling agent",
    )?;
    let full_parent = ceiling(
        LaunchSandbox::WorkspaceWrite,
        LaunchPreset::Full,
        false,
        false,
    );
    let basis = full_ws
        .plan(&config, true, full_parent)??
        .ok_or("a planned agent launch carries no basis")?;
    assert_eq!(basis.review.access.preset, LaunchPreset::Full);
    assert_eq!(
        basis.child.ok_or("missing child limits")?.ceiling.preset,
        LaunchPreset::Full
    );
    Ok(())
}

/// Protects: an offline agent, or one without Git writes, cannot start a
/// destination agent whose profile grants either, as local delegation refuses.
#[test]
fn an_agent_cannot_launch_network_or_git_writes_beyond_its_ceiling() -> Check {
    let config = remote_config();
    let online = Destination::new("online", PermissionProfile::WorkspaceWrite, false)?;
    let git = Destination::new("git", PermissionProfile::WorkspaceWrite, false)?;
    let offline = ceiling(
        LaunchSandbox::WorkspaceWrite,
        LaunchPreset::Default,
        false,
        true,
    );
    let no_git = ceiling(
        LaunchSandbox::WorkspaceWrite,
        LaunchPreset::Default,
        true,
        false,
    );
    for (target, limit, why) in [
        (
            &online,
            offline,
            "an offline agent launching network access",
        ),
        (&git, no_git, "an agent without Git writes launching them"),
    ] {
        refused(
            target.plan(&config, true, limit)?,
            why,
            "network access or Git writes",
        )?;
        target.plan(&config, true, WIDE)??;
    }
    // The planned limits are the ones the writer rechecks.
    let basis = online
        .plan(&config, true, WIDE)??
        .ok_or("a planned agent launch carries no basis")?;
    let child = basis.child.ok_or("an agent launch carries no limits")?;
    assert_eq!(child.ceiling, WIDE.ok_or("wide ceiling")?);
    assert!(basis.review.access.network);
    Ok(())
}

/// Protects: the plan reviews the target under the configuration it was
/// planned with, so the writer can refuse consent given before a change.
#[test]
fn a_plan_reviews_the_target_under_its_current_configuration() -> Check {
    let d = Destination::new("default", PermissionProfile::WorkspaceWrite, false)?;
    let config = remote_config();
    let basis = d
        .plan(&config, false, None)??
        .ok_or("a planned Owner launch carries no basis")?;
    assert_eq!(basis.review, d.reviewed);
    assert!(basis.child.is_none(), "the Owner's launch has no ceiling");
    let mut drifted = remote_config();
    let networked = ConfigProfile {
        network: true,
        ..ConfigProfile::for_preset(Preset::Default)
    };
    drifted.profiles.insert("default".into(), networked);
    let basis = d
        .plan(&drifted, false, None)??
        .ok_or("a planned Owner launch carries no basis")?;
    assert_ne!(
        basis.review, d.reviewed,
        "consent covers a changed configuration"
    );
    assert!(basis.review.access.network);
    Ok(())
}

#[test]
fn an_agent_cannot_launch_an_external_saved_agent() -> Check {
    let d = Destination::new("default", PermissionProfile::WorkspaceWrite, true)?;
    let config = remote_config();
    refused(
        d.plan(&config, true, WIDE)?,
        "an external saved agent",
        "non-external",
    )?;
    Ok(())
}
