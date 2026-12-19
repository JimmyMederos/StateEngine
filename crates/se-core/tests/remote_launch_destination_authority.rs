//! Destination planning of an agent-initiated `remote.launch` of a saved agent:
//! the target must be a non-external pair in `[delegation].remote_allow`,
//! within `max_preset`, below full access, and no broader than the source's
//! stamped ceiling. The Owner's own launch keeps its consent-only admission.
#![cfg(any(target_os = "linux", windows))]
use se_config::config_policy::{
    ConfigFile, DelegationAllowEntry, Preset, Profile as ConfigProfile, Provider as ConfigProvider,
};
use se_core::{
    commit::Cx,
    dispatch::{CallFacts, Kernel},
    remote::{authorize_launch, plan_launch},
};
use se_store::{
    remote::{GRANT_INACTIVITY_US, GrantRecord, GrantState, LaunchPermission},
    *,
};
use se_types::{
    Generation, IdempotencyKey, RemoteDeviceId, RemoteGrantId, RemotePrincipalId, SessionId,
    remote::{
        CredentialDigest, LaunchCeiling, RemoteAttribution, RemoteHostId, RemoteLaunch,
        RemoteScope, RemoteSourceSession, RemoteSubject, RemoteTarget, RemoteVerb,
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

/// Remote delegation admits every preset for Claude, so each refusal below
/// comes from the rule under test rather than a missing allowlist entry.
fn remote_config() -> ConfigFile {
    let mut config = ConfigFile::default();
    for preset in [Preset::Locked, Preset::Full] {
        config
            .profiles
            .insert(preset.name().into(), ConfigProfile::for_preset(preset));
    }
    config.delegation.remote_allow = ["locked", "default", "full"]
        .into_iter()
        .map(|profile| DelegationAllowEntry {
            provider: ConfigProvider::Claude,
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
        direct.append(
            f.batch(
                f.owner_project(),
                Some(request("destination-profile")?),
                vec![EventBody::ProfileSaved {
                    agent: f.b.clone(),
                    profile: Profile {
                        provider: Provider::Claude,
                        named_profile: named_profile.into(),
                        permission,
                        provider_settings: Default::default(),
                        harness: None,
                        model: None,
                        effort: None,
                        external,
                    },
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

    fn plan(
        &self,
        config: &ConfigFile,
        agent: bool,
        ceiling: Option<LaunchCeiling>,
    ) -> Boxed<se_types::Result<()>> {
        let permission = LaunchPermission {
            grant: self.grant.grant.clone(),
            target: self.target.clone(),
            allowed: true,
            revision: Revision {
                value: std::num::NonZeroU64::MIN,
            },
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
        Ok(planned.map(drop))
    }
}

/// The refusal names the rule that refused it.
fn refused(planned: se_types::Result<()>, why: &str, names: &str) -> Check {
    let error = planned.err().ok_or(format!("admitted {why}"))?;
    let message = error.body.message();
    assert!(
        message.contains(names),
        "{why}: refusal does not name {names:?}: {message}"
    );
    Ok(())
}

const WIDE: Option<LaunchCeiling> = Some(LaunchCeiling::WorkspaceWrite);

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
        write.plan(&config, true, Some(LaunchCeiling::ReadOnly))?,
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
    locked.plan(&config, true, Some(LaunchCeiling::ReadOnly))??;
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
