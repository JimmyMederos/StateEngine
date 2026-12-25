//! Which recorded seats receive the Owner's private project instructions: a
//! seat a remote peer started never does, however many local agents launched
//! one another in between, and no amount of Chief of Staff history hides a
//! repository project's own file.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "../../se-store/tests/support/store_fixture.rs"]
mod fixture;
#[path = "../../se-store/tests/support/host_fixture.rs"]
mod native_host;

use fixture::*;
use native_host::*;
use se_config::config_policy::{ConfigFile, ProjectConfig};
use se_host::project_instructions::on_pin;
use se_store::{remote::*, *};
use se_types::{LifecycleId, SessionId, Sha256, remote::*};

type Case<T> = Result<T, Box<dyn std::error::Error>>;

fn session(number: u8) -> Case<SessionId> {
    Ok(SessionId::from_parts(
        1_700_000_000_000 + u64::from(number),
        [number; 10],
    )?)
}

fn prepared(
    agent: &se_types::AgentId,
    session: &SessionId,
    surface: SessionSurface,
) -> EventBody<InputText> {
    EventBody::SessionPrepared {
        session: session.clone(),
        agent: agent.clone(),
        provider: Provider::Claude,
        harness: se_store::SessionHarness::Recorded(None),
        surface: Some(surface),
        native_ref: fresh_reference(Provider::Claude, session),
        consent: Consent::Capture,
        generation: 1,
        expected: Expected::Absent,
    }
}

struct Store {
    f: Fixture,
    writer: SqliteWriter,
    configuration: ConfigFile,
}

impl Store {
    fn new() -> Case<Self> {
        let f = Fixture::new()?;
        let (host, lease) = host(&f)?;
        let writer = host.start_writer(options(8)?, lease)?;
        let file = f.home.join("owner.md");
        std::fs::write(&file, "Private Owner rules.")?;
        let mut configuration = ConfigFile::default();
        configuration.projects.insert(
            f.project.to_string(),
            ProjectConfig {
                instructions_file: Some(file.display().to_string()),
            },
        );
        configuration.validate()?;
        Ok(Self {
            f,
            writer,
            configuration,
        })
    }

    fn submit(&self, admission: Admission, name: &str, bodies: Vec<EventBody<InputText>>) -> Check {
        let mut batch = self
            .f
            .batch(admission.clone(), Some(request(name)?), bodies)?;
        for event in &mut batch.events {
            event.header.session = admission.session.clone();
            event.header.door = Door::Host;
        }
        wait(self.writer.client().submit(batch)?)??;
        Ok(())
    }

    /// The Owner, or one agent's recorded session, writing in the project.
    fn writer_for(&self, by: Option<(&se_types::AgentId, &SessionId)>) -> Admission {
        let mut admission = self.f.owner_project();
        if let Some((agent, session)) = by {
            admission.actor = Actor::Agent(agent.clone());
            admission.session = Some(session.clone());
        }
        admission
    }

    /// Only the active captain may launch another saved agent.
    fn captain(&self, agent: &se_types::AgentId, expected: Expected) -> Check {
        let change = EventBody::ProjectCaptainChanged {
            project: self.f.project.clone(),
            captain: Some(Actor::Agent(agent.clone())),
            expected,
        };
        let key = format!("captain-{}", serial());
        self.submit(self.f.owner_project(), &key, vec![change])
    }

    /// Record a managed launch of `agent` as `session`, made by `by`.
    fn launched(
        &self,
        agent: &se_types::AgentId,
        session: &SessionId,
        by: Option<(&se_types::AgentId, &SessionId)>,
    ) -> Check {
        let event = prepared(agent, session, SessionSurface::Headless);
        self.submit(
            self.writer_for(by),
            &format!("launch-{session}"),
            vec![event],
        )
    }

    /// A paired remote machine's active grant.
    fn grant(&self) -> Case<GrantRecord> {
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_micros(),
        )?;
        let one = Revision {
            value: std::num::NonZeroU64::MIN,
        };
        Ok(GrantRecord {
            grant: se_types::RemoteGrantId::from_parts(1, [1; 10])?,
            principal: se_types::RemotePrincipalId::from_parts(1, [2; 10])?,
            device: se_types::RemoteDeviceId::from_parts(1, [3; 10])?,
            credential_sha256: CredentialDigest([1; 32]),
            host: RemoteHostId(Sha256::from_bytes([2; 32])),
            store: self.f.store.clone(),
            subject: RemoteSubject::Machine {
                host: RemoteHostId(Sha256::from_bytes([3; 32])),
            },
            scope: RemoteScope {
                targets: vec![],
                verbs: vec![RemoteVerb::List],
            },
            issued_at_us: now,
            last_use_at_us: now,
            expires_at_us: now + GRANT_INACTIVITY_US,
            state: GrantState::Active,
            authority_revision: one,
            lease_revision: one,
        })
    }

    /// Save the profile a remote launch of `agent` names.
    fn save_profile(&self, agent: &se_types::AgentId) -> Check {
        let profile = Profile {
            provider: Provider::Claude,
            named_profile: "default".into(),
            permission: PermissionProfile::ReadOnly,
            provider_settings: Default::default(),
            harness: None,
            model: None,
            effort: None,
            external: false,
        };
        self.submit(
            self.f.owner_project(),
            "profile",
            vec![EventBody::ProfileSaved {
                agent: agent.clone(),
                profile,
                expected: Expected::Absent,
            }],
        )
    }

    /// Record a launch of `agent` as `session` for a paired remote machine.
    fn launched_remotely(&self, agent: &se_types::AgentId, session: &SessionId) -> Check {
        let registry = || {
            self.f
                .admission(Scope::Registry, Actor::Human(self.f.owner.clone()))
        };
        let grant = self.grant()?;
        let revision_one = grant.lease_revision;
        let caller = RemoteAttribution {
            host: grant.host,
            store: grant.store.clone(),
            principal: grant.principal.clone(),
            grant: grant.grant.clone(),
            device: grant.device.clone(),
            authority_revision: 1,
            source: None,
        };
        let target = RemoteTarget {
            project: self.f.project.clone(),
            agent: agent.clone(),
        };
        let connect = SecurityTransition::Connect {
            grant: Box::new(grant),
        };
        self.save_profile(agent)?;
        let reader = present(SqliteFactory::open_reader(&self.f.options)?)?;
        let (revision, profile) = reader.read_phase()?.remote_launch_profile(&target)?;
        let review = se_core::remote::launch_review(&self.configuration, revision, &profile)?;
        let allow = SecurityTransition::LaunchPermission {
            change: LaunchPermissionChange {
                grant: caller.grant.clone(),
                target: target.clone(),
                allowed: true,
                expected: None,
                reviewed: Some(review.clone()),
            },
        };
        let security = |transition| vec![EventBody::RemoteSecurity { transition }];
        for (name, transition) in [("connect", connect), ("allow", allow)] {
            let mut batch = self
                .f
                .batch(registry(), Some(request(name)?), security(transition))?;
            for event in &mut batch.events {
                event.header.door = Door::Cli;
            }
            wait(self.writer.client().submit(batch)?)??;
        }
        let lifecycle = LifecycleId::from_parts(1, [9; 10])?;
        let identity = ProcessIdentityRecord {
            record: lifecycle.clone(),
            principal: Actor::Agent(agent.clone()),
            session: Some(session.clone()),
            root_identity: RootIdentityState::NoChildCreated,
            instance: RecordedIdentity::Absent {
                reason: "reserved fixture".into(),
            },
            custody: NativeCustody {
                format_version: 1,
                record: vec![1],
            },
            containment: ContainmentFact::NotLaunched,
        };
        let record = LaunchAttribution {
            target,
            expected_profile: revision_one,
            session: session.clone(),
            lifecycle,
            attribution: caller.clone(),
            details: None,
            delegated_from: None,
            basis: Some(Box::new(se_store::remote::LaunchBasis {
                review,
                child: None,
                worker_review: None,
            })),
        };
        let admission = self.f.admission(
            Scope::Project(self.f.project.clone()),
            Actor::Remote(caller.principal),
        );
        self.submit(
            admission,
            "remote-launch",
            vec![
                prepared(agent, session, SessionSurface::Headless),
                EventBody::ProcessRegistered {
                    initial: ProcessState::Reserved,
                    identity: Box::new(identity),
                },
                EventBody::RemoteLaunchAttributed { record },
            ],
        )
    }

    /// What this seat's MCP `initialize` resolves.
    fn seat(&self, agent: &se_types::AgentId, session: &SessionId) -> Case<Option<String>> {
        let reader = present(SqliteFactory::open_reader(&self.f.options)?)?;
        let owner = Actor::Human(self.f.owner.clone());
        let seat = self.writer_for(Some((agent, session)));
        Ok(
            on_pin(&self.configuration, reader.read_phase()?, &seat, owner)?
                .map_or(Ok(None), |source| source.read())?,
        )
    }

    fn finish(self) -> Check {
        drop(wait_drained(
            self.writer.drain(std::time::Duration::from_secs(5)),
        )??);
        Ok(())
    }
}

const RULES: Option<&str> = Some("Private Owner rules.");

/// Protects: a remote peer's agent cannot read the Owner's private file by
/// launching or delegating to a local agent, at any depth, nor by relaunching
/// that agent, while agents the Owner started keep it across the same steps.
#[test]
fn only_seats_descending_from_the_owner_receive_the_private_file() -> Check {
    let store = Store::new()?;
    let (a, b) = (store.f.a.clone(), store.f.b.clone());
    // The Owner starts b, b starts a, and a relaunches itself.
    let [owned, child, again] = [session(1)?, session(2)?, session(3)?];
    store.launched(&b, &owned, None)?;
    store.captain(&b, Expected::Absent)?;
    store.launched(&a, &child, Some((&b, &owned)))?;
    store.launched(&a, &again, Some((&a, &again)))?;
    for (agent, session) in [(&b, &owned), (&a, &child), (&a, &again)] {
        assert_eq!(store.seat(agent, session)?.as_deref(), RULES, "{session}");
    }
    // A remote peer starts a, a starts b, and b relaunches itself.
    let [remote, child, again, grandchild] = [session(4)?, session(5)?, session(6)?, session(7)?];
    store.launched_remotely(&a, &remote)?;
    store.captain(&a, revision(1)?)?;
    store.launched(&b, &child, Some((&a, &remote)))?;
    store.launched(&b, &again, Some((&b, &again)))?;
    store.captain(&b, revision(2)?)?;
    store.launched(&a, &grandchild, Some((&b, &again)))?;
    for (agent, session) in [(&a, &remote), (&b, &child), (&b, &again), (&a, &grandchild)] {
        assert_eq!(store.seat(agent, session)?, None, "{session}");
    }
    // The Owner starting the same agent again is local.
    let reclaimed = session(8)?;
    store.launched(&b, &reclaimed, None)?;
    assert_eq!(store.seat(&b, &reclaimed)?.as_deref(), RULES);
    store.finish()
}

/// Protects: coordination facts too many to list never break a repository
/// project's launch or MCP `initialize`.
#[test]
fn an_unlistable_coordination_history_never_hides_a_repository_projects_file() -> Check {
    let store = Store::new()?;
    let owned = session(1)?;
    store.launched(&store.f.b, &owned, None)?;
    let database = rusqlite::Connection::open(store.f.options.state_directory.join("state.db"))?;
    database.execute_batch(
        "PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1100)
         INSERT INTO coordination_attachments(project_id,home_id,state,revision,last_seq)
         SELECT CAST(printf('%016d',i) AS BLOB),zeroblob(16),'revoked',1,1 FROM n;",
    )?;
    drop(database);
    let reader = present(SqliteFactory::open_reader(&store.f.options)?)?;
    let mut listed = reader.snapshot(store.f.scoped(Visibility::Owner))?;
    assert!(
        matches!(listed.coordination()?, se_types::Read::Unknown { .. }),
        "the fixture no longer exceeds the attachment listing"
    );
    listed.close()?;
    assert_eq!(store.seat(&store.f.b, &owned)?.as_deref(), RULES);
    store.finish()
}
