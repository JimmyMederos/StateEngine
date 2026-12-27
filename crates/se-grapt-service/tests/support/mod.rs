//! A store in a private folder that holds one Grapt agent and its open session.
use se_core::ops::hook::CaptureFacts;
use se_proc::{NativeStateFiles, StateFileError};
use se_store::*;
use se_types::{AgentId, EventId, HumanId, IdempotencyKey, ProjectId, Read, SessionId};
use sha2::{Digest, Sha256};
use std::{
    fs,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

pub type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub const CONVERSATION: &str = "ses_1";
pub const INCARNATION: &[u8] = b"first";
const BORN: u64 = 1_700_000_000_000;
static NEXT: AtomicU64 = AtomicU64::new(1);

fn serial() -> (u64, [u8; 10]) {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    (BORN + n, [n as u8; 10])
}
fn event() -> se_types::Result<EventId> {
    let (at, seed) = serial();
    EventId::from_parts(at, seed)
}
fn record() -> StoreResult<RecordId> {
    let (at, seed) = serial();
    RecordId::from_parts(at, seed)
}
pub fn facts() -> se_types::Result<CaptureFacts> {
    Ok(CaptureFacts {
        turn: record().map_err(|e| se_core::store_error::store_error(&e))?,
        turn_event: event()?,
        progress_event: event()?,
        occurred_at_us: 1_700_000_000_000_000,
    })
}

struct Files(NativeStateFiles);
fn refused(error: StateFileError) -> Box<StoreError> {
    Box::new(StoreError {
        code: StoreErrorCode::Unreadable,
        cause: error.to_string(),
        detail: StoreDetail::None,
        remedy: se_types::Remedy {
            text: "Inspect the native filesystem refusal".into(),
            command: None,
        },
        retry: se_types::Retry::Never,
    })
}
fn read<T>(found: Option<T>, path: &Path) -> Read<T> {
    match found {
        Some(value) => Read::Present { value },
        None => Read::Absent {
            checked: path.display().to_string(),
        },
    }
}
impl StateFiles for Files {
    fn inspect_metadata(&self, path: &Path) -> StoreResult<Read<fs::Metadata>> {
        let found = self.0.inspect_metadata(path).map_err(refused)?;
        Ok(read(found, path))
    }
    fn readback(&self, path: &Path) -> StoreResult<Read<fs::File>> {
        Ok(read(self.0.readback(path).map_err(refused)?, path))
    }
    fn create_staging(&self, directory: &Path) -> StoreResult<ProtectedStaging> {
        let staged = self.0.create_staging(directory).map_err(refused)?;
        Ok(ProtectedStaging {
            path: staged.path,
            file: staged.file,
        })
    }
    fn retire_empty_staging(&self, staged: ProtectedStaging) -> StoreResult<fs::File> {
        let staged = se_proc::ProtectedStateStaging {
            path: staged.path,
            file: staged.file,
        };
        self.0.retire_empty_staging(staged).map_err(refused)
    }
    fn publish_no_replace(&self, stage: &Path, target: &Path) -> StoreResult<()> {
        self.0.publish_no_replace(stage, target).map_err(refused)
    }
}

pub struct Lease {
    files: Files,
    identity: LeaseIdentity,
}
impl RuntimeLease for Lease {
    fn identity(&self) -> StoreResult<LeaseIdentity> {
        Ok(self.identity.clone())
    }
    fn files(&self) -> &dyn StateFiles {
        &self.files
    }
}

pub struct Fixture {
    root: PathBuf,
    pub options: StoreOptions,
    pub store: StoreId,
    pub owner: HumanId,
    pub agent: AgentId,
    pub session: SessionId,
    pub source: RecordId,
    project: ProjectId,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.root) {
            eprintln!("cannot remove the test's own folder: {error}");
        }
    }
}
impl Fixture {
    pub fn new() -> Check<Self> {
        se_proc::initialize_file_creation_owner()?;
        let mut nonce = [0; 8];
        se_proc::fill_entropy(&mut nonce)?;
        let parent = fs::canonicalize(std::env::temp_dir())?;
        let root = parent.join(format!("se-grapt-{}", se_types::hex_lower(&nonce)));
        drop(NativeStateFiles::create(&root)?);
        let ((at, seed), source) = (serial(), record()?);
        // The store refuses an agent whose bytes are a human's.
        let (agent_at, agent_seed) = serial();
        Ok(Self {
            options: StoreOptions {
                state_directory: root.clone(),
                busy_timeout: Duration::from_secs(2),
            },
            root,
            store: StoreId::from_parts(at, seed)?,
            owner: HumanId::from_parts(at, seed)?,
            agent: AgentId::from_parts(agent_at, agent_seed)?,
            session: SessionId::from_parts(at, seed)?,
            project: ProjectId::from_parts(at, seed)?,
            source,
        })
    }
    pub fn lease(&self, mode: LeaseMode, store: Option<StoreId>) -> Check<Lease> {
        Ok(Lease {
            files: Files(NativeStateFiles::open(&self.root)?),
            identity: LeaseIdentity {
                store,
                generation: 1,
                mode,
            },
        })
    }
    /// What `actor` may read of the project.
    pub fn scope(&self, actor: Actor) -> ReadScope {
        let visibility = match &actor {
            Actor::Agent(agent) => Visibility::SelfOnly(agent.clone()),
            _ => Visibility::Owner,
        };
        ReadScope {
            admission: Admission {
                scope: Scope::Project(self.project.clone()),
                actor,
                session: None,
                generation: 1,
            },
            visibility,
        }
    }
    /// A new store, with the owner, the project, the agent and its session.
    pub fn direct(&self) -> Check<(SqliteDirect, Lease)> {
        let mut lease = self.lease(LeaseMode::DirectClient, None)?;
        let mut direct = SqliteFactory::create_direct(&self.options, &lease, self.store.clone())?;
        lease.identity.store = Some(self.store.clone());
        let owner = Actor::Human(self.owner.clone());
        let project = Scope::Project(self.project.clone());
        for (key, scope, bodies) in [
            (
                "owner",
                Scope::Registry,
                vec![self.principal(owner, PrincipalKind::Human)],
            ),
            ("project", project.clone(), vec![self.registered()]),
            ("agent", project.clone(), self.launched()),
        ] {
            direct.append(self.batch(key, scope, bodies)?, &lease)?;
        }
        Ok((direct, lease))
    }
    fn principal(&self, principal: Actor, kind: PrincipalKind) -> EventBody<InputText> {
        EventBody::PrincipalRegistered {
            name: format!("{kind:?}"),
            principal,
            kind,
            owner: self.owner.clone(),
            created_by: None,
            role: "builder".into(),
            ephemeral: None,
            expected: Expected::Absent,
        }
    }
    fn registered(&self) -> EventBody<InputText> {
        EventBody::ProjectRegistered {
            project: self.project.clone(),
            name: "Project".into(),
            roots: vec![],
            owner: self.owner.clone(),
            history_from: None,
            expected: Expected::Absent,
        }
    }
    fn launched(&self) -> Vec<EventBody<InputText>> {
        let (agent, session) = (self.agent.clone(), self.session.clone());
        vec![
            self.principal(Actor::Agent(agent.clone()), PrincipalKind::Agent),
            EventBody::ProfileSaved {
                agent: agent.clone(),
                profile: Profile {
                    provider: Provider::Grapt,
                    named_profile: "default".into(),
                    permission: PermissionProfile::WorkspaceWrite,
                    provider_settings: Default::default(),
                    harness: None,
                    model: None,
                    effort: None,
                    external: false,
                },
                expected: Expected::Absent,
            },
            EventBody::SessionPrepared {
                session: session.clone(),
                agent,
                provider: Provider::Grapt,
                harness: SessionHarness::Recorded(None),
                surface: None,
                native_ref: CONVERSATION.into(),
                consent: Consent::Capture,
                generation: 1,
                expected: Expected::Absent,
            },
            EventBody::SessionActivated {
                session: session.clone(),
                expected: Expected::Revision(Revision {
                    value: NonZeroU64::MIN,
                }),
                incumbent: None,
                process: None,
                containment: ContainmentFact::NotLaunched,
                witnesses: vec![],
            },
            EventBody::CaptureSource {
                source: self.source,
                session,
                consent: Consent::Capture,
                native_ref: CONVERSATION.into(),
                incarnation: INCARNATION.into(),
                expected: Expected::Absent,
            },
        ]
    }
    fn batch(
        &self,
        key: &str,
        scope: Scope,
        bodies: Vec<EventBody<InputText>>,
    ) -> Check<AtomicBatch> {
        let actor = Actor::Human(self.owner.clone());
        let mut events = Vec::new();
        for body in bodies {
            let header = EventHeader {
                event: event()?,
                scope: scope.clone(),
                actor: actor.clone(),
                session: None,
                origin: self.store.clone(),
                door: Door::Cli,
                occurred_at_us: 1_700_000_000_000_000,
                cause: None,
                supersedes: None,
            };
            events.push(NewEvent { header, body });
        }
        Ok(AtomicBatch {
            expected_incarnation: 1,
            admission: Admission {
                scope,
                actor,
                session: None,
                generation: 1,
            },
            request: Some(RequestIdentity {
                key: IdempotencyKey::new(key)?,
                intent: IntentDigest {
                    operation: "test.grapt-resume",
                    codec_version: 1,
                    sha256: Sha256::digest(key).into(),
                },
            }),
            events,
            import_checkpoint: None,
            delegated: None,
        })
    }
}
