//! Private standalone/embedded entry preparation. Installed CLI creates the
//! runtime only after initialization; embedded callers supply their own Handle.
use super::*;
use crate::client::lease::Deadline;
use crate::state_files::{FilePolicy, Files};
use se_core::store_error::store_error;
use se_store::{HostStore, RuntimeLease, StateFiles, WriterOwner};
use se_types::{Generation, HostEpoch, Read, Result, SeError};
use std::{fs::File, num::NonZeroU32, path::PathBuf, sync::Arc, time::Duration};
use tokio::runtime::Handle;

/// The launched host's store wait. The background checkpoint's TRUNCATE holds
/// the WAL write lock across its whole copy-and-fsync of up to 64 MiB; at 250
/// ms an ordinary write refused under runner load ("store-busy after 0 ms",
/// issue #196). One second rides out that hold, stays within the store's 5000
/// ms bound and the stop protocol's deadline. A caller that wants the typed
/// StoreBusy refusal must keep its own deadline strictly above this wait:
/// with equal clocks the caller deadline can win under load and report
/// commit-outcome-unknown for a write that never ran.
pub const HOST_STORE_BUSY_TIMEOUT: Duration = Duration::from_millis(1000);

/// Receipt of the required startup-only native initialization. Construct this
/// before configuration/store access or worker creation in the process entry.
pub struct HostProcessInitialization {
    _native: se_proc::FileOwnerInitialization,
}
pub fn initialize_host_process() -> Result<HostProcessInitialization> {
    se_proc::initialize_file_creation_owner()
        .map(|_native| HostProcessInitialization { _native })
        .map_err(|error| {
            se_core::scope::unreadable("host file-owner initialization", &error.to_string())
                .with_cause(error)
        })
}
pub struct HostStart {
    pub state_directory: PathBuf,
    /// Allocated from the caller's native current-process observation, never IPC.
    pub epoch: HostEpoch,
    pub kind: crate::HostKind,
    pub writer: se_store::WriterOptions,
    pub limits: crate::HostLimits,
    /// Whether this start may upgrade an older store.
    pub migration: se_store::MigrationPolicy,
}
/// Exclusive OS lock retained by every writer reference. There is no destructor
/// that removes lock files, unlinks another endpoint, or changes file protection.
pub struct HostLease {
    pub(crate) files: Files,
    identity: se_store::LeaseIdentity,
    _lock: Arc<File>,
    pub(super) home: super::live::HomeWatch,
}
impl HostLease {
    pub(crate) fn store_id(&self) -> Option<String> {
        self.identity
            .store
            .as_ref()
            .map(|id| id.as_str().to_owned())
    }
}
impl RuntimeLease for HostLease {
    fn identity(&self) -> se_store::StoreResult<se_store::LeaseIdentity> {
        Ok(self.identity.clone())
    }
    fn checkpoint_allowed(&self) -> std::io::Result<bool> {
        self.check_home().map(|lost| !lost)
    }
    fn files(&self) -> &dyn StateFiles {
        &self.files
    }
}
pub struct HostedRuntime {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(super) atlas_owner: Option<Arc<super::atlas_owner::Service>>,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub(super) memory_reclaim: Option<super::memory::MemoryReclaim>,
    #[cfg(unix)]
    pub(crate) socket_paths: se_proc::native_ipc::UnixSocketPaths,
    pub(crate) execution: ExecutionContext,
    pub(crate) sources: TranscriptBindings,
    pub(crate) admission_reads: se_store::ReadPhasePool,
    pub(crate) configuration: Option<se_config::config_policy::ConfigFile>,
    pub(crate) configuration_file: Option<PathBuf>,
    pub(crate) prepared_requests: Arc<std::sync::OnceLock<crate::PreparedRequestProofs>>,
    pub(super) lifecycle: super::drain::Lifecycle,
    pub(crate) shutdown_deadline: Option<Deadline>,
    pub(crate) lease: Arc<HostLease>,
    pub(crate) epoch: HostEpoch,
    /// Worker handles carried by errors must survive an earlier serve failure.
    pub(super) watcher_failures: Vec<SeError>,
    pub(crate) connection_failures: Option<u64>,
    pub(crate) last_connection_error: Option<se_types::ErrorBody>,
    pub(crate) fenced: Arc<std::sync::atomic::AtomicBool>,
    /// Trusted capture stays open after request admission closes, so the
    /// coordinator's shutdown can make its final capture; storage drain fences it.
    pub(crate) capture_fenced: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) response_bytes: std::num::NonZeroU32,
    pub(crate) limits: crate::HostLimits,
    pub(crate) state_directory: PathBuf,
    pub(crate) owner: se_types::HumanId,
    pub(crate) kind: crate::HostKind,
    pub(crate) image_sha256: se_types::Sha256,
    /// Set once by serve when its loopback HTTP listener is bound.
    pub(crate) http_port: Arc<std::sync::OnceLock<u16>>,
    /// Bound before publication; serve takes it.
    pub(crate) http: Option<crate::HttpListener>,
    /// Native custody the store recorded before this generation took ownership,
    /// handed once to the coordinator's reconciliation.
    pub(crate) retained_custody: Vec<se_store::OwnerGuardProcess>,
    /// An embedder's in-process stop request, consumed by serve.
    pub(crate) local_stop: Option<tokio::sync::watch::Receiver<super::serve::LocalRequest>>,
    /// Started on demand rather than by an explicit `se up`.
    pub(crate) auto_start: bool,
    /// The launch coordinator's activity count, attached before serve.
    pub(crate) activity: Option<tokio::sync::watch::Receiver<u32>>,
}
impl HostedRuntime {
    /// Explicit executable/embedding inputs; the library never reads ambient
    /// XDG_RUNTIME_DIR or TMPDIR. Resolve these before listener publication.
    #[cfg(unix)]
    pub fn configure_unix_socket_paths(
        &mut self,
        paths: se_proc::native_ipc::UnixSocketPaths,
    ) -> Result<()> {
        if self.phase() != crate::HostPhase::Prepared {
            return Err(SeError::invalid(
                "runtime socket paths",
                "explicit paths before listener publication",
            ));
        }
        self.socket_paths = paths;
        Ok(())
    }
    /// File and SQLite work run as one finite startup job before listener
    /// publication. Open never initializes missing state or invents a discovered G.
    pub async fn prepare(
        initialized: HostProcessInitialization,
        options: HostStart,
        runtime: Handle,
        deadline: &crate::client::lease::Deadline,
    ) -> Result<Self> {
        Self::prepare_with_credential_check(initialized, options, runtime, deadline, None).await
    }

    /// Standalone hosts validate the machine credential on the pinned home
    /// under the exclusive lease, before opening the store or claiming ownership.
    pub async fn prepare_with_credential_check(
        _initialized: HostProcessInitialization,
        options: HostStart,
        runtime: Handle,
        deadline: &Deadline,
        check: Option<CredentialCheck>,
    ) -> Result<Self> {
        let blocking = BlockingPool::with_jobs(runtime, options.limits.blocking_jobs)?;
        let work_pool = blocking.clone();
        let work_deadline = deadline.clone();
        blocking
            .run_owned(deadline, move || {
                prepare(options, work_pool, work_deadline, check)
            })
            .await
    }
    pub fn configure(&mut self, configuration: se_config::config_policy::ConfigFile) -> Result<()> {
        if self.phase() != crate::HostPhase::Prepared {
            return Err(SeError::invalid(
                "host configuration",
                "resolved configuration before listener publication",
            ));
        }
        configuration.validate()?;
        self.execution
            .live_config
            .set(configuration.clone(), None)?;
        self.configuration = Some(configuration);
        self.configuration_file = None;
        Ok(())
    }
    /// Attach validated configuration and the exact file selected by the entry
    /// adapter. Embedded callers without a file continue to use `configure`.
    pub fn configure_file(
        &mut self,
        configuration: se_config::config_policy::ConfigFile,
        file: PathBuf,
    ) -> Result<()> {
        if !file.is_absolute() {
            return Err(SeError::invalid(
                "configuration file",
                "an absolute selected path",
            ));
        }
        self.configure(configuration.clone())?;
        self.execution
            .live_config
            .set(configuration, Some(file.clone()))?;
        self.configuration_file = Some(file);
        Ok(())
    }
    pub fn blocking_pool(&self) -> BlockingPool {
        self.execution.blocking.clone()
    }
    pub fn generation(&self) -> Generation {
        self.execution.generation
    }
    pub fn epoch(&self) -> &HostEpoch {
        &self.epoch
    }
    /// The loopback MCP port, once serve has bound it; None before that.
    pub fn http_port(&self) -> Option<u16> {
        self.http_port.get().copied()
    }
}
fn present<T>(read: Read<T>, subject: &str) -> Result<T> {
    match read {
        Read::Present { value } => Ok(value),
        Read::Absent { checked } => Err(se_core::scope::unreadable(
            subject,
            &format!("absent ({checked}); run explicit se init"),
        )),
        Read::Unreadable { reason, .. } => Err(se_core::scope::unreadable(subject, &reason)),
        Read::Unknown { what } => Err(se_core::scope::unreadable(subject, &what)),
    }
}
/// Under the exclusive runtime lock, refuse a store this start may not upgrade.
fn check_schema(
    migration: se_store::MigrationPolicy,
    store: &se_store::StoreOptions,
    lock: &Arc<File>,
) -> Result<()> {
    match migration {
        se_store::MigrationPolicy::Upgrade => Ok(()),
        se_store::MigrationPolicy::Refuse => se_store::SqliteFactory::require_no_migration(
            store,
            se_store::IdleHome::new(lock.clone()),
        )
        .map_err(|e| store_error(&e)),
    }
}

type CredentialCheck = fn(&Files) -> Result<()>;

fn acquire_home(
    check: Option<CredentialCheck>,
    directory: &std::path::Path,
    deadline: &Deadline,
) -> Result<(Files, super::live::HomeWatch, Arc<File>)> {
    let files =
        Files::open_with_policy(directory, FilePolicy::Host).map_err(|e| store_error(&e))?;
    // Capture the key before startup work can race its removal. A home that
    // has never had a readable key still gets a directory watch.
    let home = super::live::HomeWatch::default();
    if matches!(
        files.readback(&directory.join("credential")),
        Ok(Read::Present { .. })
    ) {
        home.record_key();
    }
    let lock_path = directory.join("runtime.lock");
    let lock = present(
        files.readback(&lock_path).map_err(|e| store_error(&e))?,
        "runtime lock",
    )?;
    acquire_runtime_lease(&lock, directory, deadline)?;
    if let Some(check) = check {
        check(&files)?;
        // The earlier probe can miss a key restored while waiting for the lock.
        home.record_key();
    }
    Ok((files, home, Arc::new(lock)))
}

fn prepare(
    options: HostStart,
    blocking: BlockingPool,
    deadline: crate::client::lease::Deadline,
    check: Option<CredentialCheck>,
) -> Result<HostedRuntime> {
    deadline.remaining()?;
    check_limits(&options.limits)?;
    let (files, home, lock) = acquire_home(check, &options.state_directory, &deadline)?;
    let store_options = se_store::StoreOptions {
        state_directory: options.state_directory.clone(),
        busy_timeout: HOST_STORE_BUSY_TIMEOUT,
    };
    // Before any reader below, which may create SQLite's sidecar files.
    check_schema(options.migration, &store_options, &lock)?;
    // The legacy one-core split can run foreground and maintenance together.
    // Every other configuration shares its finite-work budget with these reads.
    let reader_capacity = options
        .limits
        .blocking_jobs
        .max(NonZeroU32::MIN.saturating_add(1));
    let (reader, admission_reads) = present(
        se_store::SqliteFactory::open_reader_with_pool(
            &store_options,
            reader_capacity,
            super::admission_reads::pin,
        )
        .map_err(|e| store_error(&e))?,
        "state store",
    )?;
    let (inventory, old, has_remote_contacts) = preflight(&admission_reads, &files)?;
    let [owner] = inventory.owners.as_slice() else {
        return Err(SeError::invalid("host owner", "one protected store owner"));
    };
    // Recorded native custody is the Come back case after a crash or with a
    // live agent. It is retained for the coordinator's reconciliation, which
    // runs before readiness; it never blocks taking ownership.
    let retained_custody = inventory.processes.clone();
    deadline.remaining()?;
    let (previous, expected) = prior_owner(old)?;
    let next = previous
        .map_or(Some(1), |generation| generation.get().checked_add(1))
        .filter(|g| *g <= i64::MAX as u64)
        .ok_or_else(|| {
            SeError::invalid("runtime generation", "an available monotonic generation")
        })?;
    let generation = Generation::new(next)?;
    let lease = Arc::new(HostLease {
        files,
        identity: se_store::LeaseIdentity {
            store: Some(inventory.store.id.clone()),
            generation: next,
            mode: se_store::LeaseMode::Host,
        },
        _lock: lock,
        home,
    });
    let peer =
        se_proc::native_ipc::observe_ipc_self().map_err(crate::client::lease::native_error)?;
    peer.verify_instance(&options.epoch.owner, peer.image_sha256())
        .map_err(crate::client::lease::native_error)?;
    let mut host = present(
        se_store::SqliteFactory::open_host_writer(
            &store_options,
            lease.as_ref(),
            options.migration,
        )
        .map_err(|e| store_error(&e))?,
        "host store",
    )?;
    let facts = allocate_facts()?;
    let admission = se_store::Admission {
        scope: se_store::Scope::Registry,
        actor: se_store::Actor::Human(owner.clone()),
        session: None,
        generation: next,
    };
    deadline.remaining()?;
    let established = se_store::EventBody::RuntimeOwnerEstablished {
        epoch: options.epoch.clone(),
        generation,
        expected_owner_generation: previous,
        expected,
        witnesses: vec![],
        recovered: None,
    };
    host.record_runtime_ownership(
        ownership_batch(inventory.store, admission, facts, established),
        lease.as_ref(),
    )
    .map_err(|e| store_error(&e))?;
    // Ownership is committed. Return its writer/lease custody even if the
    // native commit consumed the final part of the admission budget.
    let owned = Owned {
        host,
        lease,
        reader,
        admission_reads,
        generation,
        owner: owner.clone(),
        image_sha256: peer.image_sha256(),
        retained_custody,
        has_remote_contacts,
    };
    launch(options, blocking, owned)
}
/// At most 1 MiB per reply, 256 active connections and min(active,64) handshakes.
fn check_limits(limits: &crate::HostLimits) -> Result<()> {
    if limits.response_bytes.get() as usize > crate::client::wire::MAX_FRAME_BYTES
        || limits.active_connections.get() > 256
        || limits.preauth_connections.get() > 64
        || limits.preauth_connections > limits.active_connections
    {
        return Err(SeError::invalid(
            "host ingress limits",
            "at most 1 MiB per reply, 256 active connections and min(active,64) pending handshakes",
        ));
    }
    Ok(())
}
/// Reuse one pooled read phase for owner inventory, prior runtime owner,
/// and remote-mail contact check instead of opening three extra connections.
fn preflight(
    admission_reads: &se_store::ReadPhasePool,
    files: &Files,
) -> Result<(
    se_store::OwnerGuardInventory,
    Read<se_store::RuntimeOwnerHead>,
    bool,
)> {
    let mut phase = admission_reads.read_phase().map_err(|e| store_error(&e))?;
    let preflight = (|| -> Result<_> {
        let inventory = phase
            .owner_guard(files, owner_budget()?)
            .map_err(|e| store_error(&e))?;
        let old = phase.runtime_owner().map_err(|e| store_error(&e))?;
        #[cfg(feature = "remote")]
        let has_remote_contacts = phase
            .has_remote_mail_contacts()
            .map_err(|e| store_error(&e))?;
        #[cfg(not(feature = "remote"))]
        let has_remote_contacts = false;
        Ok((inventory, old, has_remote_contacts))
    })();
    super::executor::close_read(preflight, phase.close())
}
/// The prior owner's generation and the revision this ownership must replace.
fn prior_owner(
    old: Read<se_store::RuntimeOwnerHead>,
) -> Result<(Option<Generation>, se_store::Expected)> {
    match old {
        Read::Present { value } => Ok((
            Some(value.generation),
            se_store::Expected::Revision(value.revision),
        )),
        Read::Absent { .. } => Ok((None, se_store::Expected::Absent)),
        Read::Unreadable { reason, .. } => {
            Err(se_core::scope::unreadable("runtime owner", &reason))
        }
        Read::Unknown { what } => Err(se_core::scope::unreadable("runtime owner", &what)),
    }
}
fn ownership_batch(
    store: se_store::StoreInfo,
    admission: se_store::Admission,
    facts: se_core::dispatch::CallFacts,
    body: se_store::EventBody<se_store::InputText>,
) -> se_store::AtomicBatch {
    se_store::AtomicBatch {
        expected_incarnation: store.incarnation,
        admission: admission.clone(),
        request: None,
        import_checkpoint: None,
        delegated: None,
        events: vec![se_store::NewEvent {
            header: se_store::EventHeader {
                event: facts.event,
                scope: admission.scope,
                actor: admission.actor,
                session: None,
                origin: store.id,
                door: se_store::Door::Host,
                occurred_at_us: facts.occurred_at_us,
                cause: None,
                supersedes: None,
            },
            body,
        }],
    }
}
/// What committed runtime ownership holds before its writer starts.
struct Owned {
    host: se_store::SqliteHost,
    lease: Arc<HostLease>,
    reader: se_store::SqliteReader,
    admission_reads: se_store::ReadPhasePool,
    generation: Generation,
    owner: se_types::HumanId,
    image_sha256: se_types::Sha256,
    retained_custody: Vec<se_store::OwnerGuardProcess>,
    has_remote_contacts: bool,
}
/// Start the writer under committed ownership and assemble the prepared runtime.
fn launch(options: HostStart, blocking: BlockingPool, owned: Owned) -> Result<HostedRuntime> {
    // A commit group's limit is smaller than total admitted outstanding work.
    let pending_writes =
        super::failure::PendingWrites::new(options.writer.queue_requests.get() as usize);
    let mail_waits = crate::http::mail::Waits::new(options.limits.sessions.get() as usize);
    #[cfg(feature = "remote")]
    if owned.has_remote_contacts {
        mail_waits.enable_return_mail();
    }
    #[cfg(not(feature = "remote"))]
    let _ = owned.has_remote_contacts;
    let writer = owned
        .host
        .start_writer(options.writer, owned.lease.clone())
        .map_err(|e| store_error(&e))?;
    let execution = ExecutionContext {
        atlas: Arc::default(),
        mail_waits,
        external: Arc::default(),
        live: Arc::default(),
        owner: owned.owner.clone(),
        http_proofs: Arc::default(),
        state_directory: options.state_directory.clone(),
        live_config: crate::harness_setup::live::LiveConfig::default(),
        reader: Arc::new(owned.reader),
        reads: owned.admission_reads.clone(),
        writer: writer.client(),
        blocking,
        generation: owned.generation,
        pending_writes,
        custody: Arc::default(),
        ownership_fault: Arc::default(),
    };
    Ok(HostedRuntime {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        atlas_owner: None,
        #[cfg(unix)]
        socket_paths: Default::default(),
        execution,
        admission_reads: owned.admission_reads,
        configuration: None,
        configuration_file: None,
        prepared_requests: Arc::default(),
        lifecycle: super::drain::Lifecycle::Prepared(Box::new(writer)),
        shutdown_deadline: None,
        lease: owned.lease,
        epoch: options.epoch,
        watcher_failures: Vec::new(),
        connection_failures: Some(0),
        last_connection_error: None,
        fenced: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        capture_fenced: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        sources: TranscriptBindings::new(options.limits.sessions.get() as usize),
        response_bytes: options.limits.response_bytes,
        limits: options.limits,
        state_directory: options.state_directory,
        owner: owned.owner,
        kind: options.kind,
        image_sha256: owned.image_sha256,
        http_port: Arc::default(),
        http: None,
        retained_custody: owned.retained_custody,
        local_stop: None,
        auto_start: false,
        activity: None,
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        memory_reclaim: matches!(options.kind, crate::HostKind::Standalone)
            .then(super::memory::MemoryReclaim::default),
    })
}
pub(crate) fn owner_budget() -> Result<se_store::ReadBudget> {
    Ok(crate::read_budget(
        None,
        1000,
        2 * 1024 * 1024,
        Duration::from_secs(5),
    ))
}
pub(crate) fn allocate_facts() -> Result<se_core::dispatch::CallFacts> {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| se_core::scope::unreadable("system clock", &e.to_string()))?;
    let mut random = [0; 60];
    se_proc::fill_entropy(&mut random)
        .map_err(|e| se_core::scope::unreadable("host identity entropy", &e.to_string()))?;
    let mut event = [0; 10];
    event.copy_from_slice(&random[..10]);
    let mut message = [0; 10];
    message.copy_from_slice(&random[10..20]);
    let mut agent = [0; 10];
    agent.copy_from_slice(&random[20..30]);
    let mut profile_event = [0; 10];
    profile_event.copy_from_slice(&random[30..40]);
    let mut notification_event = [0; 10];
    notification_event.copy_from_slice(&random[40..50]);
    let mut notification_message = [0; 10];
    notification_message.copy_from_slice(&random[50..60]);
    Ok(se_core::dispatch::CallFacts {
        event: se_types::EventId::from_parts(time.as_millis() as u64, event)?,
        message: se_types::MessageId::from_parts(time.as_millis() as u64, message)?,
        agent: se_types::AgentId::from_parts(time.as_millis() as u64, agent)?,
        profile_event: se_types::EventId::from_parts(time.as_millis() as u64, profile_event)?,
        notification_event: se_types::EventId::from_parts(
            time.as_millis() as u64,
            notification_event,
        )?,
        notification_message: se_types::MessageId::from_parts(
            time.as_millis() as u64,
            notification_message,
        )?,
        occurred_at_us: i64::try_from(time.as_micros())
            .map_err(|_| SeError::invalid("system clock", "representable microseconds"))?,
        door: se_store::Door::Host,
    })
}

pub(crate) fn now_unix_micros() -> Result<i64> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| se_core::scope::unreadable("system clock", &error.to_string()))?;
    i64::try_from(elapsed.as_micros())
        .map_err(|_| SeError::invalid("system clock", "representable Unix microseconds"))
}

fn acquire_runtime_lease(
    lock: &std::fs::File,
    state_directory: &std::path::Path,
    deadline: &crate::client::lease::Deadline,
) -> Result<()> {
    // A finite direct read or stopped-home `se status` exclusive read can win
    // the gap between the parent's rendezvous observation and this child
    // acquiring its writer lease. Wait inside the preparation deadline; no
    // store work precedes exclusive custody. When no live `endpoint.json` is
    // published, retry an exclusive conflict with capped backoff within
    // `deadline` so a transient stopped-home status read does not fail `se up`.
    let endpoint = state_directory.join("endpoint.json");
    let mut exclusive_pause = Duration::from_millis(2);
    loop {
        deadline.remaining()?;
        match lock.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) => {
                match lock.try_lock_shared() {
                    Ok(()) => lock.unlock().map_err(|error| {
                        se_core::scope::unreadable(
                            "startup reader lease release",
                            &error.to_string(),
                        )
                    })?,
                    Err(std::fs::TryLockError::WouldBlock) => {
                        let endpoint_absent = matches!(
                            std::fs::symlink_metadata(&endpoint),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound
                        );
                        if !endpoint_absent {
                            return Err(SeError::new(se_types::Detail::StateConflict(
                                se_types::details::StateConflict {
                                    subject: "runtime lease".into(),
                                    reason: "Another writer holds the runtime lease".into(),
                                    next_step: "Use se status for this data home; use the existing host or retry se up after it stops".into(),
                                    stop_conflict: None,
                                },
                            ))
                            .with_committed(se_types::ErrorCommitted::No));
                        }
                        std::thread::sleep(deadline.remaining()?.min(exclusive_pause));
                        exclusive_pause = (exclusive_pause * 2).min(Duration::from_millis(20));
                        continue;
                    }
                    Err(std::fs::TryLockError::Error(error)) => {
                        return Err(se_core::scope::unreadable(
                            "exclusive runtime lease",
                            &error.to_string(),
                        ));
                    }
                }
                std::thread::sleep(deadline.remaining()?.min(Duration::from_millis(10)));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(se_core::scope::unreadable(
                    "exclusive runtime lease",
                    &error.to_string(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{HOST_STORE_BUSY_TIMEOUT, acquire_runtime_lease};
    use crate::client::{ClientOptions, lease::Deadline};
    use std::{
        fs::{self, File},
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    };

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> std::io::Result<Self> {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "se-host-start-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_host_store_wait_rides_out_a_checkpoint_truncate() {
        assert_eq!(HOST_STORE_BUSY_TIMEOUT.as_millis(), 1000);
        assert!(HOST_STORE_BUSY_TIMEOUT <= Duration::from_secs(5));
    }

    #[test]
    fn acquire_runtime_lease_waits_for_transient_exclusive_lock_when_endpoint_absent() -> Check {
        let dir = TempDir::new("transient-excl")?;
        let lock_path = dir.0.join("runtime.lock");
        File::create(&lock_path)?;

        let holder = File::open(&lock_path)?;
        holder.try_lock()?;
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(180));
            drop(holder);
        });

        let contender = File::open(&lock_path)?;
        let deadline = Deadline::from_options(&ClientOptions {
            expected_generation: None,
            timeout: Duration::from_secs(5),
            cancelled: Arc::new(AtomicBool::new(false)),
        })?;
        let started = Instant::now();
        acquire_runtime_lease(&contender, &dir.0, &deadline)?;
        assert!(
            started.elapsed() >= Duration::from_millis(120),
            "expected wait while exclusive lock was held, elapsed={:?}",
            started.elapsed()
        );
        releaser
            .join()
            .map_err(|_| "exclusive lock holder panicked")?;
        Ok(())
    }

    #[test]
    fn acquire_runtime_lease_refuses_immediately_when_endpoint_is_present() -> Check {
        let dir = TempDir::new("live-excl")?;
        let lock_path = dir.0.join("runtime.lock");
        File::create(&lock_path)?;
        fs::write(dir.0.join("endpoint.json"), b"{}")?;

        let holder = File::open(&lock_path)?;
        holder.try_lock()?;

        let contender = File::open(&lock_path)?;
        let deadline = Deadline::from_options(&ClientOptions {
            expected_generation: None,
            timeout: Duration::from_secs(5),
            cancelled: Arc::new(AtomicBool::new(false)),
        })?;
        let started = Instant::now();
        let error = acquire_runtime_lease(&contender, &dir.0, &deadline)
            .err()
            .ok_or("published endpoint with exclusive lock must refuse immediately")?;
        assert_eq!(error.code(), se_types::Code::StateConflict);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "refusal with endpoint.json present should not sleep for transient wait: {:?}",
            started.elapsed()
        );
        drop(holder);
        Ok(())
    }
}
