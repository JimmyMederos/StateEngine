use crate::{GenerationId, HostInstanceId, LifecycleId, MachineId, ProcError};
use std::{ffi::OsString, fs::File, path::PathBuf, time::Instant};

pub struct HostConfig {
    pub machine: MachineId,
    pub instance: HostInstanceId,
    /// Installed native se image for short-lived authenticated attach entry.
    pub helper_executable: PathBuf,
    pub linux_delegation: LinuxDelegation,
    pub limits: ResourceLimits,
    #[cfg(unix)]
    pub reactor: std::sync::Arc<dyn crate::NativeReactor>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinuxDelegation {
    /// Every manager-backed process launch acquires a fresh scope/creator via user D-Bus.
    AutoUserManager,
    /// Use current scope only; never search an arbitrary ancestor.
    CurrentScope,
    ExplicitRoot(PathBuf),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimits {
    /// Active entries plus unprepared-retirement fences retained until host close.
    pub max_lifecycles: u32,
    pub max_diagnostic_members: u32,
    pub max_observation_bytes: u64,
    /// Existing provider-buffer budget, not extra custody RSS; unused on Unix.
    pub max_stdio_buffer_bytes: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchMode {
    Headless,
    /// Redirected streams with an independent hidden Windows console for
    /// native Ctrl+C cancellation. Equivalent to Headless on Unix.
    HeadlessConsole,
    /// Headless launch whose native Windows job omits KILL_ON_JOB_CLOSE so
    /// the process survives host exit and can be re-adopted cold. Equivalent
    /// to Headless on Unix.
    HeadlessPersistent,
    Window,
}
impl LaunchMode {
    pub fn is_headless(self) -> bool {
        self != Self::Window
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainmentRequirement {
    /// Default: prefer a kernel scope; Linux without delegation reports Uncontained.
    BestAvailable,
    /// Explicit strict request; failure never silently weakens this contract.
    KernelScope,
    /// Explicit lower guarantee, never silently selected by a failed strict launch.
    TrackedTree,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkPolicy {
    Allow,
    Offline,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WritePolicy {
    ReadOnly {
        scratch: PathBuf,
    },
    Workspace {
        roots: Vec<PathBuf>,
        scratch: PathBuf,
    },
    /// Host validates a saved, named opt-in. This does not waive containment.
    NamedUnrestricted {
        profile: String,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchPolicy {
    pub containment: ContainmentRequirement,
    pub writes: WritePolicy,
    pub network: NetworkPolicy,
    /// Off by default; optional restrictions never define alpha custody.
    pub hardening: OptionalHardening,
}
/// Environment is constructed by the host: no ambient inheritance inside se-proc.
/// No Debug/Clone: values may contain provider credentials.
pub struct Environment {
    pub entries: Vec<(OsString, OsString)>,
}
/// Headless None means null. Window None means its new console stream.
/// Only explicit supplied streams are inherited from the caller.
pub struct StandardIo {
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}
pub struct LaunchSpec {
    /// Optional execution capability retained from native image qualification.
    /// Its original name must match the requested image; Linux executes its fd.
    pub executable_custody: Option<crate::NativeExecutableInvocation>,
    pub lifecycle: LifecycleId,
    pub generation: GenerationId,
    pub executable: PathBuf,
    pub arguments: Vec<OsString>,
    pub cwd: PathBuf,
    pub environment: Environment,
    pub stdio: StandardIo,
    pub mode: LaunchMode,
    pub window: Option<WindowSpec>,
    pub policy: LaunchPolicy,
    /// Native creation/setup/exec deadline, distinct from provider readiness.
    pub deadline: Instant,
    pub notifications: std::sync::Arc<dyn crate::ExitSink>,
}
pub use se_custody::{ContainmentGuarantee, EntryMethod, UncontainedReason};
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Capability {
    Supported,
    Unavailable { error: Box<ProcError> },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformCapabilities {
    pub headless: Capability,
    pub window: Capability,
    pub kernel_scope: Capability,
    pub tracked_tree: Capability,
    pub kernel_exit_notification: Capability,
    pub safe_forced_stop: Capability,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OptionalHardening {
    Off,
    Required { profile: String },
}
/// Native detached bootstrap is host-private runtime.up plumbing, not an
/// unowned process.start operation or a way to detach an agent silently.
pub struct RuntimeLaunchSpec {
    /// Persisted machine identity, never a fresh random identity per bootstrap.
    pub machine: MachineId,
    pub startup_nonce: [u8; 16],
    pub executable: PathBuf,
    pub arguments: Vec<OsString>,
    pub environment: Environment,
    pub deadline: Instant,
}
/// An exact child pin retained until runtime.lock/endpoint readiness is proved.
pub struct RuntimeChild {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) state: crate::bootstrap::Parent,
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    pub(crate) _private: (),
}
pub struct RuntimeLaunch {
    pub detachment: RuntimeDetachment,
    pub child: RuntimeChild,
    pub identity: crate::ProcessIdentity,
}
/// Safe compile-only associated functions; no foreign symbols or unsafe API.
/// Each child pin stays with its host startup slot until commit or witnessed exit.
pub trait NativeProcessApi: Send + Sync {
    fn read_process(
        machine: MachineId,
        pid: crate::ProcessId,
    ) -> crate::ProcResult<crate::ProcessRead>;
    fn spawn_runtime(spec: RuntimeLaunchSpec) -> Result<RuntimeLaunch, Box<RuntimeSpawnFailure>>;
    fn commit_runtime(
        child: RuntimeChild,
        proof: RuntimeReadyProof,
    ) -> Result<RuntimeReady, Box<RuntimeCommitFailure>>;
    fn abort_runtime(child: &mut RuntimeChild) -> crate::ProcResult<()>;
    fn witness_runtime(child: &RuntimeChild) -> crate::ProcResult<RuntimeExitObservation>;
    fn release_runtime(
        child: &mut RuntimeChild,
        witness: &RuntimeExitWitness,
    ) -> crate::ProcResult<()>;
}
/// Data plus an authenticated peer connection, checked against the pinned child.
pub struct RuntimeReadyProof {
    pub startup_nonce: [u8; 16],
    pub owner: crate::ProcessIdentity,
    pub host: HostInstanceId,
    pub endpoint: File,
}
pub struct RuntimeReady {
    pub detachment: RuntimeDetachment,
    pub lifetime: RuntimeLifetime,
    pub identity: crate::ProcessIdentity,
    pub host: HostInstanceId,
}
/// Observed background lifetime, separate from per-agent containment authority.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLifetime {
    pub user_scope: Option<RuntimeUserScope>,
    pub session_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_job_close: Option<WindowsJobClose>,
}
/// The launcher's immediate Windows job close limit. Outer jobs are uninspected.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsJobClose {
    KillOnClose,
    NoKillOnClose,
    QueryFailed(u32),
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeUserScope {
    pub unit: String,
    pub invocation: String,
    pub cgroup: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeDetachment {
    WindowsBreakaway,
    WindowsBroker,
    UserManagerUnit,
    /// A new Unix session, without claiming escape from external containment.
    SessionOnly {
        inherited_cgroup: bool,
    },
}
/// A partial native creation must return its exact cleanup pin, not discard it.
pub struct RuntimeSpawnFailure {
    pub error: ProcError,
    pub remaining: Option<RuntimeChild>,
}
pub struct RuntimeCommitFailure {
    pub error: ProcError,
    pub child: RuntimeChild,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeExitObservation {
    Pending { identity: crate::ProcessIdentity },
    Exited(Box<RuntimeExitWitness>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeExitWitness {
    pub identity: crate::ProcessIdentity,
    pub evidence: crate::ExitEvidence,
    pub status: crate::ExitStatus,
    pub observed_at_unix_ns: u128,
}

/// Unix window launch obtains a controlling PTY; Windows allocates a console.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WindowSpec {
    WindowsConsole,
    UnixTerminal {
        executable: PathBuf,
        adapter: TerminalAdapter,
    },
    /// Start a pipe-bound backend in the reserved group, then authorize the
    /// root's console exec after the host has bound the backend's session.
    UnixTerminalWithBackend {
        executable: PathBuf,
        adapter: TerminalAdapter,
    },
    /// Provider owns a private PTY slave inside StateEngine's native scope;
    /// the host bridges that PTY master to an external terminal viewer over
    /// an authenticated owner-only Unix socket.
    UnixPtyBridge,
    /// Same as `UnixPtyBridge` with a pipe-bound backend (e.g. Codex), where
    /// `slave_path` is the host-created private PTY slave path for console FDs.
    UnixPtyBridgeWithBackend {
        slave_path: PathBuf,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TerminalAdapter {
    Xterm,
    Konsole,
    GnomeTerminal,
    MacOsTerminal,
}
