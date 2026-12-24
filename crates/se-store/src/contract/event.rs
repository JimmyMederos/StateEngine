use crate::contract::{
    Actor, ChiefRef, CursorRecord, Expected, ImportCheckpoint, ImportCounts, RecordId, Revision,
    RuntimeHandoverRecord, RuntimeRecoveredTransfer, Scope, StoreId,
};
use se_types::{
    AgentId, DecisionId, EventId, Generation, HostEpoch, HumanId, IdempotencyKey, LifecycleId,
    MessageId, NativePath, ProcessInstance, ProjectId, SessionId,
};

mod body;
pub use body::{EventBody, EventKind, SessionLifecycle};

/// Kernel-observed incarnation which received a replacement session grant.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialRestart {
    pub boot: se_types::BootId,
    pub pid: std::num::NonZeroU32,
    pub started: se_types::StartIdentity,
    pub image_sha256: se_types::Sha256,
    pub control_endpoint: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Door {
    Cli,
    Mcp,
    Hook,
    Host,
    Import,
}
macro_rules! define_providers {
    ($($variant:ident $field:ident [$($default:tt)*] [$($skip:tt)*] [$($legacy_id:literal $legacy_variant:literal)?] $metadata:tt;)*) => {
        /// Event bytes keep a renamed harness's previous variant name, so
        /// existing logs replay unchanged and new events stay readable by them.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        pub enum Provider { $($(#[serde(rename = $legacy_variant)])? $variant,)* }

        impl From<se_types::Provider> for Provider {
            fn from(provider: se_types::Provider) -> Self {
                match provider { $(se_types::Provider::$variant => Self::$variant,)* }
            }
        }

        impl From<Provider> for se_types::Provider {
            fn from(provider: Provider) -> Self {
                match provider { $(Provider::$variant => Self::$variant,)* }
            }
        }
    };
}
se_types::with_harness_registry!(define_providers);

impl Provider {
    pub fn id(self) -> &'static str {
        se_types::Provider::from(self).id()
    }

    pub fn from_id(id: &str) -> Option<Self> {
        se_types::Provider::from_id(id).map(Into::into)
    }

    pub fn storage_key(self) -> &'static str {
        se_types::Provider::from(self).storage_key()
    }
}
/// The surface chosen by the session's actual launch/bind path, never a liveness fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSurface {
    Observed,
    Headless,
    Window,
    /// Event bytes keep the pre-rename name; reads also accept the current one.
    #[serde(rename = "secode", alias = "grapt")]
    Grapt,
    External,
}
impl SessionSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Headless => "headless",
            Self::Window => "window",
            Self::Grapt => "grapt",
            Self::External => "external",
        }
    }
}
/// Ordered strictly by breadth: `ReadOnly < WorkspaceWrite < NamedFullBypass`.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum PermissionProfile {
    ReadOnly,
    WorkspaceWrite,
    NamedFullBypass,
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "se_types::ProviderSettings::is_empty")]
    pub provider_settings: se_types::ProviderSettings,
    pub provider: Provider,
    /// Immutable adapter selection; absence retains the legacy provider configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub model: Option<String>,
    pub permission: PermissionProfile,
    pub named_profile: String,
    pub effort: Option<String>,
    /// Whether this agent is eligible for owner-approved external seat leases.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external: bool,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Root {
    pub path: NativePath,
    pub canonical_key: Vec<u8>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum PrincipalKind {
    Human,
    Agent,
}
/// Ephemeral lifecycle policy recorded at registration for temporary agents.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EphemeralSpec {
    pub one_shot: bool,
    pub ttl_seconds: u32,
    /// Set for a temporary external agent: `ttl_seconds` counts only time
    /// without a live session, from the end of its last one, or from its
    /// registration before the first.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub idle_ttl: bool,
    /// The agent's own Git worktree; absent when it works in the project root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<DelegateWorktree>,
}
/// Every branch the host makes for a temporary agent is below this name.
pub const DELEGATE_BRANCH_PREFIX: &str = "se/delegate/";
/// A linked Git worktree the host makes for one temporary agent, recorded with
/// its registration so every later step finds the same folder and branch.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateWorktree {
    pub path: NativePath,
    pub branch: String,
    /// Commit the branch started at, in hexadecimal.
    pub base_sha: String,
}
/// Terminal reason why an ephemeral agent was retired.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetirementReason {
    Completed,
    Cancelled,
    ParentEnded,
    Expired,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Consent {
    Capture,
    Suppressed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}
impl Role {
    /// The stored and displayed name of this role.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum DecisionKind {
    Note,
    Decision,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ProcessState {
    Reserved,
    Starting,
    Running,
    LeaderExited,
    StopRequested,
    StopUnproved,
    Exited,
    Lost,
    Historical,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind {
    Bell,
    Packet,
    IntegrationWrite,
    AgentLaunch,
    AgentStop,
    RuntimeStart,
    RuntimeStop,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectOutcome {
    Witnessed,
    Failed,
    Abandoned,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationState {
    Installed,
    Removed,
    Conflict,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum GrantKey {
    AgentCanCreate(AgentId),
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SourceEvidence {
    /// File-backed transcripts have a path; native event capture has none.
    pub path: Option<NativePath>,
    pub incarnation: Vec<u8>,
    pub offset: u64,
    pub length: u64,
    pub sha256: Option<[u8; 32]>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ProcessIdentityRecord {
    pub record: LifecycleId,
    pub principal: Actor,
    pub session: Option<SessionId>,
    pub root_identity: RootIdentityState,
    pub instance: RecordedIdentity,
    pub custody: NativeCustody,
    pub containment: ContainmentFact,
}
impl ProcessState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::LeaderExited => "leader-exited",
            Self::StopRequested => "stop-requested",
            Self::StopUnproved => "stop-unproved",
            Self::Exited => "exited",
            Self::Lost => "lost",
            Self::Historical => "historical",
        }
    }
}
/// Durable native checkpoint fact, not a claim about current PID liveness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RootIdentityState {
    NoChildCreated,
    Unpublished,
    Identified,
    Unknown,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum RecordedIdentity {
    Present(ProcessInstance),
    Absent { reason: String },
    Unreadable { cause: String },
}
/// Versioned se-proc reservation/scope/root/process/exit codec; never an OS handle.
/// Includes ProcessRecord.ownership_release with its generation/entity-counter binding.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct NativeCustody {
    pub format_version: u16,
    pub record: Vec<u8>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum ContainmentFact {
    NotLaunched,
    Unknown {
        reason: String,
    },
    Contained {
        kind: ContainmentKind,
        observed_at_us: i64,
    },
    Uncontained {
        cause: ContainmentCause,
        observed_at_us: i64,
        probe: Option<EventId>,
    },
    /// Distinct witness for an owner-approved external seat with no managed OS process.
    ExternalSeat {
        lease_generation: u64,
        observed_at_us: i64,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ContainmentKind {
    Cgroup,
    Job,
    ProcessGroup,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum ContainmentCause {
    NoUserManager,
    NoDelegation,
    CgroupV2Absent,
    CgroupUnreadable,
    ScopeCreateFailed,
}
#[derive(Clone)]
pub enum StoredText {
    Present(String),
    Erased { erasure: RecordId },
}
#[derive(Clone)]
pub struct LegacyBytes {
    pub bytes: Vec<u8>,
    pub sha256: [u8; 32],
}
#[derive(Clone, Debug)]
pub struct EventHeader {
    pub event: EventId,
    pub scope: Scope,
    pub actor: Actor,
    pub session: Option<SessionId>,
    pub origin: StoreId,
    pub door: Door,
    pub occurred_at_us: i64,
    pub cause: Option<EventId>,
    pub supersedes: Option<EventId>,
}
#[derive(Clone)]
pub struct StoredEvent {
    pub header: EventHeader,
    pub revision: Revision,
    pub position: crate::contract::StorePosition,
    pub recorded_at_us: i64,
    pub recorded_incarnation: u64,
    pub writer: crate::contract::WriterMode,
    pub durability: crate::contract::CommitDurability,
    pub body: EventBody<StoredText>,
    pub erased_fields: Vec<(crate::contract::EraseField, RecordId)>,
}
/// Closed effect intent: safe references, never shell code, secret environment or arbitrary SQL.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectIntent {
    MailNotice(Box<crate::contract::mail::MailNotice>),
    Mail {
        message: MessageId,
        recipient: Actor,
    },
    Packet {
        session: SessionId,
        cursor: RecordId,
    },
    Integration {
        integration: RecordId,
        plan_sha256: [u8; 32],
    },
    Process {
        process: LifecycleId,
        plan_sha256: [u8; 32],
    },
    Runtime {
        generation: u64,
    },
}
