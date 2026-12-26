//! Shared Atlas query/result values. No indexer, native handle, SQL or runtime dependency.
//! `se-atlas` reexports these; core consumes them without depending on se-atlas.
//! Opaque text is constructed through the shared pure validation contract below.
use crate::{AgentId, ErrorBody, EventId, ProjectId};
pub use crate::{AtlasRootId as RootId, IndexEpochId as CacheEpoch};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::time::Duration;
mod resources;
pub use resources::{GrammarPages, MemoryBudget};

/// Lenient decoder for this module's byte-array IDs: the native wire form
/// stays the byte array, also accepting the presented compact hex string.
mod id_encoding {
    use std::{fmt, marker::PhantomData};

    use serde::de::{Deserializer, Error, SeqAccess, Visitor};

    struct Bytes<const N: usize>(PhantomData<[u8; N]>);

    impl<'de, const N: usize> Visitor<'de> for Bytes<N> {
        type Value = [u8; N];

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a hex string of {N} bytes or a legacy byte array"
            )
        }

        fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
            crate::decode_hex(value)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| E::invalid_value(serde::de::Unexpected::Str(value), &self))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut bytes = [0; N];
            for slot in &mut bytes {
                *slot = seq
                    .next_element::<u8>()?
                    .ok_or_else(|| A::Error::invalid_length(N, &self))?;
            }
            if seq.next_element::<u8>()?.is_some() {
                return Err(A::Error::invalid_length(N, &self));
            }
            Ok(bytes)
        }
    }

    pub(super) fn decode<'de, const N: usize, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        deserializer.deserialize_any(Bytes::<N>(PhantomData))
    }
}

macro_rules! wire_id {
    ($name:ident, $len:literal, $pattern:literal) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                id_encoding::decode(deserializer).map(Self)
            }
        }
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> { stringify!($name).into() }
            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({"anyOf": [
                    {"type": "string", "pattern": $pattern},
                    {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255},
                     "minItems": $len, "maxItems": $len}
                ]})
            }
        }
    };
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct AtlasJobId(pub [u8; 16]);
wire_id!(AtlasJobId, 16, "^[0-9a-f]{32}$");
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Generation(pub u64);
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ChangeId {
    pub generation: Generation,
    pub ordinal: u32,
}
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct FileId(pub [u8; 16]);
wire_id!(FileId, 16, "^[0-9a-f]{32}$");
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct SymbolId(pub [u8; 32]);
wire_id!(SymbolId, 32, "^[0-9a-f]{64}$");
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct ContentHash(pub [u8; 32]);
wire_id!(ContentHash, 32, "^[0-9a-f]{64}$");
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct RelativePath(pub(crate) String);
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct AtlasCursor(pub(crate) String);
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct QueryText(pub(crate) String);

/// A language to keep, by name. The first seven keep the spelling older
/// peers send; every other language goes by the name Atlas gives it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum Language {
    JavaScript,
    Jsx,
    TypeScript,
    Tsx,
    Rust,
    Python,
    Go,
    #[serde(untagged)]
    Named(LanguageName),
}
impl Language {
    /// `ruby`, `c++` or `objective-c`, in any case.
    pub fn parse(name: &str) -> crate::Result<Self> {
        let name = name.trim().to_ascii_lowercase();
        Ok(match name.as_str() {
            "javascript" => Self::JavaScript,
            "jsx" => Self::Jsx,
            "typescript" => Self::TypeScript,
            "tsx" => Self::Tsx,
            "rust" => Self::Rust,
            "python" => Self::Python,
            "go" => Self::Go,
            _ => Self::Named(LanguageName::try_from(name)?),
        })
    }
}
/// A language's name: 1 to 32 letters, digits, `+`, `#`, `-` or `_`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct LanguageName(String);
impl LanguageName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for LanguageName {
    type Error = crate::SeError;
    fn try_from(name: String) -> crate::Result<Self> {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"+#-_".contains(&b);
        if (1..=32).contains(&name.len()) && name.bytes().all(plain) {
            Ok(Self(name))
        } else {
            Err(crate::SeError::invalid(
                "language",
                "a language name such as ruby, c++ or objective-c",
            ))
        }
    }
}
impl From<LanguageName> for String {
    fn from(name: LanguageName) -> Self {
        name.0
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum SymbolKind {
    Module,
    Namespace,
    Class,
    Interface,
    Trait,
    Struct,
    Enum,
    TypeAlias,
    Function,
    Method,
    Constant,
    Static,
    Variable,
    Parameter,
    Field,
    EnumVariant,
    Macro,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum ReferenceKind {
    Call,
    Import,
    Export,
    TypeUse,
    ValueUse,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum Accuracy {
    LexicalBinding,
    ExplicitImport,
    /// The name appears in a file that imports the defining file.
    ImportedFile,
    NameOnly,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum CoverageReason {
    UnsupportedLanguage,
    UnsupportedEncoding,
    Generated,
    SourceBytesLimit,
    ParseWorkLimit,
    ParseMemoryLimit,
    SchedulingStall,
    FileCountLimit,
    ParseErrors,
    ReadFailure,
    ChangedDuringRead,
    UnresolvedImport,
    DynamicDispatch,
    StaleSnapshot,
    RecordFeedLag,
    RecordBodyLimit,
    TimeLimit,
    ResultLimit,
    ByteLimit,
    WatchLoss,
    PartialWatch,
    ParserUnqualified,
    HistoryUnavailable,
    BaselineReset,
    BulkChange,
    RetentionGap,
    /// The question came from a folder this index does not hold.
    OtherFolder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Position {
    pub line: u32,
    pub byte_column: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Span {
    pub start: Position,
    pub end: Position,
    pub start_byte: u64,
    pub end_byte: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum SnapshotFreshness {
    Current,
    Stale,
    Unknown,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CodePointer {
    pub file: FileId,
    pub path: RelativePath,
    pub span: Option<Span>,
    pub content_hash: Option<ContentHash>,
    pub freshness: SnapshotFreshness,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum FileCoverage {
    Indexed,
    Partial {
        reasons: Vec<CoverageReason>,
    },
    Deferred {
        reason: CoverageReason,
    },
    Failed {
        error: ErrorBody,
    },
    Stale {
        reason: CoverageReason,
        last_good_generation: Generation,
        observed_hash: Option<ContentHash>,
        diagnostic: Option<ErrorBody>,
    },
}
/// One degraded commit in the current history window: its changed paths were
/// omitted within bounds, retaining only allowed-path evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HistoryCommitNote {
    pub oid: String,
    pub note: String,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Coverage {
    pub discovered_files: u64,
    pub indexed_files: u64,
    pub partial_files: u64,
    pub deferred_files: u64,
    pub failed_files: u64,
    pub discovery_complete: bool,
    pub stale_files: u64,
    pub resolved_references: u64,
    pub name_only_references: u64,
    pub watched_directories: u64,
    pub unwatched_directories: u64,
    pub watch_discovery_complete: bool,
    /// How many lines say the name asked about and are not certain to use it,
    /// on every page of the answer. Where none is certain, all are listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untied_lines: Option<u64>,
    /// How many lines say the name asked about in all, by the word search, and
    /// whether there may be more; set when some are neither its declaration
    /// nor a certain use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub said_lines: Option<(u64, bool)>,
    /// The type of the method asked about, once every file naming it was read,
    /// whatever else was not, or with how many of them were not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_read: Option<(String, u64)>,
    /// Process-lifetime counters; status reports scope/reset, never implies history.
    pub watch_stats_started: Option<crate::UnixMicros>,
    pub watch_activation_attempts: u64,
    pub watch_limited_activations: u64,
    pub reasons: Vec<CoverageReason>,
    /// Optional Git enrichment failed; source coverage remains independently usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_unavailable: Option<ErrorBody>,
    /// Bounded per-commit notes for the current Git history window.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_commit_notes: Vec<HistoryCommitNote>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum IndexState {
    NotBuilt,
    Disabled,
    Dormant,
    Absent,
    Opening,
    ColdIndexing {
        job: AtlasJobId,
        discovered_files: u64,
    },
    Updating {
        pending_files: u64,
        pending_change_batches: u32,
        discovery_complete: bool,
    },
    Current,
    /// A published, readable index retains a concrete per-file failure.
    Partial {
        error: ErrorBody,
    },
    VerificationNeeded {
        reason: CoverageReason,
    },
    Suspended {
        reason: ErrorBody,
    },
    Unreadable {
        error: ErrorBody,
    },
    Draining,
    Closed,
}
/// The temporary agent's worktree an index describes, so its reader can tell
/// the answer is about that folder and not the project's own checkout.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DescribedWorktree {
    pub path: String,
    /// The commit its branch started at: a diff against it covers its commits.
    pub base: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct IndexSummary {
    pub project: ProjectId,
    pub root: RootId,
    pub epoch: Option<CacheEpoch>,
    pub generation: Option<Generation>,
    pub state: IndexState,
    pub coverage: Coverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryBudget>,
    /// Absent when the index describes one of the project's saved roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<DescribedWorktree>,
}
impl IndexSummary {
    /// Record a coverage gap once.
    pub fn note(&mut self, reason: CoverageReason) {
        if !self.coverage.reasons.contains(&reason) {
            self.coverage.reasons.push(reason);
        }
    }
    /// Record a gap that also leaves a current index needing verification.
    pub fn degrade(&mut self, reason: CoverageReason) {
        if matches!(self.state, IndexState::Current) {
            self.state = IndexState::VerificationNeeded { reason };
        }
        self.note(reason);
    }
    /// A current index with every file indexed: only then is "no match" an answer.
    pub fn negative_complete(&self) -> bool {
        let c = &self.coverage;
        matches!(self.state, IndexState::Current)
            && c.discovery_complete
            && c.partial_files == 0
            && c.stale_files == 0
            && c.failed_files == 0
            && c.deferred_files == 0
            && !c.reasons.contains(&CoverageReason::OtherFolder)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Answer<T> {
    pub index: IndexSummary,
    pub snapshot_advanced: bool,
    pub epoch_retired: bool,
    pub data: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum FindMethod {
    ExactName,
    SplitIdentifier,
    MetadataFts,
    Text,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CodeHit {
    pub pointer: CodePointer,
    pub symbol: Option<SymbolId>,
    pub name: String,
    pub kind: Option<SymbolKind>,
    pub method: FindMethod,
    pub accuracy: Option<Accuracy>,
    /// The function or type a matching line sits in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_name: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Reference {
    pub site: CodePointer,
    pub kind: ReferenceKind,
    pub spelling: String,
    pub enclosing: Option<SymbolId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_name: Option<String>,
    pub resolved_target: Option<SymbolId>,
    pub accuracy: Accuracy,
    /// Whether the line is test code, where its calls were traced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_test: Option<bool>,
    /// The one defining file this reaches, when the target names several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<RelativePath>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImpactHop {
    pub from: SymbolId,
    pub to: SymbolId,
    pub site: CodePointer,
    pub accuracy: Accuracy,
}
/// How a dependent row in an impact answer relates to the target.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DependentRelation {
    /// Verified by imports and code use to call or reference the target symbol.
    Caller,
    /// Code or text names the target with no verified import link.
    PossibleCaller,
    /// Reaches the target via imports without a direct call or transitively through helpers.
    Indirect,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Dependent {
    pub pointer: CodePointer,
    pub symbol: Option<SymbolId>,
    pub hops: Vec<ImpactHop>,
    #[serde(default)]
    pub file_hops: Vec<FileImpactHop>,
    /// The one defining file this reaches, when the target names several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<RelativePath>,
    /// How this dependent reaches the target, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<DependentRelation>,
}

impl Dependent {
    /// True when any symbol or file hop on this dependent is name-only.
    pub fn has_name_only_hop(&self) -> bool {
        self.hops
            .iter()
            .any(|hop| hop.accuracy == Accuracy::NameOnly)
            || self
                .file_hops
                .iter()
                .any(|hop| hop.accuracy == Accuracy::NameOnly)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Impact {
    pub dependents: Vec<Dependent>,
    pub tests: Vec<Dependent>,
    pub records: Vec<RecordHit>,
    pub omitted_frontier: u64,
    pub frontier_count_complete: bool,
    pub next: Option<AtlasCursor>,
    pub complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum AuthorHint {
    /// A provider reported this agent's edit of the file as succeeded, and the
    /// change is the one seen when that edit completed.
    Captured {
        agent: AgentId,
        /// The agent's name when it edited; a later rename is not applied.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        evidence: EventId,
    },
    /// This agent's edit hook named the file just before it changed, and no
    /// other agent was about to edit it.
    Witnessed {
        agent: AgentId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    Mixed {
        evidence: Vec<EventId>,
        omitted: Option<u64>,
    },
    /// Nobody witnessed the edit, or the evidence names more than one agent.
    Unknown,
}
impl AuthorHint {
    /// The one agent this change is attributed to, and the name to show.
    pub fn agent(&self) -> Option<(&AgentId, &str)> {
        match self {
            Self::Captured { agent, name, .. } | Self::Witnessed { agent, name } => {
                Some((agent, name.as_deref().unwrap_or(agent.as_str())))
            }
            Self::Mixed { .. } | Self::Unknown => None,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum ChangeKind {
    Added,
    Removed,
    SignatureChanged,
    BodyChanged,
    FileOnly,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DependentCount {
    pub count: u64,
    pub at_generation: Generation,
    pub complete: bool,
    pub reason: Option<CoverageReason>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CodeEdit {
    pub id: ChangeId,
    pub pointer: CodePointer,
    pub symbol: Option<SymbolId>,
    pub kind: ChangeKind,
    pub baseline_reset: bool,
    pub previous_hash: Option<ContentHash>,
    pub author: AuthorHint,
    /// When the index observed the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_unix_ms: Option<i64>,
    pub dependents: DependentCount,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum BulkReason {
    HeadChange,
    FilesystemBurst,
    IgnoreReconcile,
    WatchReconcile,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BulkChange {
    pub id: ChangeId,
    pub reason: BulkReason,
    pub files: u64,
    pub semantic_changes: Option<u64>,
    pub sample_paths: Vec<RelativePath>,
    pub complete: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum CodeChange {
    Edit(Box<CodeEdit>),
    Bulk(BulkChange),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum SurfaceAtlasState {
    NotBuilt,
    Disabled,
    Absent,
    Updating,
    Ready,
    Unreadable,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OutlineSymbol {
    pub id: SymbolId,
    pub parent: Option<SymbolId>,
    pub name: String,
    pub kind: SymbolKind,
    pub span: Span,
    /// Its fields or enum values, which have no entry of their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<MemberNames>,
}
/// The first fields or enum values of a type, and how many it has.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MemberNames {
    pub names: Vec<String>,
    pub total: u32,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Outline {
    pub file: CodePointer,
    /// The path is a link: found by its name and never followed, so nothing
    /// is listed below it and nothing is missing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub link: bool,
    pub language: Option<Language>,
    pub coverage: FileCoverage,
    pub symbols: Vec<OutlineSymbol>,
    pub records: Vec<RecordHit>,
    pub complete: bool,
    pub next: Option<AtlasCursor>,
}

mod coverage;
pub use coverage::*;
mod query;
pub use query::*;
mod inspect;
pub use inspect::*;
mod orientation;
pub use orientation::*;
mod records;
pub use records::*;
mod search;
pub use search::*;
mod trace;
pub use trace::*;
mod validation;
pub use validation::Validate;
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResumeRequest {
    pub viewer: AgentId,
    pub saved_cursor: Option<AtlasCursor>,
    pub cursor_revision: u64,
    pub recently_edited_symbols: Vec<SymbolId>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum ResumeCodeState {
    Available,
    Zero,
    NeverIndexed,
    Disabled,
    Unreadable,
    BaselineGap,
    Updating,
    BudgetExceeded,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ResumeOfferId(pub [u8; 16]);
wire_id!(ResumeOfferId, 16, "^[0-9a-f]{32}$");
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum ResumeChange {
    File {
        pointer: CodePointer,
        kinds: Vec<ChangeKind>,
        changes: u64,
        author: AuthorHint,
        dependents: DependentCount,
        late_attribution: bool,
        baseline_reset: bool,
    },
    Bulk(BulkChange),
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ResumeAdvance {
    pub offer: ResumeOfferId,
    pub expected_cursor: Option<AtlasCursor>,
    pub expected_revision: u64,
    pub next_cursor: AtlasCursor,
    pub fence: Generation,
}
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub enum ResumeCursorCommit {
    Applied { revision: u64 },
    AlreadyApplied { revision: u64 },
    Stale { actual_revision: u64 },
}
/// Model-visible status; private delivery/CAS controls are never serialized here.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ResumeCodeStatus {
    pub state: ResumeCodeState,
    pub complete: bool,
    /// None means the omitted count is unknown, never zero.
    pub omitted: Option<u64>,
    pub unattributed_omitted: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted_since: Option<AtlasCursor>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ResumeCode {
    pub index: IndexSummary,
    pub state: ResumeCodeState,
    /// The surface's $.code_changes array, never a pre-rendered string.
    pub items: Vec<ResumeChange>,
    pub omitted: Option<u64>,
    pub unattributed_omitted: Option<u64>,
    pub complete: bool,
    /// Lossless explicit changes retrieval starts here, independently of digest delivery.
    pub omitted_since: Option<AtlasCursor>,
    pub advance: Option<ResumeAdvance>,
    pub diagnostic: Option<ErrorBody>,
}

/// Shared pure constructors/decoders. Validate supplies the common ingress
/// implementation; scoped cursor payload checks remain with the query reader.
pub trait AtlasValidation {
    fn relative_path(&self, value: String) -> crate::Result<RelativePath>;
    fn query_text(&self, value: String) -> crate::Result<QueryText>;
    fn cursor(&self, value: String) -> crate::Result<AtlasCursor>;
    fn query_budget(&self, results: u16, bytes: u32) -> crate::Result<QueryBudget>;
    fn selector(&self, value: SymbolSelector) -> crate::Result<SymbolSelector>;
}

/// Borrow the validated UTF-8 spelling without creating another text domain.
pub trait AtlasText {
    fn as_str(&self) -> &str;
}
