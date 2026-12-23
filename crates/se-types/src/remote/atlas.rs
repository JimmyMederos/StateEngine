//! Closed read-only remote Atlas query/response wire values.
//! Only these read-only query families exist here; status, reindex,
//! hooks, and writes are structurally absent.
use super::{REMOTE_FRAME_BYTES, RemoteResponse};
use crate::{
    Page, ProjectId, Read, Result, SeError,
    code::{
        ATLAS_FIND_PAGE, ATLAS_LIST_PAGE, ATLAS_OUTLINE_PAGE, ATLAS_TRACE_DEPTH, ATLAS_TRACE_PAGE,
        Answer, AtlasCursor, AtlasFormat, AtlasTarget, AtlasValidation as _, ChangeBaseline,
        CoChanged, CodeChange, DiffScope, Impact, InspectFocus, InspectSection, Language, Outline,
        QueryText, ReferenceHit, ReferenceKind, RelativePath, RepoCoverage, RepoMap, RootId,
        SearchKind, SearchMode, SearchOrder, SearchResults, SymbolSelector, Trace,
        Validate as AtlasValidate,
    },
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Maximum caller `byte_budget` for a remote Atlas query (48 KiB), leaving
/// envelope headroom inside `REMOTE_REQUEST_BUDGET_BYTES` (64 KiB) and keeping
/// compact typed-pointer metadata well inside `REMOTE_FRAME_BYTES` (256 KiB).
pub const REMOTE_ATLAS_MAX_BUDGET_BYTES: u32 = 49_152;
/// Smallest whole budget accepted by remote `inspect` (all four sections).
pub const REMOTE_ATLAS_INSPECT_MIN_BYTES: u32 = 8_192;

/// Upper bound on encoded JSON bytes for a `RemoteAtlasResult` wire reply.
/// Bounded by the real paired SSH frame headroom (`REMOTE_FRAME_BYTES - 4096`
/// = 258,048 bytes) rather than a small multiple of `byte_budget`, because
/// compact typed-pointer JSON (especially high-fanout `impact`) can run ~7-12x
/// larger on the wire than its compact rendered text while still fitting
/// strictly inside `REMOTE_FRAME_BYTES` (256 KiB).
pub const REMOTE_ATLAS_WIRE_CAP_BYTES: u32 = (REMOTE_FRAME_BYTES - 4_096) as u32;

pub fn remote_atlas_wire_cap() -> u32 {
    REMOTE_ATLAS_WIRE_CAP_BYTES
}

fn default_bytes() -> u32 {
    16_384
}
fn default_search_kind() -> SearchKind {
    SearchKind::All
}
fn default_depth() -> u8 {
    2
}
fn yes() -> bool {
    true
}

/// Shared options carried on every read-only remote Atlas query.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasOptions {
    /// Select one registered worktree when the destination project has several.
    #[serde(default)]
    pub root: Option<RootId>,
    #[serde(default)]
    pub cursor: Option<AtlasCursor>,
    /// Page size; defaults: find 20, refs/impact/changes 50, trace 200, outline 300.
    /// Inspect applies it as every section's cap.
    #[serde(default)]
    pub limit: Option<u16>,
    /// Maximum answer bytes (1024..=49152; inspect requires 8192..=49152).
    #[serde(default = "default_bytes")]
    pub byte_budget: u32,
    #[serde(default)]
    pub format: AtlasFormat,
    #[serde(default)]
    pub explain: bool,
    /// Exit 2 (or MCP `isError: true`) whenever the answer is incomplete or stale.
    #[serde(default)]
    pub require_complete: bool,
}

impl RemoteAtlasOptions {
    fn validate_budget(&self, (default, max): (u16, u16), min_bytes: u32) -> Result<()> {
        let limit = self.limit.unwrap_or(default);
        if !(min_bytes..=REMOTE_ATLAS_MAX_BUDGET_BYTES).contains(&self.byte_budget) {
            return Err(SeError::invalid(
                "remote Atlas byte_budget",
                &format!(
                    "{min_bytes}..={REMOTE_ATLAS_MAX_BUDGET_BYTES} UTF-8 bytes (remote Atlas caps answers at {REMOTE_ATLAS_MAX_BUDGET_BYTES} bytes to fit the paired SSH frame; narrow the query or request a smaller byte_budget)"
                ),
            ));
        }
        if !(1..=max).contains(&limit) {
            return Err(SeError::invalid(
                "remote Atlas limit",
                &format!("1..={max} rows"),
            ));
        }
        Ok(())
    }
}

/// Discriminant for matching a `RemoteAtlasBody` reply against its request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteAtlasKind {
    Find,
    Inspect,
    Refs,
    Impact,
    Outline,
    Map,
    Changes,
    Trace,
    Coverage,
}

impl std::fmt::Display for RemoteAtlasKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Find => "find",
            Self::Inspect => "inspect",
            Self::Refs => "refs",
            Self::Impact => "impact",
            Self::Outline => "outline",
            Self::Map => "map",
            Self::Changes => "changes",
            Self::Trace => "trace",
            Self::Coverage => "coverage",
        })
    }
}

impl RemoteAtlasKind {
    /// Kinds a paired host may be too old to read. It cannot say so: a host
    /// drops the connection of a request it cannot decode.
    pub fn may_be_unknown(self) -> bool {
        matches!(self, Self::Trace | Self::Coverage)
    }
}

fn diff_flag<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Spelling {
        Flag(bool),
        Base(String),
    }
    Ok(match Option::<Spelling>::deserialize(deserializer)? {
        None | Some(Spelling::Flag(false)) => None,
        Some(Spelling::Flag(true)) => Some("HEAD".to_owned()),
        Some(Spelling::Base(base)) => Some(base),
    })
}

/// Closed read-only query families supported over paired SSH.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteAtlasQuery {
    Find {
        query: QueryText,
        #[serde(default = "default_search_kind")]
        search_kind: SearchKind,
        #[serde(default)]
        paths: Vec<RelativePath>,
        #[serde(default)]
        languages: Vec<Language>,
        #[serde(default)]
        mode: Option<SearchMode>,
        #[serde(default)]
        order: SearchOrder,
        #[serde(default)]
        full: bool,
        #[serde(default)]
        regex: bool,
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    Inspect {
        target: AtlasTarget,
        #[serde(default)]
        section: Option<InspectSection>,
        #[serde(default = "yes")]
        include_body: bool,
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    Refs {
        target: AtlasTarget,
        #[serde(default)]
        kinds: Vec<ReferenceKind>,
        #[serde(default = "yes")]
        include_name_only: bool,
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    Impact {
        #[serde(default)]
        target: Option<AtlasTarget>,
        #[serde(default, deserialize_with = "diff_flag")]
        diff: Option<String>,
        #[serde(default = "default_depth")]
        depth: u8,
        #[serde(default)]
        include_name_only: bool,
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    Outline {
        path: RelativePath,
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    Map {
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    Changes {
        since: ChangeBaseline,
        #[serde(default)]
        paths: Vec<RelativePath>,
        #[serde(default)]
        languages: Vec<Language>,
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    /// Both ends for the ways between them, `to` alone for callers, `from`
    /// alone for calls.
    Trace {
        #[serde(default)]
        from: Option<AtlasTarget>,
        #[serde(default)]
        to: Option<AtlasTarget>,
        #[serde(default)]
        depth: Option<u8>,
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
    Coverage {
        #[serde(flatten)]
        options: RemoteAtlasOptions,
    },
}

impl JsonSchema for RemoteAtlasQuery {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("RemoteAtlasQuery")
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "object",
            "required": ["kind"],
            "additionalProperties": false,
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["find", "inspect", "refs", "impact", "outline", "map", "changes", "trace", "coverage"],
                    "description": "Read-only Atlas query family."
                },
                "query": { "type": "string", "description": "find: search query text or regex." },
                "search_kind": {
                    "type": "string",
                    "enum": ["all", "code", "symbol", "text", "path"],
                    "description": "find: search domain (default all; searches repository code, symbols, text, and paths only; project records are excluded)."
                },
                "target": { "description": "inspect/refs/impact: symbol name, path, path:line, or structured AtlasTarget." },
                "from": { "description": "trace: where the calls start, spelled like target; alone, lists what it calls." },
                "to": { "description": "trace: where the calls end; alone, lists who calls it." },
                "path": { "type": "string", "description": "outline: registered relative file path." },
                "since": { "description": "changes: duration (e.g. 10m), ISO UTC time, commit SHA, cursor, or Unix ms." },
                "diff": {
                    "anyOf": [{"type": "boolean"}, {"type": "string"}, {"type": "null"}],
                    "description": "impact: true (HEAD) or base revision for working-tree diff impact."
                },
                "section": { "type": "string", "enum": ["outline", "refs", "impact", "changes"], "description": "inspect: single section to return or page." },
                "include_body": { "type": "boolean", "description": "inspect: include definition body (default true)." },
                "depth": { "type": "integer", "minimum": 1, "maximum": ATLAS_TRACE_DEPTH, "description": "impact: hop depth 1..3 (default 2). trace: calls followed from one end alone, 1..8 (default 2)." },
                "kinds": { "type": "array", "items": { "type": "string" }, "description": "refs: reference kinds filter." },
                "include_name_only": { "type": "boolean", "description": "refs/impact: include unresolved name-only matches." },
                "paths": { "type": "array", "items": { "type": "string" }, "description": "find/changes: relative path prefixes (max 32)." },
                "languages": { "type": "array", "items": { "type": "string" }, "description": "find/changes: languages to keep, by name (rust, ruby, c++)." },
                "mode": { "type": "string", "enum": ["exact", "literal", "phrase", "broad", "related"], "description": "find: search mode." },
                "order": { "type": "string", "enum": ["relevance", "recency"], "description": "find: reserved ranking order." },
                "full": { "type": "boolean", "description": "find: include surrounding code lines (max 12 KiB)." },
                "regex": { "type": "boolean", "description": "find: live-source regular expression." },
                "root": { "type": "string", "description": "Registered worktree RootId when project has several." },
                "cursor": { "type": "string", "description": "Continuation cursor from previous find/refs/changes page." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 2000, "description": "Page row cap." },
                "byte_budget": { "type": "integer", "minimum": 1024, "maximum": 49152, "default": 16384, "description": "Max answer bytes (1024..=49152; inspect >= 8192)." },
                "format": { "type": "string", "enum": ["compact", "json"], "default": "compact" },
                "explain": { "type": "boolean", "description": "find: include hit signal and rank explanation." },
                "require_complete": { "type": "boolean", "description": "Return error/exit 2 if answer is incomplete or stale." }
            }
        })
    }
}

impl RemoteAtlasQuery {
    pub fn kind(&self) -> RemoteAtlasKind {
        match self {
            Self::Find { .. } => RemoteAtlasKind::Find,
            Self::Inspect { .. } => RemoteAtlasKind::Inspect,
            Self::Refs { .. } => RemoteAtlasKind::Refs,
            Self::Impact { .. } => RemoteAtlasKind::Impact,
            Self::Outline { .. } => RemoteAtlasKind::Outline,
            Self::Map { .. } => RemoteAtlasKind::Map,
            Self::Changes { .. } => RemoteAtlasKind::Changes,
            Self::Trace { .. } => RemoteAtlasKind::Trace,
            Self::Coverage { .. } => RemoteAtlasKind::Coverage,
        }
    }

    pub fn options(&self) -> &RemoteAtlasOptions {
        match self {
            Self::Find { options, .. }
            | Self::Inspect { options, .. }
            | Self::Refs { options, .. }
            | Self::Impact { options, .. }
            | Self::Outline { options, .. }
            | Self::Map { options }
            | Self::Changes { options, .. }
            | Self::Trace { options, .. }
            | Self::Coverage { options } => options,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Find {
                search_kind,
                paths,
                languages,
                options,
                ..
            } => {
                validate_search_kind(*search_kind)?;
                validate_scope(paths, languages)?;
                options.validate_budget(ATLAS_FIND_PAGE, 1024)
            }
            Self::Inspect {
                target,
                section,
                options,
                ..
            } => validate_inspect(target, *section, options),
            Self::Refs {
                target,
                kinds,
                options,
                ..
            } => {
                if kinds.len() > 5 {
                    return Err(SeError::invalid(
                        "remote Atlas refs kinds",
                        "at most five reference kinds",
                    ));
                }
                validate_target(target)?;
                options.validate_budget(ATLAS_LIST_PAGE, 1024)
            }
            Self::Impact {
                target,
                diff,
                depth,
                options,
                ..
            } => validate_impact(target.as_ref(), diff.as_deref(), *depth, options),
            Self::Outline { options, .. } => {
                if options.cursor.is_some() {
                    return Err(SeError::invalid(
                        "remote Atlas outline cursor",
                        "no cursor: outline answers one page",
                    ));
                }
                options.validate_budget(ATLAS_OUTLINE_PAGE, 1024)
            }
            Self::Map { options } => validate_whole(
                options,
                "remote Atlas map paging",
                "no cursor or limit; the map is one bounded digest",
            ),
            Self::Trace {
                from,
                to,
                depth,
                options,
            } => validate_trace(from.as_ref(), to.as_ref(), *depth, options),
            Self::Coverage { options } => validate_whole(
                options,
                "remote Atlas coverage paging",
                "no cursor or limit; raise byte_budget to list more names",
            ),
            Self::Changes {
                paths,
                languages,
                options,
                ..
            } => {
                validate_scope(paths, languages)?;
                options.validate_budget(ATLAS_LIST_PAGE, 1024)
            }
        }
    }
}

fn validate_inspect(
    target: &AtlasTarget,
    section: Option<InspectSection>,
    options: &RemoteAtlasOptions,
) -> Result<()> {
    validate_target(target)?;
    if options.cursor.is_some()
        && !matches!(
            section,
            Some(InspectSection::Refs | InspectSection::Changes)
        )
    {
        return Err(SeError::invalid(
            "remote Atlas inspect cursor",
            "section \"refs\" or \"changes\" alongside cursor",
        ));
    }
    options.validate_budget(ATLAS_LIST_PAGE, REMOTE_ATLAS_INSPECT_MIN_BYTES)
}

fn validate_impact(
    target: Option<&AtlasTarget>,
    diff: Option<&str>,
    depth: u8,
    options: &RemoteAtlasOptions,
) -> Result<()> {
    if !(1..=3).contains(&depth) {
        return Err(SeError::invalid("impact depth", "1..3"));
    }
    if options.cursor.is_some() {
        return Err(SeError::invalid(
            "remote Atlas impact cursor",
            "no cursor: impact answers one page",
        ));
    }
    match (target, diff) {
        (Some(target), None) => validate_target(target)?,
        (None, Some(base)) => validate_diff_base(base)?,
        (Some(_), Some(_)) => {
            return Err(SeError::invalid(
                "remote Atlas impact target together with diff",
                "either a target or a diff base for the changed files, not both",
            ));
        }
        (None, None) => {
            return Err(SeError::invalid(
                "remote Atlas impact target",
                "a symbol name, file path or path and line, or a diff base",
            ));
        }
    }
    options.validate_budget(ATLAS_LIST_PAGE, 1024)
}

/// An answer that is never paged.
fn validate_whole(options: &RemoteAtlasOptions, field: &str, expected: &str) -> Result<()> {
    if options.cursor.is_some() || options.limit.is_some() {
        return Err(SeError::invalid(field, expected));
    }
    options.validate_budget(ATLAS_LIST_PAGE, 1024)
}

fn validate_trace(
    from: Option<&AtlasTarget>,
    to: Option<&AtlasTarget>,
    depth: Option<u8>,
    options: &RemoteAtlasOptions,
) -> Result<()> {
    if options.cursor.is_some() {
        return Err(SeError::invalid(
            "remote Atlas trace cursor",
            "no cursor: a trace is one answer",
        ));
    }
    if from.is_none() && to.is_none() {
        return Err(SeError::invalid(
            "remote Atlas trace ends",
            "from, to or both: a function, Type::method, path or path:line",
        ));
    }
    if depth.is_some_and(|depth| !(1..=ATLAS_TRACE_DEPTH).contains(&depth)) {
        return Err(SeError::invalid(
            "remote Atlas trace depth",
            &format!("1..{ATLAS_TRACE_DEPTH}"),
        ));
    }
    for end in from.into_iter().chain(to) {
        validate_target(end)?;
    }
    options.validate_budget(ATLAS_TRACE_PAGE, 1024)
}

fn validate_search_kind(kind: SearchKind) -> Result<()> {
    match kind {
        SearchKind::All
        | SearchKind::Code
        | SearchKind::Symbol
        | SearchKind::Text
        | SearchKind::Path => Ok(()),
        SearchKind::Message
        | SearchKind::Working
        | SearchKind::Edit
        | SearchKind::Commit
        | SearchKind::Turn => Err(SeError::invalid(
            "remote Atlas find search_kind",
            "all, code, symbol, text, or path (project records are excluded from remote Atlas queries; search repository code, symbols, text, or paths instead)",
        )),
    }
}

fn validate_scope(paths: &[RelativePath], languages: &[Language]) -> Result<()> {
    if paths.len() > 32 || languages.len() > 32 {
        return Err(SeError::invalid(
            "Atlas scope",
            "at most 32 registered relative paths and languages",
        ));
    }
    Ok(())
}

fn validate_target(target: &AtlasTarget) -> Result<()> {
    if let AtlasTarget::Symbol(selector) = target {
        let _: SymbolSelector = AtlasValidate.selector(selector.clone())?;
    }
    Ok(())
}

fn validate_diff_base(base: &str) -> Result<()> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "._/~^-".contains(c);
    if base.is_empty()
        || base.len() > 200
        || base.starts_with(['-', '/'])
        || base.contains("..")
        || !base.chars().all(allowed)
    {
        return Err(SeError::invalid(
            "Atlas impact diff base",
            "a non-empty branch, tag, commit or HEAD~N, up to 200 characters, without ranges or paths; pass HEAD for the current commit",
        ));
    }
    Ok(())
}

/// Read-only Atlas query targeting one exact destination `ProjectId`.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlas {
    pub project: ProjectId,
    pub query: RemoteAtlasQuery,
}

impl RemoteAtlas {
    pub fn validate(&self) -> Result<()> {
        self.query.validate()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasFindOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<SearchResults>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasInspectOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus: Option<InspectFocus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outline: Option<Answer<Read<Outline>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refs: Option<Answer<Read<Page<ReferenceHit>>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<Answer<Read<Impact>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<Answer<Read<Page<CodeChange>>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasRefsOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Page<ReferenceHit>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasImpactOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Impact>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<DiffScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub co_changed: Option<CoChanged>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasOutlineOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Outline>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasMapOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<RepoMap>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasChangesOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Page<CodeChange>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasTraceOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<Trace>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteAtlasCoverageOutput {
    #[serde(flatten)]
    pub answer: Answer<Read<RepoCoverage>>,
}

/// Closed typed response body matching one `RemoteAtlasQuery` variant.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RemoteAtlasBody {
    Find(RemoteAtlasFindOutput),
    Inspect(Box<RemoteAtlasInspectOutput>),
    Refs(RemoteAtlasRefsOutput),
    Impact(Box<RemoteAtlasImpactOutput>),
    Outline(RemoteAtlasOutlineOutput),
    Map(RemoteAtlasMapOutput),
    Changes(RemoteAtlasChangesOutput),
    Trace(RemoteAtlasTraceOutput),
    Coverage(RemoteAtlasCoverageOutput),
}

impl RemoteAtlasBody {
    pub fn kind(&self) -> RemoteAtlasKind {
        match self {
            Self::Find(_) => RemoteAtlasKind::Find,
            Self::Inspect(_) => RemoteAtlasKind::Inspect,
            Self::Refs(_) => RemoteAtlasKind::Refs,
            Self::Impact(_) => RemoteAtlasKind::Impact,
            Self::Outline(_) => RemoteAtlasKind::Outline,
            Self::Map(_) => RemoteAtlasKind::Map,
            Self::Changes(_) => RemoteAtlasKind::Changes,
            Self::Trace(_) => RemoteAtlasKind::Trace,
            Self::Coverage(_) => RemoteAtlasKind::Coverage,
        }
    }
}

pub type RemoteAtlasResult = RemoteResponse<RemoteAtlasBody>;
impl RemoteAtlasResult {
    pub const SCHEMA: &str = "stateengine.remote-atlas/v1";
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AgentId, ProjectId,
        remote::{RemoteScope, RemoteTarget, RemoteVerb},
    };

    fn project(n: u64) -> Result<ProjectId> {
        ProjectId::from_parts(n, [n as u8; 10])
    }

    fn agent(n: u64) -> Result<AgentId> {
        AgentId::from_parts(n, [n as u8; 10])
    }

    #[test]
    fn remote_atlas_denies_unknown_fields() -> Result<()> {
        let prj = project(1)?;
        let outer_bad = serde_json::json!({
            "project": prj,
            "query": { "kind": "map" },
            "extra": true
        });
        assert!(serde_json::from_value::<RemoteAtlas>(outer_bad).is_err());

        let inner_bad = serde_json::json!({
            "project": prj,
            "query": { "kind": "map", "bogus": 1 }
        });
        assert!(serde_json::from_value::<RemoteAtlas>(inner_bad).is_err());

        let valid = serde_json::json!({
            "project": prj,
            "query": { "kind": "map", "byte_budget": 16384 }
        });
        let parsed: RemoteAtlas = serde_json::from_value(valid)
            .map_err(|e| SeError::invalid("test parse", &e.to_string()))?;
        parsed.validate()?;
        assert_eq!(parsed.query.kind(), RemoteAtlasKind::Map);
        assert_eq!(parsed.query.options().format, AtlasFormat::Compact);
        Ok(())
    }

    #[test]
    fn remote_atlas_budget_cap_and_wire_cap() -> Result<()> {
        let prj = project(2)?;
        let ok: RemoteAtlas = serde_json::from_value(serde_json::json!({
            "project": prj,
            "query": { "kind": "map", "byte_budget": REMOTE_ATLAS_MAX_BUDGET_BYTES }
        }))
        .map_err(|e| SeError::invalid("test parse", &e.to_string()))?;
        ok.validate()?;

        let too_big: RemoteAtlas = serde_json::from_value(serde_json::json!({
            "project": prj,
            "query": { "kind": "map", "byte_budget": REMOTE_ATLAS_MAX_BUDGET_BYTES + 1 }
        }))
        .map_err(|e| SeError::invalid("test parse", &e.to_string()))?;
        let err = too_big
            .validate()
            .err()
            .ok_or_else(|| SeError::invalid("test", "expected refusal"))?;
        let err_text = err.to_string();
        assert!(err_text.contains("49152"), "{err_text}");
        assert!(
            !err_text.contains("--cursor"),
            "surface-neutral refusal must not mention CLI --cursor: {err_text}"
        );
        assert!(err_text.contains("byte_budget"), "{err_text}");

        assert_eq!(remote_atlas_wire_cap(), (REMOTE_FRAME_BYTES - 4_096) as u32);
        assert!((remote_atlas_wire_cap() as usize) < REMOTE_FRAME_BYTES);
        Ok(())
    }

    #[test]
    fn remote_atlas_refuses_record_only_search_kinds_and_small_inspect_section() -> Result<()> {
        let prj = project(3)?;
        for kind in ["message", "working", "edit", "commit", "turn"] {
            let req: RemoteAtlas = serde_json::from_value(serde_json::json!({
                "project": prj,
                "query": { "kind": "find", "query": "canary", "search_kind": kind }
            }))
            .map_err(|e| SeError::invalid("test parse", &e.to_string()))?;
            let err = req
                .validate()
                .err()
                .ok_or_else(|| SeError::invalid("test", "expected record kind refusal"))?;
            assert!(
                err.to_string().contains("project records are excluded"),
                "{kind}: {err}"
            );
        }
        for kind in ["all", "code", "symbol", "text", "path"] {
            let req: RemoteAtlas = serde_json::from_value(serde_json::json!({
                "project": prj,
                "query": { "kind": "find", "query": "canary", "search_kind": kind }
            }))
            .map_err(|e| SeError::invalid("test parse", &e.to_string()))?;
            req.validate()?;
        }

        let small_section: RemoteAtlas = serde_json::from_value(serde_json::json!({
            "project": prj,
            "query": {
                "kind": "inspect",
                "target": "SeError",
                "section": "refs",
                "byte_budget": 4096
            }
        }))
        .map_err(|e| SeError::invalid("test parse", &e.to_string()))?;
        let err = small_section
            .validate()
            .err()
            .ok_or_else(|| SeError::invalid("test", "expected inspect min budget refusal"))?;
        assert!(err.to_string().contains("8192..=49152"), "{err}");
        Ok(())
    }

    #[test]
    fn remote_trace_and_coverage_hold_their_own_limits() -> Result<()> {
        let check = |query: serde_json::Value| {
            serde_json::from_value::<RemoteAtlas>(
                serde_json::json!({ "project": project(4)?, "query": query }),
            )
            .map_err(|e| SeError::invalid("test parse", &e.to_string()))?
            .validate()
        };
        for good in [
            serde_json::json!({ "kind": "trace", "to": "open" }),
            serde_json::json!({ "kind": "trace", "from": "main", "to": "open" }),
            serde_json::json!({ "kind": "trace", "from": "main", "depth": 8, "limit": 500 }),
            serde_json::json!({ "kind": "coverage", "byte_budget": 49_152 }),
        ] {
            check(good)?;
        }
        for (bad, why) in [
            (serde_json::json!({ "kind": "trace" }), "from, to or both"),
            (
                serde_json::json!({ "kind": "trace", "to": "open", "depth": 9 }),
                "1..8",
            ),
            (
                serde_json::json!({ "kind": "trace", "to": "open", "limit": 501 }),
                "1..=500 rows",
            ),
            (
                serde_json::json!({ "kind": "trace", "to": "open", "byte_budget": 49_153 }),
                "49152",
            ),
            (
                serde_json::json!({ "kind": "coverage", "byte_budget": 49_153 }),
                "49152",
            ),
            (
                serde_json::json!({ "kind": "coverage", "limit": 5 }),
                "no cursor or limit",
            ),
        ] {
            let error = check(bad.clone())
                .err()
                .ok_or_else(|| SeError::invalid("test", &format!("{bad} must be refused")))?;
            assert!(error.to_string().contains(why), "{bad}: {error}");
        }
        Ok(())
    }

    #[test]
    fn remote_scope_allows_project_enforces_verb_and_narrow_targets() -> Result<()> {
        let prj_a = project(10)?;
        let prj_b = project(11)?;
        let ag_a = agent(12)?;

        let narrow = RemoteScope {
            targets: vec![RemoteTarget {
                project: prj_a.clone(),
                agent: ag_a.clone(),
            }],
            verbs: vec![RemoteVerb::List],
        };
        assert!(narrow.allows_project(RemoteVerb::List, &prj_a));
        assert!(!narrow.allows_project(RemoteVerb::List, &prj_b));
        assert!(!narrow.allows_project(RemoteVerb::Watch, &prj_a));

        let watch_only = RemoteScope {
            targets: Vec::new(),
            verbs: vec![RemoteVerb::Watch],
        };
        assert!(!watch_only.allows_project(RemoteVerb::List, &prj_a));

        let wildcard = RemoteScope {
            targets: Vec::new(),
            verbs: vec![RemoteVerb::List],
        };
        assert!(wildcard.allows_project(RemoteVerb::List, &prj_a));
        assert!(wildcard.allows_project(RemoteVerb::List, &prj_b));
        Ok(())
    }
}
