//! The closed wave-one DTOs. Surface adapters supply authority and entropy separately.
use crate::commit::{MessageSend, WorkingStateSet};
use schemars::JsonSchema;
use se_config::config_policy::Provider;
use se_types::{
    Cursor, Detail, IdempotencyKey, MESSAGE_BODY_MAX_BYTES, Result, SeError,
    WORKING_STATE_MAX_BYTES, details,
};
use serde::{Deserialize, Serialize};

pub trait Validate {
    fn validate(&self) -> Result<()>;
}
pub fn bounded(field: &str, value: &str, maximum: usize, allow_empty: bool) -> Result<()> {
    if value.len() > maximum {
        return Err(SeError::too_large(field, maximum, value.len()));
    }
    if value.contains('\0') || (!allow_empty && value.is_empty()) {
        return Err(SeError::invalid(field, "bounded UTF-8 text without NUL"));
    }
    Ok(())
}

/// Maximum UTF-8 byte length for a saved agent role.
pub const MAX_ROLE_BYTES: usize = 512;

/// Validate a saved agent role: single-line bounded UTF-8 text without control,
/// BiDi, or invisible characters. Leading/trailing spaces are trimmed before
/// checking emptiness.
pub fn role(field: &str, value: &str, allow_empty: bool) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(SeError::invalid(
            field,
            "non-empty single-line role text (at most 512 bytes)",
        ));
    }
    if trimmed.len() > MAX_ROLE_BYTES {
        return Err(SeError::too_large(field, MAX_ROLE_BYTES, trimmed.len()));
    }
    if trimmed.contains('\0') || se_types::terminal::line(trimmed) != trimmed {
        return Err(SeError::invalid(
            field,
            "single-line UTF-8 text without control, BiDi, or invisible characters",
        ));
    }
    Ok(())
}
pub fn name(field: &str, value: &str) -> Result<()> {
    bounded(field, value, 64, false)?;
    if !value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
    {
        return Err(SeError::invalid(
            field,
            "1..64 ASCII name characters, starting with a letter or digit",
        ));
    }
    Ok(())
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MetaVersion {}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MetaHelp {
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub all: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MetaSchema {
    pub op: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectMove {
    /// The folder the repository now lives in; verified against the git
    /// identity recorded at `se init` before any revision is proposed.
    pub root: String,
    pub idempotency_key: IdempotencyKey,
}
impl Validate for ProjectMove {
    fn validate(&self) -> Result<()> {
        bounded("root", &self.root, 4096, false)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectInit {
    /// Native provider choice or named declarative ACP harness, saved with this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub repo: Option<String>,
    /// Canonical native repository root supplied by the CLI adapter for lossless
    /// live registration (preserving non-UTF-8 Unix paths over IPC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_root: Option<se_types::NativePath>,
    pub name: Option<String>,
    /// Validated project name resolved by the CLI adapter (explicit or derived).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_name: Option<String>,
    #[serde(default = "main_agent")]
    pub agent: String,
    pub provider: Option<Provider>,
    pub model: Option<String>,
    /// What the first agent may do unattended; absent keeps its provider's profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<se_config::config_policy::Preset>,
    /// Named permission profile for the initial agent only, without changing home defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Make the initial agent eligible for owner-approved external seat leases.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external: bool,
    /// Skip configuring provider MCP settings (`claude mcp add` / `codex mcp add`).
    #[serde(default, skip_serializing_if = "ProviderMcpSetup::is_configure")]
    pub no_provider_mcp: ProviderMcpSetup,
    /// Register the project and initial agent without creating or modifying home `config.toml`.
    #[serde(default, skip_serializing_if = "HomeConfigWrite::is_write")]
    pub no_config_write: HomeConfigWrite,
    #[serde(default)]
    pub launch: bool,
    #[serde(default)]
    pub adopt: bool,
    pub idempotency_key: IdempotencyKey,
}
/// Whether `se init` configures or skips provider MCP settings (`claude mcp add` / `codex mcp add`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProviderMcpSetup {
    #[default]
    Configure,
    Skip,
}
impl ProviderMcpSetup {
    pub fn from_skip(skip: bool) -> Self {
        if skip { Self::Skip } else { Self::Configure }
    }
    pub fn is_configure(&self) -> bool {
        matches!(self, Self::Configure)
    }
}
impl Serialize for ProviderMcpSetup {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bool(matches!(self, Self::Skip))
    }
}
impl<'de> Deserialize<'de> for ProviderMcpSetup {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        bool::deserialize(d).map(Self::from_skip)
    }
}
impl JsonSchema for ProviderMcpSetup {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ProviderMcpSetup".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "boolean"})
    }
}
/// Whether `se init` may create/update home `config.toml` or leaves it untouched.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HomeConfigWrite {
    #[default]
    Write,
    Skip,
}
impl HomeConfigWrite {
    pub fn from_skip(skip: bool) -> Self {
        if skip { Self::Skip } else { Self::Write }
    }
    pub fn is_write(&self) -> bool {
        matches!(self, Self::Write)
    }
    pub fn is_skip(&self) -> bool {
        matches!(self, Self::Skip)
    }
}
impl Serialize for HomeConfigWrite {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_bool(self.is_skip())
    }
}
impl<'de> Deserialize<'de> for HomeConfigWrite {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        bool::deserialize(d).map(Self::from_skip)
    }
}
impl JsonSchema for HomeConfigWrite {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "HomeConfigWrite".into()
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type": "boolean"})
    }
}
impl ProjectInit {
    /// Requested initial-agent permission profile from `--profile` or `--preset`.
    pub fn requested_profile(&self) -> Option<&str> {
        self.profile
            .as_deref()
            .or_else(|| self.preset.map(se_config::config_policy::Preset::name))
    }
}
fn main_agent() -> String {
    "main".into()
}
/// Whether a status answers for its selected project or for the whole home; a
/// boolean on the wire.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
pub enum StatusScope {
    #[default]
    Selected,
    All,
}
impl From<bool> for StatusScope {
    fn from(all: bool) -> Self {
        match all {
            true => Self::All,
            false => Self::Selected,
        }
    }
}
impl From<StatusScope> for bool {
    fn from(scope: StatusScope) -> Self {
        scope == StatusScope::All
    }
}
impl StatusScope {
    fn is_selected(&self) -> bool {
        *self == Self::Selected
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectStatus {
    /// Summarize every registered project, a page at a time. Owner only, and
    /// without a project selector.
    #[serde(
        default,
        rename = "all",
        skip_serializing_if = "StatusScope::is_selected"
    )]
    #[schemars(with = "bool")]
    pub scope: StatusScope,
    /// With `all`: continue after the page whose `next` this is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
    /// With `all`: most projects in this page, 1 to 100 (the default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Re-scan the working tree instead of using a watched observation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh: bool,
    /// Return only a watched observation; the caller supplies any fresh fallback.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub watch_only: bool,
    /// Include retired temporary agents in the status roster.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_temp: bool,
}
impl ProjectStatus {
    pub fn is_all(&self) -> bool {
        self.scope == StatusScope::All
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkingStateGet {
    #[serde(skip)]
    #[schemars(skip)]
    pub owner_agent: Option<se_types::AgentId>,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MessageView {
    #[default]
    Unread,
    All,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MessageBox {
    #[default]
    Inbox,
    Sent,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageList {
    #[serde(skip)]
    #[schemars(skip)]
    pub cli_list: bool,
    #[serde(default)]
    pub view: MessageView,
    #[serde(default, rename = "box")]
    pub mailbox: MessageBox,
    pub from: Option<String>,
    pub kind: Option<crate::commit::MessageKind>,
    #[serde(default)]
    pub full: bool,
    #[serde(default = "page_limit")]
    pub limit: u16,
    pub preview_chars: Option<u16>,
    pub cursor: Option<Cursor>,
    /// Read the page newest-first; the cursor continues toward the oldest message.
    #[serde(default)]
    pub newest: bool,
    #[serde(skip)]
    #[schemars(skip)]
    pub owner_to: Option<String>,
}
fn page_limit() -> u16 {
    20
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeUp {
    #[serde(default)]
    pub foreground: bool,
    /// Refuse with `needs-migration`, before any file changes, when starting
    /// this build's host would upgrade the store's schema.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_migrate: bool,
    pub idempotency_key: IdempotencyKey,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeDown {
    pub idempotency_key: IdempotencyKey,
    /// Refuse with `state-conflict` unless the running host has this
    /// generation, so a host started since the caller looked is left alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
    /// Refuse with `state-conflict`, naming each one, while any agent,
    /// external seat or pending claim is live in the host.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub if_idle: bool,
}
impl RuntimeUp {
    pub fn migration(&self) -> se_store::MigrationPolicy {
        if self.no_migrate {
            se_store::MigrationPolicy::Refuse
        } else {
            se_store::MigrationPolicy::Upgrade
        }
    }
}
impl RuntimeDown {
    /// Stop whatever host runs, and everything in it.
    pub fn unconditional(idempotency_key: IdempotencyKey) -> Self {
        Self {
            idempotency_key,
            expected_generation: None,
            if_idle: false,
        }
    }
    pub fn is_conditional(&self) -> bool {
        self.if_idle || self.expected_generation.is_some()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Uninstall {
    pub idempotency_key: IdempotencyKey,
    #[serde(default)]
    pub yes: bool,
}

impl Validate for MetaVersion {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}
impl Validate for MetaHelp {
    fn validate(&self) -> Result<()> {
        if self.path.len() > 8 {
            return Err(SeError::invalid(
                "help path",
                "at most eight registered command components",
            ));
        }
        for part in &self.path {
            bounded("help path", part, 64, false)?;
        }
        Ok(())
    }
}
impl Validate for MetaSchema {
    fn validate(&self) -> Result<()> {
        if let Some(op) = &self.op {
            bounded("operation", op, 128, false)?;
        }
        Ok(())
    }
}
impl Validate for ProjectStatus {
    fn validate(&self) -> Result<()> {
        if !self.is_all() && (self.cursor.is_some() || self.limit.is_some()) {
            return Err(SeError::invalid(
                "status page",
                "cursor and limit page through every project, so add --all (\"all\": true)",
            ));
        }
        if self
            .limit
            .is_some_and(|limit| !(1..=MAX_STATUS_PROJECTS).contains(&limit))
        {
            return Err(SeError::invalid("limit", "1..100 projects per page"));
        }
        Ok(())
    }
}
/// Most projects one all-project status page summarizes, and its default.
pub const MAX_STATUS_PROJECTS: u32 = 100;
impl Validate for WorkingStateGet {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}
impl Validate for ProjectInit {
    fn validate(&self) -> Result<()> {
        if let Some(harness) = &self.harness {
            se_config::config_policy::harness::validate_name(harness)?;
            if self.adopt && !matches!(harness.as_str(), "claude" | "codex") {
                return Err(SeError::invalid(
                    "harness",
                    "adoption supports the claude and codex native choices; protocol descriptors launch managed sessions",
                ));
            }
        }
        if let Some(repo) = &self.repo {
            bounded("repo", repo, 32768, false)?;
        }
        if let Some(value) = &self.name {
            name("name", value)?;
        }
        if let Some(value) = &self.resolved_name {
            name("resolved_name", value)?;
        }
        name("agent", &self.agent)?;
        if let Some(model) = &self.model {
            bounded("model", model, 128, false)?;
        }
        if self.no_config_write.is_skip() && self.preset.is_some() {
            return Err(SeError::new(se_types::Detail::UsageConflictingFlags(
                se_types::details::UsageConflictingFlags {
                    flags: vec!["--no-config-write".into(), "--preset".into()],
                },
            )));
        }
        if let Some(profile) = &self.profile {
            bounded("profile", profile, 64, false)?;
            if self.preset.is_some_and(|preset| preset.name() != profile) {
                return Err(SeError::invalid(
                    "init profile",
                    "either --preset or --profile, or matching values, not conflicting ones",
                ));
            }
        }
        Ok(())
    }
}
impl Validate for MessageSend {
    fn validate(&self) -> Result<()> {
        if self.to.is_none() {
            if !matches!(
                self.kind,
                crate::commit::MessageKind::Question
                    | crate::commit::MessageKind::Blocker
                    | crate::commit::MessageKind::Done
            ) || self.reply_to.is_some()
                || self.work.is_some()
            {
                return Err(SeError::invalid(
                    "to",
                    "a recipient, or omit it for a crew question, blocker, or done report",
                ));
            }
        } else if let Some(to) = &self.to {
            bounded("to", to, 512, false)?;
        }
        bounded("body", &self.body, MESSAGE_BODY_MAX_BYTES, false)?;
        match (self.to.as_deref(), &self.work) {
            (Some("floor"), Some(work)) => {
                work.validate()?;
                if matches!(self.kind, crate::commit::MessageKind::Finding)
                    != matches!(work.action, se_types::WorkAction::Finding)
                {
                    return Err(SeError::invalid(
                        "floor finding",
                        "kind finding paired with work.action finding",
                    ));
                }
            }
            (Some("floor"), None) => {
                return Err(SeError::invalid(
                    "floor message",
                    "work.action and 1..20 work.addressees",
                ));
            }
            (_, Some(_)) => {
                return Err(SeError::invalid(
                    "work",
                    "a floor target; direct messages use their recipient and kind",
                ));
            }
            (_, None) => {}
        }
        if self.supersedes.is_some() && self.work.is_some() {
            return Err(SeError::invalid(
                "supersedes",
                "a direct message only; floor work mail cannot be replaced this way",
            ));
        }
        if self.refs.len() > 20 {
            return Err(SeError::invalid("refs", "at most 20 event ids"));
        }
        for reference in &self.refs {
            // Historical custom spellings need the admitted snapshot dictionary.
            bounded("reference", reference, 512, false)?;
        }
        Ok(())
    }
}
impl Validate for WorkingStateSet {
    fn validate(&self) -> Result<()> {
        bounded("text", &self.text, WORKING_STATE_MAX_BYTES, true)?;
        if matches!(self.expect, crate::commit::ExpectedRevision::Revision(0)) {
            return Err(SeError::invalid(
                "expect",
                "a positive entity revision or absent",
            ));
        }
        Ok(())
    }
}
impl Validate for MessageList {
    fn validate(&self) -> Result<()> {
        if !(1..=100).contains(&self.limit) {
            return Err(SeError::invalid("limit", "1..100"));
        }
        if self.preview_chars.is_some_and(|n| n > 4000) {
            return Err(SeError::invalid("preview_chars", "0..4000"));
        }
        if self.full && self.preview_chars.is_some() {
            return Err(SeError::new(Detail::UsageConflictingFlags(
                details::UsageConflictingFlags {
                    flags: vec!["full".into(), "preview_chars".into()],
                },
            )));
        }
        if let Some(from) = &self.from {
            bounded("from", from, 512, false)?;
        }
        if let Some(to) = &self.owner_to {
            bounded("to", to, 512, false)?;
        }
        Ok(())
    }
}
macro_rules! keyed { ($($ty:ty),+) => { $(impl Validate for $ty { fn validate(&self)->Result<()> { Ok(()) } })+ }; }
keyed!(RuntimeUp, RuntimeDown, Uninstall);

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorktreeRemove {
    pub path: String,
    #[serde(default)]
    pub force: bool,
}
impl Validate for WorktreeRemove {
    fn validate(&self) -> Result<()> {
        if self.path.trim().is_empty() || self.path.contains('\0') || self.path.len() > 4096 {
            return Err(SeError::invalid(
                "worktree path",
                "a non-empty local path without NUL bytes (at most 4096 bytes)",
            ));
        }
        Ok(())
    }
}
