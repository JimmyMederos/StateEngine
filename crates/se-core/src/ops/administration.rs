//! Closed inputs for owner administration and FULL writes. Authority and allocated
//! identities are supplied separately by the admitted caller.
use super::inputs::{Validate, bounded, name};
use schemars::JsonSchema;
use se_config::config_policy::{
    ConfigFile, DelegationAllowEntry, Preset, Provider, harness::Driver,
};
use se_types::{AgentId, Cursor, Detail, IdempotencyKey, Result, SeError, details};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentCreate {
    #[serde(default, skip_serializing_if = "provider_settings_empty")]
    pub provider_settings: Box<se_types::ProviderSettings>,
    /// Native provider choice or named declarative ACP harness, saved with this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub name: String,
    pub provider: Option<Provider>,
    pub model: Option<String>,
    /// Optional named permission profile; validated against `[delegation].allow` for agent callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional saved role included in the agent's status and start instructions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Owner-only option making this agent eligible for approved external seat leases.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external: bool,
    /// Owner-only: retire this external agent once it has sat idle, with no
    /// live session, for `idle_ttl_seconds`. Requires `external`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary: bool,
    /// Idle seconds before a `temporary` agent is retired (1..=2592000, default 86400).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_seconds: Option<u64>,
    /// Owner-only: grant `agent.<ID>.can-create` in the same transaction.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub can_create: bool,
    pub idempotency_key: IdempotencyKey,
}
fn provider_settings_empty(settings: &se_types::ProviderSettings) -> bool {
    settings.is_empty()
}
impl AgentCreate {
    /// The idle lifetime of a temporary external agent, or `None` for a saved
    /// one. Call it once the caller's own authority is settled.
    pub(crate) fn idle_lifetime(&self) -> Result<Option<se_store::EphemeralSpec>> {
        if !self.temporary {
            return match self.idle_ttl_seconds {
                None => Ok(None),
                Some(_) => Err(SeError::invalid(
                    "idle_ttl_seconds",
                    "omitted unless temporary is true; only a temporary external agent expires",
                )),
            };
        }
        if !self.external {
            return Err(SeError::invalid(
                "temporary",
                "external: true beside it (--external); start a managed temporary agent with delegate.start (`se delegate --task TEXT`) instead",
            ));
        }
        let ttl_seconds = match self.idle_ttl_seconds {
            None => se_store::DEFAULT_IDLE_TTL_SECONDS,
            Some(seconds) => u32::try_from(seconds)
                .ok()
                .filter(|seconds| (1..=se_store::MAX_IDLE_TTL_SECONDS).contains(seconds))
                .ok_or_else(|| {
                    SeError::invalid("idle_ttl_seconds", "1..=2592000 seconds (30 days)")
                })?,
        };
        Ok(Some(se_store::EphemeralSpec {
            one_shot: false,
            ttl_seconds,
            idle_ttl: true,
            worktree: None,
        }))
    }
}
impl Validate for AgentCreate {
    fn validate(&self) -> Result<()> {
        name("agent name", &self.name)?;
        if let Some(harness) = &self.harness {
            se_config::config_policy::harness::validate_name(harness)?;
        }
        if let Some(model) = &self.model {
            bounded("model", model, 256, false)?;
        }
        if let Some(profile) = &self.profile {
            bounded("profile", profile, 64, false)?;
        }
        if let Some(role) = &self.role {
            super::inputs::role("role", role, false)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentRename {
    pub agent: String,
    pub name: String,
    pub idempotency_key: IdempotencyKey,
}
impl Validate for AgentRename {
    fn validate(&self) -> Result<()> {
        bounded("agent selector", &self.agent, 128, false)?;
        name("agent name", &self.name)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentConfigure {
    pub agent: String,
    /// Native provider (`claude`, `codex`, `acp`) or named ACP harness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Model override (`""` clears the saved override).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Provider reasoning effort (`""` clears the saved effort).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    /// Named permission profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Saved agent role (`""` clears the saved role).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Refuse with `state-conflict` unless the saved agent's harness matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_harness: Option<String>,
    /// Refuse with `state-conflict` unless the saved agent's model matches (`""` matches unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_model: Option<String>,
    /// Refuse with `state-conflict` unless the saved agent's permission profile matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_profile: Option<String>,
    pub idempotency_key: IdempotencyKey,
}
impl Validate for AgentConfigure {
    fn validate(&self) -> Result<()> {
        bounded("agent selector", &self.agent, 128, false)?;
        if self.harness.is_none()
            && self.model.is_none()
            && self.reasoning_effort.is_none()
            && self.profile.is_none()
            && self.role.is_none()
        {
            return Err(SeError::invalid(
                "agent.configure",
                "at least one setting to update (harness, model, reasoning_effort, profile, or role)",
            ));
        }
        if let Some(harness) = &self.harness {
            se_config::config_policy::harness::validate_name(harness)?;
        }
        if let Some(model) = &self.model
            && !model.is_empty()
        {
            bounded("model", model, 256, false)?;
        }
        if let Some(effort) = &self.reasoning_effort
            && !effort.is_empty()
        {
            bounded("reasoning_effort", effort, 64, false)?;
        }
        if let Some(profile) = &self.profile {
            bounded("profile", profile, 64, false)?;
        }
        if let Some(role) = &self.role {
            super::inputs::role("role", role, true)?;
        }
        if let Some(value) = &self.expected_harness {
            se_config::config_policy::harness::validate_name(value)?;
        }
        if let Some(value) = &self.expected_model {
            bounded("expected_model", value, 256, true)?;
            if value.chars().any(char::is_control) {
                return Err(SeError::invalid(
                    "expected_model",
                    "model name without control characters",
                ));
            }
        }
        if let Some(value) = &self.expected_profile {
            bounded("expected_profile", value, 64, false)?;
            if value.chars().any(char::is_control) {
                return Err(SeError::invalid(
                    "expected_profile",
                    "profile name without control characters",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentShow {
    pub target_agent_id: Option<AgentId>,
}
impl Validate for AgentShow {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigGet {
    pub key: String,
    #[serde(default)]
    pub origin: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigSet {
    pub key: String,
    pub value: String,
    pub idempotency_key: IdempotencyKey,
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigList {
    #[serde(default)]
    pub origin: bool,
    #[serde(default = "default_config_list_limit")]
    pub limit: u16,
    #[serde(default)]
    pub cursor: Option<Cursor>,
}
fn default_config_list_limit() -> u16 {
    100
}
impl Validate for ConfigGet {
    fn validate(&self) -> Result<()> {
        bounded("configuration key", &self.key, 1024, false)
    }
}
impl Validate for ConfigSet {
    fn validate(&self) -> Result<()> {
        bounded("configuration key", &self.key, 1024, false)?;
        bounded("configuration value", &self.value, 4096, true)
    }
}
impl Validate for ConfigList {
    fn validate(&self) -> Result<()> {
        if !(1..=500).contains(&self.limit) {
            return Err(SeError::invalid(
                "limit",
                "1..500 configuration rows per page",
            ));
        }
        Ok(())
    }
}
/// Owner registration of a protocol harness descriptor in the state home's
/// `config.toml`. The owner CLI route edits the file; the kernel never plans it.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HarnessAdd {
    /// New `[harnesses.NAME]` entry; built-in provider names are refused.
    pub name: String,
    /// Native executable that speaks ACP version 1 over standard input and output.
    pub command: String,
    /// Arguments passed to the executable without a shell.
    #[serde(default)]
    pub arguments: Vec<String>,
    /// Environment variable names the harness may read from the owner's environment.
    #[serde(default)]
    pub environment: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HarnessAddOutput {
    pub name: String,
    pub command: String,
    pub arguments: Vec<String>,
    pub environment: Vec<String>,
    /// Launch profile the new descriptor maps, from `[providers.acp].profile`.
    pub profile: String,
    /// The configuration file that now holds the descriptor.
    pub configuration: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HarnessList {}

impl Validate for HarnessList {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessEntryKind {
    Builtin,
    Configured,
    Preset,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessAvailability {
    Available,
    NotFound,
    Unavailable,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HarnessListEntry {
    pub name: String,
    pub title: String,
    pub kind: HarnessEntryKind,
    pub provider: Provider,
    pub configured: bool,
    pub status: HarnessAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_url: Option<String>,
    #[serde(flatten)]
    pub launch: HarnessLaunchView,
    /// Whether a host on this operating system and build can launch it at all,
    /// installed or not.
    pub host_supported: bool,
    /// Why not, and what to use instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_reason: Option<String>,
}

/// The rest of a harness's launch descriptor. Environment variables are listed
/// by name only; their values never leave the configuration file.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct HarnessLaunchView {
    /// The protocol StateEngine speaks to it. Absent for built-in providers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<Driver>,
    /// Added to `arguments` when the agent has a saved model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_arguments: Vec<String>,
    /// The variable that carries the saved model instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_environment: Option<String>,
    /// Variables the harness may read from the owner's environment, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment_keys: Vec<String>,
    /// What each named permission profile adds to the launch.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub permissions: BTreeMap<String, HarnessPermissionView>,
}

/// A permission profile's own launch settings for one harness.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct HarnessPermissionView {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<String>,
    /// Variables this profile sets, sorted. Their values are withheld.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environment_keys: Vec<String>,
    /// The native mode the harness must report back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct HarnessListOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    pub harnesses: Vec<HarnessListEntry>,
}

impl Validate for HarnessAdd {
    fn validate(&self) -> Result<()> {
        se_config::config_policy::harness::validate_name(&self.name)?;
        if se_types::Provider::from_id(&self.name).is_some() {
            return Err(SeError::invalid(
                "harness name",
                "a name other than a built-in provider; built-in providers need no descriptor",
            ));
        }
        bounded("harness command", &self.command, 4096, false)?;
        if self.arguments.len() > 128 || self.environment.len() > 128 {
            return Err(SeError::invalid(
                "harness descriptor",
                "at most 128 arguments and 128 environment variable names",
            ));
        }
        self.environment
            .iter()
            .try_for_each(|name| environment_name(name))
    }
}

/// `--env` names a variable the agent may read; its value stays in the
/// owner's environment and never enters `config.toml`. A rejected argument may
/// hold a secret, so a refusal never repeats it: at most a valid name before `=`.
fn environment_name(name: &str) -> Result<()> {
    use se_config::config_policy::{reserved_environment_name, valid_environment_name as valid};
    if let Some((before, _)) = name.split_once('=') {
        let shown = if valid(before) {
            format!("pass {before} without =value")
        } else {
            "pass only the variable name".to_owned()
        };
        return Err(SeError::invalid(
            "--env",
            &format!(
                "a variable name such as OPENAI_API_KEY, not NAME=value; values stay in your environment, so {shown}. The value given was not saved or shown"
            ),
        ));
    }
    if !valid(name) {
        return Err(SeError::invalid(
            "--env",
            &format!(
                "a variable name of letters, digits and underscores, at most 128 bytes; the {}-byte argument given is not one and was not saved or shown",
                name.len()
            ),
        ));
    }
    if reserved_environment_name(name) {
        return Err(SeError::invalid(
            "--env",
            &format!(
                "{name} is reserved for StateEngine's own session and machine authority and is never passed to an agent; name the agent's own variables instead"
            ),
        ));
    }
    Ok(())
}

/// The `[delegation]` settings `se config set delegation.KEY VALUE` changes.
/// The owner CLI (or the live host it forwards to) rewrites `config.toml`; the
/// kernel never plans it. Every other `[delegation]` field stays a file edit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DelegationSetting {
    /// `delegation.allow`: pairs a managed agent may create or delegate.
    Allow,
    /// `delegation.remote_allow`: pairs a paired machine may start here.
    RemoteAllow,
    /// `delegation.max_preset`: the home's permission preset ceiling.
    MaxPreset,
}

impl DelegationSetting {
    pub const KEYS: &'static str =
        "delegation.allow, delegation.remote_allow or delegation.max_preset";
    /// The same keys as the head of a longer list.
    pub const KEYS_LISTED: &'static str =
        "delegation.allow, delegation.remote_allow, delegation.max_preset";

    /// The setting a `delegation.` configuration key names.
    pub fn from_key(key: &str) -> Result<Self> {
        match key {
            "delegation.allow" => Ok(Self::Allow),
            "delegation.remote_allow" => Ok(Self::RemoteAllow),
            "delegation.max_preset" => Ok(Self::MaxPreset),
            _ => Err(SeError::new(Detail::UsageInvalidValue(
                details::UsageInvalidValue {
                    argument: "delegation setting".into(),
                    got: key.chars().flat_map(char::escape_debug).collect(),
                    expected: format!(
                        "{}; `se config get` reads the other [delegation] bounds, which change only by editing config.toml",
                        Self::KEYS
                    ),
                },
            ))),
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Allow => "delegation.allow",
            Self::RemoteAllow => "delegation.remote_allow",
            Self::MaxPreset => "delegation.max_preset",
        }
    }

    /// The field name inside the `[delegation]` table.
    pub fn field(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::RemoteAllow => "remote_allow",
            Self::MaxPreset => "max_preset",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationSet {
    pub setting: DelegationSetting,
    /// Allowlists: comma-separated `NAME` or `NAME:PROFILE` entries,
    /// or `none` (or empty) to allow nothing. `max_preset`: locked, default, full or none.
    pub value: String,
}

impl Validate for DelegationSet {
    fn validate(&self) -> Result<()> {
        bounded("configuration value", &self.value, 4096, true)?;
        self.edit().map(drop)
    }
}

/// One allowlist entry as typed: a provider or harness name whose profile
/// `config.toml` resolves, or an explicit pair. A name that is not a built-in
/// provider is a named ACP harness, which `config.toml` or the catalog must hold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AllowSpec {
    Shorthand(String),
    Explicit(DelegationAllowEntry),
}

/// The parsed change: a replacement list (empty allows nothing) or a ceiling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelegationEdit {
    Allow(Vec<AllowSpec>),
    RemoteAllow(Vec<AllowSpec>),
    MaxPreset(Option<Preset>),
}

impl DelegationSet {
    /// Parse the value for this setting, refusing malformed or duplicate entries.
    pub fn edit(&self) -> Result<DelegationEdit> {
        let value = self.value.trim();
        match self.setting {
            DelegationSetting::Allow => allow_list(self.setting, value).map(DelegationEdit::Allow),
            DelegationSetting::RemoteAllow => {
                allow_list(self.setting, value).map(DelegationEdit::RemoteAllow)
            }
            DelegationSetting::MaxPreset => match value {
                "none" | "" => Ok(DelegationEdit::MaxPreset(None)),
                "locked" => Ok(DelegationEdit::MaxPreset(Some(Preset::Locked))),
                "default" => Ok(DelegationEdit::MaxPreset(Some(Preset::Default))),
                "full" => Ok(DelegationEdit::MaxPreset(Some(Preset::Full))),
                _ => Err(usage(
                    self.setting,
                    value,
                    "locked, default, full, or none to remove the ceiling",
                )),
            },
        }
    }
}

const ALLOW_FORM: &str = "comma-separated NAME or NAME:PROFILE entries, where NAME is a provider or a named harness (such as claude,codex:worker,opencode:default), or none to allow nothing";

fn allow_list(setting: DelegationSetting, value: &str) -> Result<Vec<AllowSpec>> {
    if value.is_empty() || value == "none" {
        return Ok(Vec::new());
    }
    let mut specs: Vec<AllowSpec> = Vec::new();
    for item in value.split(',') {
        let spec = allow_item(setting, item.trim())?;
        if specs.contains(&spec) {
            return Err(usage(
                setting,
                item.trim(),
                "a new entry; it repeats an earlier one, so name each pair once",
            ));
        }
        specs.push(spec);
    }
    if specs.len() > 64 {
        return Err(usage(setting, value, "at most 64 allowlist entries"));
    }
    Ok(specs)
}

fn allow_item(setting: DelegationSetting, item: &str) -> Result<AllowSpec> {
    let token = |text: &str| {
        !text.is_empty()
            && text.len() <= 64
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    };
    match item.split_once(':') {
        None if token(item) && item != "none" => Ok(AllowSpec::Shorthand(item.to_owned())),
        Some((name, profile)) if token(name) && token(profile) => {
            let (provider, harness) = match Provider::from_id(name) {
                Some(provider) => (provider, None),
                None => (Provider::Acp, Some(name.to_owned())),
            };
            Ok(AllowSpec::Explicit(DelegationAllowEntry {
                provider,
                harness,
                profile: profile.to_owned(),
            }))
        }
        _ => Err(usage(setting, item, ALLOW_FORM)),
    }
}

/// A refusal that echoes the setting name and the offending entry, never
/// anything else from the command line.
fn usage(setting: DelegationSetting, got: &str, expected: &str) -> SeError {
    SeError::new(Detail::UsageInvalidValue(details::UsageInvalidValue {
        argument: setting.key().into(),
        got: got.chars().flat_map(char::escape_debug).collect(),
        expected: expected.into(),
    }))
}

/// The setting as a configuration resolves it: allowlist entries as
/// `NAME:PROFILE` (the form `se config set` accepts), the ceiling by name,
/// and null when `config.toml` does not set the key. An allowlist the Owner
/// explicitly emptied is `[]`, never null.
pub fn delegation_value(
    configuration: &ConfigFile,
    setting: DelegationSetting,
) -> serde_json::Value {
    let pairs = |list: Option<&[DelegationAllowEntry]>| {
        list.map_or(serde_json::Value::Null, |list| {
            list.iter().map(ToString::to_string).collect()
        })
    };
    match setting {
        DelegationSetting::Allow => pairs(configuration.delegation.allow_setting()),
        DelegationSetting::RemoteAllow => pairs(configuration.delegation.remote_allow_setting()),
        DelegationSetting::MaxPreset => configuration
            .delegation
            .max_preset
            .map_or(serde_json::Value::Null, |preset| preset.name().into()),
    }
}

/// The receipt after `config.toml` holds the new setting.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct DelegationSetOutput {
    pub key: String,
    /// The setting as `config.toml` now resolves it (null when unset).
    pub value: serde_json::Value,
    /// Whether the file changed; false when it already held this value.
    pub changed: bool,
    /// The configuration file that holds the setting.
    pub configuration: String,
}

#[cfg(test)]
mod delegation_tests {
    use super::*;

    fn set(setting: DelegationSetting, value: &str) -> DelegationSet {
        DelegationSet {
            setting,
            value: value.into(),
        }
    }

    #[test]
    fn allow_values_parse_shorthand_explicit_and_clear() -> Result<()> {
        let parsed = set(DelegationSetting::Allow, " claude , codex:worker,opencode ").edit()?;
        assert_eq!(
            parsed,
            DelegationEdit::Allow(vec![
                AllowSpec::Shorthand("claude".into()),
                AllowSpec::Explicit(DelegationAllowEntry {
                    provider: Provider::Codex,
                    harness: None,
                    profile: "worker".into()
                }),
                AllowSpec::Shorthand("opencode".into()),
            ])
        );
        // A harness entry keeps its own name; only `acp` speaks for them all.
        assert_eq!(
            set(DelegationSetting::Allow, "made-up:safe,acp:safe").edit()?,
            DelegationEdit::Allow(vec![
                AllowSpec::Explicit(DelegationAllowEntry {
                    provider: Provider::Acp,
                    harness: Some("made-up".into()),
                    profile: "safe".into()
                }),
                AllowSpec::Explicit(DelegationAllowEntry {
                    provider: Provider::Acp,
                    harness: None,
                    profile: "safe".into()
                }),
            ])
        );
        for clear in ["none", "", "  "] {
            assert_eq!(
                set(DelegationSetting::RemoteAllow, clear).edit()?,
                DelegationEdit::RemoteAllow(Vec::new())
            );
        }
        Ok(())
    }

    #[test]
    fn malformed_and_duplicate_entries_refuse() {
        for bad in [
            "claude,,codex",
            "claude,",
            "claude:",
            ":worker",
            "a:b:c",
            "claude worker",
            "claude,claude",
            "codex:worker, codex:worker",
            "made-up:safe,made-up:safe",
            "claude,none",
        ] {
            assert!(
                set(DelegationSetting::Allow, bad).validate().is_err(),
                "{bad:?} must refuse"
            );
        }
    }

    #[test]
    fn max_preset_values_are_closed() -> Result<()> {
        assert_eq!(
            set(DelegationSetting::MaxPreset, "default").edit()?,
            DelegationEdit::MaxPreset(Some(Preset::Default))
        );
        assert_eq!(
            set(DelegationSetting::MaxPreset, "none").edit()?,
            DelegationEdit::MaxPreset(None)
        );
        assert!(
            set(DelegationSetting::MaxPreset, "Full")
                .validate()
                .is_err()
        );
        assert!(DelegationSetting::from_key("delegation.max_depth").is_err());
        Ok(())
    }
}
