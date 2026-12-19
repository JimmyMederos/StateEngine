//! Owner-authored `[delegation]` allowlist and bounds for temporary agent delegation.
use super::{
    AcpConfig, Approval, AtlasConfig, CaptureConfig, ConfigFile, EffectiveSandbox, LaunchConfig,
    Preset, Profile, ProjectConfig, Provider, Providers, RuntimeConfig, default_profiles, harness,
    harness::HarnessDescriptor, invalid,
};
use schemars::JsonSchema;
use se_types::{Detail, Result, SeError, details};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser::SerializeStruct};
use std::{collections::BTreeMap, fmt};

pub const DEFAULT_MAX_ACTIVE_PER_PARENT: u32 = 4;
pub const MAX_ACTIVE_PER_PARENT: u32 = 16;
pub const DEFAULT_TTL_SECONDS: u32 = 3_600;
pub const MAX_TTL_SECONDS: u32 = 86_400;
pub const DEFAULT_MAX_DEPTH: u32 = 2;
pub const MAX_DELEGATION_DEPTH: u32 = 4;

const KNOWN_ACP_HARNESSES: &[&str] = &[
    "amp",
    "antigravity",
    "auggie",
    "cline",
    "copilot",
    "cursor",
    "deepseek",
    "devin",
    "droid",
    "gemini",
    "goose",
    "grok",
    "hermes",
    "kimi",
    "muse",
    "omp",
    "opencode",
    "pi",
    "qwen-code",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationAllowEntry {
    pub provider: Provider,
    pub profile: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
enum AllowItem {
    Explicit(DelegationAllowEntry),
    Shorthand(String),
}

impl<'de> Deserialize<'de> for AllowItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct AllowItemVisitor;
        impl<'de> de::Visitor<'de> for AllowItemVisitor {
            type Value = AllowItem;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a provider/harness name (such as \"claude\" or \"antigravity\") or a table { provider = \"...\", profile = \"...\" }",
                )
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Ok(AllowItem::Shorthand(value.to_owned()))
            }
            fn visit_map<A: de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                DelegationAllowEntry::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(AllowItem::Explicit)
            }
        }
        deserializer.deserialize_any(AllowItemVisitor)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDelegationConfig {
    max_active_per_parent: Option<u32>,
    ttl_seconds: Option<u32>,
    max_depth: Option<u32>,
    max_preset: Option<Preset>,
    allow: Vec<AllowItem>,
    remote_allow: Vec<AllowItem>,
    allow_captain_owner_profiles: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, JsonSchema)]
pub struct DelegationConfig {
    /// Maximum concurrent active temporary children per parent (default 4, max 16).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_active_per_parent: Option<u32>,
    /// Default TTL backstop in seconds for delegated children (default 3600, max 86400).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,
    /// How many levels of temporary agents a tree may hold below its Owner or
    /// saved root (default 2, max 4): at 2, a temporary child may start one
    /// more level of temporary helpers, which may not start any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    /// Optional admin ceiling on the highest permission preset any caller
    /// (Owner included) may configure, launch, or delegate in this home.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_preset: Option<Preset>,
    /// Owner-authored `(provider, profile)` allowlist for agent-initiated delegation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<DelegationAllowEntry>,
    /// Pairs a paired machine may start beside an approved agent here. Empty
    /// (the default) refuses every remote delegation, whatever `allow` lists.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remote_allow: Vec<DelegationAllowEntry>,
    /// Lets the project's current Captain launch a permanent seat whose
    /// registration and saved profile the Owner authored, with that profile
    /// as saved (bypass included). Off by default; external seats, temporary
    /// or agent-created seats, agent-saved profiles, and every creation path
    /// keep the `allow` rules above.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_captain_owner_profiles: bool,
    #[serde(skip)]
    #[schemars(skip)]
    allow_shorthands: Vec<String>,
    #[serde(skip)]
    #[schemars(skip)]
    remote_allow_shorthands: Vec<String>,
    #[serde(skip)]
    #[schemars(skip)]
    allow_source: Vec<AllowItem>,
    #[serde(skip)]
    #[schemars(skip)]
    remote_allow_source: Vec<AllowItem>,
}

impl Serialize for DelegationConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("DelegationConfig", 7)?;
        if let Some(v) = &self.max_active_per_parent {
            state.serialize_field("max_active_per_parent", v)?;
        }
        if let Some(v) = &self.ttl_seconds {
            state.serialize_field("ttl_seconds", v)?;
        }
        if let Some(v) = &self.max_depth {
            state.serialize_field("max_depth", v)?;
        }
        if let Some(v) = &self.max_preset {
            state.serialize_field("max_preset", v)?;
        }
        if !self.allow_source.is_empty() {
            state.serialize_field("allow", &self.allow_source)?;
        } else if !self.allow.is_empty() {
            state.serialize_field("allow", &self.allow)?;
        }
        if !self.remote_allow_source.is_empty() {
            state.serialize_field("remote_allow", &self.remote_allow_source)?;
        } else if !self.remote_allow.is_empty() {
            state.serialize_field("remote_allow", &self.remote_allow)?;
        }
        if self.allow_captain_owner_profiles {
            state.serialize_field("allow_captain_owner_profiles", &true)?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for DelegationConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = RawDelegationConfig::deserialize(deserializer)?;
        let allow_source = raw.allow.clone();
        let remote_allow_source = raw.remote_allow.clone();
        let (allow, allow_shorthands) = split_items(raw.allow);
        let (remote_allow, remote_allow_shorthands) = split_items(raw.remote_allow);
        Ok(Self {
            max_active_per_parent: raw.max_active_per_parent,
            ttl_seconds: raw.ttl_seconds,
            max_depth: raw.max_depth,
            max_preset: raw.max_preset,
            allow,
            remote_allow,
            allow_captain_owner_profiles: raw.allow_captain_owner_profiles,
            allow_shorthands,
            remote_allow_shorthands,
            allow_source,
            remote_allow_source,
        })
    }
}

fn split_items(items: Vec<AllowItem>) -> (Vec<DelegationAllowEntry>, Vec<String>) {
    let mut explicit = Vec::new();
    let mut shorthands = Vec::new();
    for item in items {
        match item {
            AllowItem::Explicit(entry) => explicit.push(entry),
            AllowItem::Shorthand(name) => shorthands.push(name),
        }
    }
    (explicit, shorthands)
}

impl DelegationConfig {
    pub fn is_default(&self) -> bool {
        self.max_active_per_parent.is_none()
            && self.ttl_seconds.is_none()
            && self.max_depth.is_none()
            && self.max_preset.is_none()
            && self.allow.is_empty()
            && self.remote_allow.is_empty()
            && self.allow_shorthands.is_empty()
            && self.remote_allow_shorthands.is_empty()
            && self.allow_source.is_empty()
            && self.remote_allow_source.is_empty()
            && !self.allow_captain_owner_profiles
    }

    pub fn max_active_per_parent(&self) -> u32 {
        self.max_active_per_parent
            .unwrap_or(DEFAULT_MAX_ACTIVE_PER_PARENT)
    }

    pub fn ttl_seconds(&self) -> u32 {
        self.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS)
    }

    pub fn max_depth(&self) -> u32 {
        self.max_depth.unwrap_or(DEFAULT_MAX_DEPTH)
    }

    /// Resolve shorthand string entries (e.g. `"claude"`, `"antigravity"`) against
    /// the file's configured providers, harnesses, and profiles. Unknown names stay
    /// queued so `validate()` reports a structured error naming the bad entry.
    pub(super) fn resolve_shorthands(
        &mut self,
        providers: &Providers,
        harnesses: &BTreeMap<String, HarnessDescriptor>,
        profiles: &BTreeMap<String, Profile>,
    ) {
        resolve_list(
            &mut self.allow,
            &mut self.allow_shorthands,
            providers,
            harnesses,
            profiles,
        );
        resolve_list(
            &mut self.remote_allow,
            &mut self.remote_allow_shorthands,
            providers,
            harnesses,
            profiles,
        );
    }

    pub(super) fn refresh_shorthands(
        &mut self,
        providers: &Providers,
        harnesses: &BTreeMap<String, HarnessDescriptor>,
        profiles: &BTreeMap<String, Profile>,
    ) {
        if !self.allow_source.is_empty() {
            let (allow, shorthands) = split_items(self.allow_source.clone());
            self.allow = allow;
            self.allow_shorthands = shorthands;
        }
        if !self.remote_allow_source.is_empty() {
            let (remote, shorthands) = split_items(self.remote_allow_source.clone());
            self.remote_allow = remote;
            self.remote_allow_shorthands = shorthands;
        }
        self.resolve_shorthands(providers, harnesses, profiles);
    }

    pub(super) fn validate(&self, profiles: &BTreeMap<String, Profile>) -> Result<()> {
        if self
            .max_active_per_parent
            .is_some_and(|v| !(1..=MAX_ACTIVE_PER_PARENT).contains(&v))
        {
            return Err(invalid(
                "delegation.max_active_per_parent",
                "expected an integer in 1..=16",
            ));
        }
        if self
            .ttl_seconds
            .is_some_and(|v| !(1..=MAX_TTL_SECONDS).contains(&v))
        {
            return Err(invalid(
                "delegation.ttl_seconds",
                "expected an integer in 1..=86400 seconds",
            ));
        }
        if self
            .max_depth
            .is_some_and(|v| !(1..=MAX_DELEGATION_DEPTH).contains(&v))
        {
            return Err(invalid(
                "delegation.max_depth",
                "expected an integer in 1..=4",
            ));
        }
        validate_list(
            "delegation.allow",
            &self.allow,
            &self.allow_shorthands,
            profiles,
        )?;
        validate_list(
            "delegation.remote_allow",
            &self.remote_allow,
            &self.remote_allow_shorthands,
            profiles,
        )
    }

    pub fn is_allowed(&self, provider: Provider, profile: &str) -> bool {
        listed(&self.allow, provider, profile)
    }

    pub fn require_allowed(&self, provider: Provider, profile: &str) -> Result<()> {
        require_listed(
            "allow",
            "agent",
            &self.allow,
            &self.allow_source,
            provider,
            profile,
        )
    }

    /// A paired machine's worker pair, checked only against `remote_allow`.
    pub fn require_remote_allowed(&self, provider: Provider, profile: &str) -> Result<()> {
        require_listed(
            "remote_allow",
            "remote",
            &self.remote_allow,
            &self.remote_allow_source,
            provider,
            profile,
        )
    }
}

fn resolve_list(
    entries: &mut Vec<DelegationAllowEntry>,
    shorthands: &mut Vec<String>,
    providers: &Providers,
    harnesses: &BTreeMap<String, HarnessDescriptor>,
    profiles: &BTreeMap<String, Profile>,
) {
    let mut unresolved = Vec::new();
    for name in shorthands.drain(..) {
        match resolve_shorthand(&name, providers, harnesses, profiles) {
            Some(entry) => {
                if !entries.contains(&entry) {
                    entries.push(entry);
                }
            }
            None => unresolved.push(name),
        }
    }
    *shorthands = unresolved;
}

fn resolve_shorthand(
    name: &str,
    providers: &Providers,
    harnesses: &BTreeMap<String, HarnessDescriptor>,
    profiles: &BTreeMap<String, Profile>,
) -> Option<DelegationAllowEntry> {
    if let Some(provider) = Provider::from_id(name) {
        let profile = providers.get(provider).profile.clone();
        return Some(DelegationAllowEntry { provider, profile });
    }
    if let Some(descriptor) = harnesses.get(name) {
        let acp_profile = &providers.acp.profile;
        let profile = if descriptor.permissions.contains_key(acp_profile) {
            acp_profile.clone()
        } else if descriptor.permissions.len() == 1
            && let Some(only) = descriptor.permissions.keys().next()
        {
            only.clone()
        } else {
            acp_profile.clone()
        };
        return Some(DelegationAllowEntry {
            provider: Provider::Acp,
            profile,
        });
    }
    if KNOWN_ACP_HARNESSES.contains(&name) {
        let profile = if providers.acp.profile != "default" {
            providers.acp.profile.clone()
        } else if profiles.contains_key("protocol") {
            "protocol".into()
        } else {
            "default".into()
        };
        return Some(DelegationAllowEntry {
            provider: Provider::Acp,
            profile,
        });
    }
    None
}

fn validate_list(
    field: &str,
    list: &[DelegationAllowEntry],
    unresolved: &[String],
    profiles: &BTreeMap<String, Profile>,
) -> Result<()> {
    if list.len() + unresolved.len() > 64 {
        return Err(invalid(field, "expected at most 64 allowlist entries"));
    }
    if let Some(unknown) = unresolved.first() {
        return Err(invalid(
            field,
            &format!(
                "unknown provider or harness '{unknown}'; use a built-in provider (\"claude\", \"codex\", \"acp\"), a configured/catalog harness (such as \"antigravity\" or \"opencode\"), or {{ provider = \"...\", profile = \"...\" }}"
            ),
        ));
    }
    for entry in list {
        if entry.profile.is_empty()
            || (entry.profile != "default" && !profiles.contains_key(&entry.profile))
        {
            return Err(invalid(
                field,
                "allowlist entry names an empty or absent permission profile",
            ));
        }
    }
    Ok(())
}

fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn listed(list: &[DelegationAllowEntry], provider: Provider, profile: &str) -> bool {
    list.iter()
        .any(|entry| entry.provider == provider && entry.profile == profile)
}

fn require_listed(
    field: &str,
    who: &str,
    list: &[DelegationAllowEntry],
    source: &[AllowItem],
    provider: Provider,
    profile: &str,
) -> Result<()> {
    if listed(list, provider, profile) {
        return Ok(());
    }
    let name = provider.registration().id;
    let reason = if list.is_empty() {
        format!(
            "{who} delegation to ({name}, profile '{profile}') is not allowed because [delegation].{field} is empty"
        )
    } else {
        format!(
            "{who} delegation to ({name}, profile '{profile}') is not listed in [delegation].{field}"
        )
    };
    let table = format!(
        "{{ provider = \"{name}\", profile = \"{profile}\" }} under [delegation].{field} in config.toml"
    );
    let next_step = if valid_profile_name(profile) {
        // The command replaces the list, so preserve existing shorthands and explicit pairs.
        let mut pairs: Vec<String> = if source.is_empty() {
            list.iter()
                .map(|entry| format!("{}:{}", entry.provider.registration().id, entry.profile))
                .collect()
        } else {
            source
                .iter()
                .map(|item| match item {
                    AllowItem::Shorthand(name) => name.clone(),
                    AllowItem::Explicit(entry) => {
                        format!("{}:{}", entry.provider.registration().id, entry.profile)
                    }
                })
                .collect()
        };
        pairs.push(format!("{name}:{profile}"));
        format!(
            "Owner: run `se config set delegation.{field} {}` from your own terminal (or add {table}), then retry.",
            pairs.join(",")
        )
    } else {
        format!("Add {table} and retry.")
    };
    Err(SeError::new(Detail::ConfigurationInvalid(
        details::ConfigurationInvalid {
            subject: format!("delegation.{field}"),
            reason,
            next_step,
        },
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfigFile {
    #[serde(default)]
    harnesses: BTreeMap<String, harness::HarnessDescriptor>,
    version: u16,
    #[serde(default)]
    default_project: String,
    #[serde(default)]
    runtime: RuntimeConfig,
    #[serde(default)]
    launch: LaunchConfig,
    #[serde(default)]
    providers: Providers,
    #[serde(default)]
    acp: AcpConfig,
    #[serde(default = "default_profiles")]
    profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    atlas: AtlasConfig,
    #[serde(default)]
    capture: CaptureConfig,
    #[serde(default)]
    delegation: DelegationConfig,
    #[serde(default)]
    projects: BTreeMap<String, ProjectConfig>,
}

impl<'de> Deserialize<'de> for ConfigFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut raw = RawConfigFile::deserialize(deserializer)?;
        raw.delegation
            .resolve_shorthands(&raw.providers, &raw.harnesses, &raw.profiles);
        Ok(Self {
            harnesses: raw.harnesses,
            version: raw.version,
            default_project: raw.default_project,
            runtime: raw.runtime,
            launch: raw.launch,
            providers: raw.providers,
            acp: raw.acp,
            profiles: raw.profiles,
            atlas: raw.atlas,
            capture: raw.capture,
            delegation: raw.delegation,
            projects: raw.projects,
        })
    }
}

fn sandbox_rank(sandbox: EffectiveSandbox) -> u8 {
    match sandbox {
        EffectiveSandbox::ReadOnly => 0,
        EffectiveSandbox::WorkspaceWrite => 1,
        EffectiveSandbox::Bypass => 2,
    }
}

fn approval_rank(approval: Approval) -> u8 {
    match approval {
        Approval::Untrusted => 0,
        Approval::OnRequest => 1,
        Approval::Never => 2,
    }
}

impl ConfigFile {
    /// Re-resolve any shorthand entries in `[delegation].allow` and `remote_allow`
    /// after updating provider default profiles or harness descriptors.
    pub fn refresh_delegation_shorthands(&mut self) {
        self.delegation
            .refresh_shorthands(&self.providers, &self.harnesses, &self.profiles);
    }

    /// Enforce `[delegation].max_preset` (if configured) for any caller.
    pub fn require_within_max_preset(&self, preset: Preset, subject: &str) -> Result<()> {
        if let Some(cap) = self.delegation.max_preset
            && preset > cap
        {
            return Err(SeError::new(Detail::CapabilityInvalid(
                details::CapabilityInvalid {
                    subject: subject.into(),
                    reason: format!(
                        "preset '{}' exceeds [delegation].max_preset = '{}'",
                        preset.name(),
                        cap.name()
                    ),
                    next_step: format!(
                        "Choose a preset at or below '{}', or have the Owner raise the ceiling from their own terminal with `se config set delegation.max_preset {}` (or [delegation].max_preset in config.toml).",
                        cap.name(),
                        preset.name()
                    ),
                },
            )));
        }
        Ok(())
    }

    /// Whether `(provider, profile)` is admitted by `[delegation].allow` (or
    /// `remote_allow` when `remote` is true): either listed directly or no
    /// broader than a listed entry for the same provider.
    pub fn is_delegation_allowed(&self, provider: Provider, profile: &str, remote: bool) -> bool {
        let list = if remote {
            &self.delegation.remote_allow
        } else {
            &self.delegation.allow
        };
        if listed(list, provider, profile) {
            return true;
        }
        if !matches!(profile, "locked" | "default") {
            return false;
        }
        let Ok(candidate) = self.resolve_profile(profile, provider, true) else {
            return false;
        };
        let cand_git_write = self.profiles.get(profile).is_some_and(|p| p.git_write);
        list.iter().filter(|e| e.provider == provider).any(|entry| {
            let Ok(allowed) = self.resolve_profile(&entry.profile, provider, true) else {
                return false;
            };
            let allowed_git_write = self
                .profiles
                .get(&entry.profile)
                .is_some_and(|p| p.git_write);
            candidate.preset <= allowed.preset
                && sandbox_rank(candidate.sandbox) <= sandbox_rank(allowed.sandbox)
                && approval_rank(candidate.approval) <= approval_rank(allowed.approval)
                && (!candidate.bypass || allowed.bypass)
                && (!candidate.network || allowed.network)
                && (!cand_git_write || allowed_git_write)
        })
    }

    /// Enforce `[delegation].allow` (or `remote_allow`), admitting exact entries
    /// and stricter profiles at or below a listed entry for the same provider.
    pub fn require_delegation_allowed(
        &self,
        provider: Provider,
        profile: &str,
        remote: bool,
    ) -> Result<()> {
        if self.is_delegation_allowed(provider, profile, remote) {
            return Ok(());
        }
        if remote {
            self.delegation.require_remote_allowed(provider, profile)
        } else {
            self.delegation.require_allowed(provider, profile)
        }
    }
}
