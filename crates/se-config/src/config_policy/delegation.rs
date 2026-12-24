//! Owner-authored `[delegation]` allowlist and bounds for temporary agent delegation.
use super::{
    AcpConfig, Approval, AtlasConfig, CaptureConfig, ConfigFile, EffectiveSandbox, LaunchConfig,
    Preset, Profile, ProjectConfig, Provider, Providers, RuntimeConfig, default_profiles, harness,
    harness::HarnessDescriptor, invalid,
};
use schemars::JsonSchema;
use se_types::{Detail, Result, SeError, details};
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeStruct};
use std::collections::BTreeMap;

mod allow;
pub use allow::DelegationAllowEntry;
use allow::{
    AllowItem, AllowList, known_harness, listed, require_listed, resolve_list, split_items,
    validate_list,
};

pub const DEFAULT_MAX_ACTIVE_PER_PARENT: u32 = 4;
pub const MAX_ACTIVE_PER_PARENT: u32 = 16;
pub const DEFAULT_TTL_SECONDS: u32 = 3_600;
pub const MAX_TTL_SECONDS: u32 = 86_400;
pub const DEFAULT_MAX_DEPTH: u32 = 2;
pub const MAX_DELEGATION_DEPTH: u32 = 4;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDelegationConfig {
    max_active_per_parent: Option<u32>,
    ttl_seconds: Option<u32>,
    max_depth: Option<u32>,
    max_preset: Option<Preset>,
    allow: Option<Vec<AllowItem>>,
    remote_allow: Option<Vec<AllowItem>>,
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
    /// Optional admin ceiling on the highest permission preset delegated,
    /// agent-initiated, or remote operations may use in this home.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_preset: Option<Preset>,
    /// Owner-authored `(provider, harness, profile)` allowlist for
    /// agent-initiated delegation. Absent and empty both allow nothing;
    /// [`Self::allow_setting`] tells them apart.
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
    /// The lists as `config.toml` holds them; `None` when the key is absent.
    #[serde(skip)]
    #[schemars(skip)]
    allow_source: Option<Vec<AllowItem>>,
    #[serde(skip)]
    #[schemars(skip)]
    remote_allow_source: Option<Vec<AllowItem>>,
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
        if let Some(source) = &self.allow_source {
            state.serialize_field("allow", source)?;
        } else if !self.allow.is_empty() {
            state.serialize_field("allow", &self.allow)?;
        }
        if let Some(source) = &self.remote_allow_source {
            state.serialize_field("remote_allow", source)?;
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
        let (allow, allow_shorthands) = split_items(raw.allow.unwrap_or_default());
        let (remote_allow, remote_allow_shorthands) =
            split_items(raw.remote_allow.unwrap_or_default());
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

impl DelegationConfig {
    pub fn is_default(&self) -> bool {
        self.max_active_per_parent.is_none()
            && self.ttl_seconds.is_none()
            && self.max_depth.is_none()
            && self.max_preset.is_none()
            && self.allow_setting().is_none()
            && self.remote_allow_setting().is_none()
            && !self.allow_captain_owner_profiles
    }

    /// `[delegation].allow` as configured: `None` when the key is absent, an
    /// empty list when the Owner explicitly allowed nothing.
    pub fn allow_setting(&self) -> Option<&[DelegationAllowEntry]> {
        (self.allow_source.is_some() || !self.allow.is_empty()).then_some(self.allow.as_slice())
    }

    /// `[delegation].remote_allow`, told apart from absent the same way.
    pub fn remote_allow_setting(&self) -> Option<&[DelegationAllowEntry]> {
        (self.remote_allow_source.is_some() || !self.remote_allow.is_empty())
            .then_some(self.remote_allow.as_slice())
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
        if let Some(source) = self.allow_source.clone() {
            let (allow, shorthands) = split_items(source);
            self.allow = allow;
            self.allow_shorthands = shorthands;
        }
        if let Some(source) = self.remote_allow_source.clone() {
            let (remote, shorthands) = split_items(source);
            self.remote_allow = remote;
            self.remote_allow_shorthands = shorthands;
        }
        self.resolve_shorthands(providers, harnesses, profiles);
    }

    pub(super) fn validate(
        &self,
        harnesses: &BTreeMap<String, HarnessDescriptor>,
        profiles: &BTreeMap<String, Profile>,
    ) -> Result<()> {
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
            harnesses,
            profiles,
        )?;
        validate_list(
            "delegation.remote_allow",
            &self.remote_allow,
            &self.remote_allow_shorthands,
            harnesses,
            profiles,
        )
    }

    pub fn is_allowed(&self, provider: Provider, harness: Option<&str>, profile: &str) -> bool {
        listed(&self.allow, provider, harness, profile)
    }

    pub fn require_allowed(
        &self,
        provider: Provider,
        harness: Option<&str>,
        profile: &str,
    ) -> Result<()> {
        require_listed(
            &AllowList {
                field: "allow",
                who: "agent",
                entries: &self.allow,
                source: self.allow_source.as_deref(),
            },
            provider,
            harness,
            profile,
        )
    }

    /// A paired machine's worker pair, checked only against `remote_allow`.
    pub fn require_remote_allowed(
        &self,
        provider: Provider,
        harness: Option<&str>,
        profile: &str,
    ) -> Result<()> {
        require_listed(
            &AllowList {
                field: "remote_allow",
                who: "remote",
                entries: &self.remote_allow,
                source: self.remote_allow_source.as_deref(),
            },
            provider,
            harness,
            profile,
        )
    }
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

    /// Enforce `[delegation].max_preset` (if configured) for delegated operations.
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
                        "Choose a --profile at or below '{}', or have the Owner raise the ceiling with `se config set delegation.max_preset {}` (or [delegation].max_preset in config.toml).",
                        cap.name(),
                        preset.name()
                    ),
                },
            )));
        }
        Ok(())
    }

    /// Whether a `[delegation]` entry may name this ACP harness.
    pub fn knows_acp_harness(&self, name: &str) -> bool {
        known_harness(name, &self.harnesses)
    }

    /// Whether `(provider, harness, profile)` is admitted by
    /// `[delegation].allow` (or `remote_allow` when `remote` is true): either
    /// listed directly or no broader than a listed entry for the same agents.
    /// `harness` is the one the agent is saved with; an ACP agent saved
    /// without one runs the `[acp]` command, which only a bare `acp` admits.
    pub fn is_delegation_allowed(
        &self,
        provider: Provider,
        harness: Option<&str>,
        profile: &str,
        remote: bool,
    ) -> bool {
        let list = if remote {
            &self.delegation.remote_allow
        } else {
            &self.delegation.allow
        };
        if listed(list, provider, harness, profile) {
            return true;
        }
        if !matches!(profile, "locked" | "default") {
            return false;
        }
        let Ok(candidate) = self.resolve_profile(profile, provider, true) else {
            return false;
        };
        let cand_git_write = self.profiles.get(profile).is_some_and(|p| p.git_write);
        list.iter()
            .filter(|entry| entry.covers(provider, harness))
            .any(|entry| {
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
    /// and stricter profiles at or below a listed entry for the same agents.
    pub fn require_delegation_allowed(
        &self,
        provider: Provider,
        harness: Option<&str>,
        profile: &str,
        remote: bool,
    ) -> Result<()> {
        if self.is_delegation_allowed(provider, harness, profile, remote) {
            return Ok(());
        }
        if remote {
            self.delegation
                .require_remote_allowed(provider, harness, profile)
        } else {
            self.delegation.require_allowed(provider, harness, profile)
        }
    }
}
