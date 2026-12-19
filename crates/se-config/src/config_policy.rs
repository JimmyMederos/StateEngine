//! Closed file settings and safe named-profile resolution. No file or environment access.
use schemars::JsonSchema;
use se_types::{Detail, Result, SeError, details};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    num::{NonZeroU32, NonZeroUsize},
};

pub use se_types::{DEFAULT_BLOCKING_JOBS, MAX_BLOCKING_JOBS, MIN_BLOCKING_JOBS};

pub use crate::config_keys::{ConfigKeyAuthority, ConfigKeyMeta, key_metadata};
pub use crate::permission_preset::{ApprovalMode, LaunchPermissions, Preset};
pub use se_types::Provider;
mod acp;
pub mod delegation;
pub mod harness;
mod providers;
pub use acp::{AcpConfig, reserved_environment_name, valid_environment_name};
pub use delegation::{
    DEFAULT_MAX_ACTIVE_PER_PARENT, DEFAULT_MAX_DEPTH, DEFAULT_TTL_SECONDS, DelegationAllowEntry,
    DelegationConfig, MAX_ACTIVE_PER_PARENT, MAX_DELEGATION_DEPTH, MAX_TTL_SECONDS,
};
pub use providers::{ProviderConfig, Providers};
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Sandbox {
    ReadOnly,
    #[default]
    WorkspaceWrite,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Approval {
    OnRequest,
    Untrusted,
    Never,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// Requested finite-work cap. Absence selects the native core count bounded
    /// to 2..=8; explicit 2..=8 caps remain bounded by native availability.
    /// Unknown or one-core hosts keep one foreground slot
    /// and the original independent maintenance slot.
    #[serde(default)]
    pub blocking_jobs: Option<u32>,
    /// Seconds between wakes for mail, 0 (off, the default) through 3600. Mail
    /// is always delivered; this only paces how often a busy agent is woken.
    #[serde(default)]
    pub mail_wake_interval_seconds: Option<u32>,
    /// Under a captain, how long a crew member with open work may sit idle
    /// before the engine nudges it: 1200 by default, 0 off, at most 86400.
    #[serde(default)]
    pub captain_nudge_idle_seconds: Option<u32>,
    /// Nudges without progress before the captain gets one stuck alert: 3 by
    /// default, 1 through 20.
    #[serde(default)]
    pub captain_nudge_attempts: Option<u32>,
}
impl RuntimeConfig {
    /// The captain nudge's idle interval and attempt cap, or None when off.
    /// Host start calls this so an out-of-range value refuses loudly.
    pub fn captain_nudge(&self) -> Result<Option<(std::time::Duration, u32)>> {
        let attempts = match self.captain_nudge_attempts.unwrap_or(3) {
            value @ 1..=20 => value,
            _ => {
                return Err(invalid(
                    "runtime.captain_nudge_attempts",
                    "expected 1 through 20",
                ));
            }
        };
        match self.captain_nudge_idle_seconds.unwrap_or(1_200) {
            0 => Ok(None),
            seconds @ 1..=86_400 => Ok(Some((
                std::time::Duration::from_secs(u64::from(seconds)),
                attempts,
            ))),
            _ => Err(invalid(
                "runtime.captain_nudge_idle_seconds",
                "expected 0 (off) through 86400 seconds",
            )),
        }
    }
    pub fn resolve_blocking_jobs(&self, cores: Option<NonZeroUsize>) -> Result<NonZeroU32> {
        if self
            .blocking_jobs
            .is_some_and(|jobs| !(MIN_BLOCKING_JOBS..=MAX_BLOCKING_JOBS).contains(&jobs))
        {
            return Err(invalid(
                "runtime.blocking_jobs",
                "expected an integer in 2..=8",
            ));
        }
        let native = cores.map_or(1, |cores| {
            cores.get().min(MAX_BLOCKING_JOBS as usize) as u32
        });
        // Every hosted request takes several finite jobs, so a fixed small
        // default queues concurrent clients behind each other on larger hosts.
        NonZeroU32::new(self.blocking_jobs.unwrap_or(native).min(native)).ok_or_else(|| {
            invalid(
                "runtime.blocking_jobs",
                "expected a positive bounded work cap",
            )
        })
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchConfig {
    #[serde(default)]
    pub provider: Provider,
    #[serde(default)]
    pub terminal: String,
}
fn default_profile() -> String {
    "default".into()
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default)]
    pub sandbox: Sandbox,
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub approval: Option<Approval>,
    #[serde(default)]
    pub bypass: bool,
    /// Explicit permission for a dedicated workspace's Git metadata. Omitted
    /// from default serialization so existing resolved-profile wires stay put.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub git_write: bool,
    /// What headless agents may do unattended; read-only sandboxes are locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<Preset>,
}
impl Profile {
    /// The saved profile `se init --preset` writes for a preset.
    pub fn for_preset(preset: Preset) -> Self {
        Self {
            sandbox: match preset {
                Preset::Locked => Sandbox::ReadOnly,
                Preset::Default | Preset::Full => Sandbox::WorkspaceWrite,
            },
            network: preset == Preset::Full,
            bypass: preset == Preset::Full,
            preset: Some(preset),
            ..Self::default()
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AtlasConfig {
    pub enabled: bool,
    /// Give agents indexed context before a search or file read. A hook that
    /// misses its deadline adds nothing and never blocks the tool call.
    pub hooks: bool,
}
impl Default for AtlasConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            hooks: true,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureConfig {
    #[serde(default = "capture_enabled")]
    pub enabled: bool,
}
fn capture_enabled() -> bool {
    true
}
impl Default for CaptureConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}
/// Private, operator-owned settings for one project, keyed in `[projects.<project>]`
/// by the project's ID or name. Never part of any repository.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Absolute path of a private UTF-8 instructions file every seat in the
    /// project receives with its operating prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions_file: Option<String>,
}
/// Which `[projects.<key>]` entry governs one project.
#[derive(Clone, Copy, Debug)]
pub enum ProjectEntry<'a> {
    /// Keyed by the project's ID: used as written.
    Id(&'a ProjectConfig),
    /// Keyed by the project's name, which other registered projects may share.
    Name(&'a str, &'a ProjectConfig),
    /// No entry names this project.
    Unconfigured,
}
fn default_profiles() -> BTreeMap<String, Profile> {
    BTreeMap::from([("default".into(), Profile::default())])
}
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ConfigFile {
    /// Named, finite launch data for the shared protocol driver.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub harnesses: BTreeMap<String, harness::HarnessDescriptor>,
    pub version: u16,
    #[serde(default)]
    pub default_project: String,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub launch: LaunchConfig,
    #[serde(default)]
    pub providers: Providers,
    #[serde(default, skip_serializing_if = "AcpConfig::is_default")]
    pub acp: AcpConfig,
    #[serde(default = "default_profiles")]
    pub profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    pub atlas: AtlasConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default, skip_serializing_if = "DelegationConfig::is_default")]
    pub delegation: DelegationConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub projects: BTreeMap<String, ProjectConfig>,
}
impl Default for ConfigFile {
    fn default() -> Self {
        Self {
            harnesses: BTreeMap::new(),
            version: 1,
            default_project: String::new(),
            runtime: RuntimeConfig::default(),
            launch: LaunchConfig::default(),
            providers: Providers::default(),
            acp: AcpConfig::default(),
            profiles: default_profiles(),
            atlas: AtlasConfig::default(),
            capture: CaptureConfig::default(),
            delegation: DelegationConfig::default(),
            projects: BTreeMap::new(),
        }
    }
}
fn invalid(subject: &str, reason: &str) -> SeError {
    SeError::new(Detail::ConfigurationInvalid(
        details::ConfigurationInvalid {
            subject: subject.into(),
            reason: reason.into(),
            next_step: "Correct the selected user config.toml and retry.".into(),
        },
    ))
}
impl ConfigFile {
    fn validate_profiles(&self) -> Result<()> {
        for (name, profile) in &self.profiles {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return Err(invalid(
                    "profiles",
                    "profile names use 1..64 ASCII letters, digits, underscore or hyphen",
                ));
            }
            if name == "default" && profile.bypass {
                return Err(invalid(
                    "profiles.default.bypass",
                    "bypass requires an explicitly selected named profile",
                ));
            }
            if profile.git_write
                && (name == "default"
                    || profile.sandbox != Sandbox::WorkspaceWrite
                    || profile.bypass)
            {
                return Err(invalid(
                    "profiles.git_write",
                    "Git writes require an explicitly selected named workspace-write profile without bypass",
                ));
            }
            if match profile.preset {
                Some(Preset::Locked) => profile.sandbox != Sandbox::ReadOnly || profile.bypass,
                Some(Preset::Default) => profile.bypass,
                Some(Preset::Full) | None => false,
            } {
                return Err(invalid(
                    "profiles.preset",
                    "locked needs sandbox = \"read-only\" without bypass; default never combines with bypass",
                ));
            }
        }
        Ok(())
    }
    fn validate_projects(&self) -> Result<()> {
        for (key, project) in &self.projects {
            if key.is_empty() || key.len() > 512 || key.chars().any(char::is_control) {
                return Err(invalid(
                    "projects",
                    "project keys are a project ID or name of 1..512 bytes without control characters",
                ));
            }
            if project.instructions_file.as_ref().is_some_and(|file| {
                file.is_empty()
                    || file.len() > 4096
                    || file.chars().any(char::is_control)
                    || !std::path::Path::new(file).is_absolute()
            }) {
                return Err(invalid(
                    &format!("projects.{key}.instructions_file"),
                    "expected an absolute path of at most 4096 bytes without control characters",
                ));
            }
        }
        Ok(())
    }
    /// The `[projects.<key>]` entry that governs a project. An entry keyed by
    /// the project's ID is authoritative, even without an instructions file,
    /// which opts that project out; only without one does an entry keyed by
    /// its name apply, and the caller must confirm that the bound project is
    /// the only registered project with that name before using it. A key
    /// spelled like a project ID names only that ID, never a project whose
    /// display name happens to match it.
    pub fn project_entry(&self, project_id: &str, name: Option<&str>) -> ProjectEntry<'_> {
        if let Some(entry) = self.projects.get(project_id) {
            return ProjectEntry::Id(entry);
        }
        let name = name.filter(|name| !name.starts_with(se_types::ProjectId::PREFIX));
        match name.and_then(|name| self.projects.get_key_value(name)) {
            Some((name, entry)) => ProjectEntry::Name(name, entry),
            None => ProjectEntry::Unconfigured,
        }
    }
    /// Whether an entry that could govern a project names an instructions
    /// file. A caller withholding something rather than delivering the file
    /// needs no namesake check.
    pub fn may_have_project_instructions(&self, project_id: &str, name: &str) -> bool {
        match self.project_entry(project_id, Some(name)) {
            ProjectEntry::Id(entry) | ProjectEntry::Name(_, entry) => {
                entry.instructions_file.is_some()
            }
            ProjectEntry::Unconfigured => false,
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err(invalid("version", "expected version = 1"));
        }
        if self
            .runtime
            .blocking_jobs
            .is_some_and(|jobs| !(MIN_BLOCKING_JOBS..=MAX_BLOCKING_JOBS).contains(&jobs))
        {
            return Err(invalid(
                "runtime.blocking_jobs",
                "expected an integer in 2..=8",
            ));
        }
        if self
            .runtime
            .listen_port
            .is_some_and(|port| !(20000..=29999).contains(&port))
        {
            return Err(invalid(
                "runtime.listen_port",
                "expected a port in 20000..29999",
            ));
        }
        if self.default_project.len() > 512 || self.default_project.contains('\0') {
            return Err(invalid(
                "default_project",
                "expected a bounded project name or id",
            ));
        }
        if self.launch.terminal.len() > 4096 || self.launch.terminal.contains('\0') {
            return Err(invalid(
                "launch.terminal",
                "expected a bounded terminal command",
            ));
        }
        self.validate_profiles()?;
        self.validate_projects()?;
        self.acp.validate()?;
        self.delegation.validate(&self.profiles)?;
        harness::validate_registry(&self.harnesses)?;
        self.selected_harness(Provider::Acp, self.acp.harness.as_deref())?;
        for registration in se_types::HARNESS_REGISTRY {
            let name = registration.id;
            let provider = self.provider(registration.provider);
            if let Some(seed) = &provider.seed_profile
                && (!registration.seed_profile
                    || seed.len() > 4096
                    || seed.chars().any(char::is_control)
                    || !std::path::Path::new(seed).is_absolute())
            {
                return Err(invalid(
                    "providers.grapt.seed_profile",
                    "an absolute Grapt provider-configuration seed, only for Grapt",
                ));
            }
            if provider.command.as_ref().is_some_and(|command| {
                command.is_empty() || command.len() > 4096 || command.contains('\0')
            }) {
                return Err(invalid(
                    name,
                    "provider command is empty, oversized or contains NUL",
                ));
            }
            if provider.model.len() > 128 || provider.model.contains('\0') {
                return Err(invalid(
                    name,
                    "model exceeds 128 UTF-8 bytes or contains NUL",
                ));
            }
            if provider.profile != "default" && !self.profiles.contains_key(&provider.profile) {
                return Err(invalid(name, "provider names an absent permission profile"));
            }
        }
        Ok(())
    }
    pub fn provider(&self, provider: Provider) -> &ProviderConfig {
        self.providers.get(provider)
    }
    pub fn provider_command(&self, provider: Provider) -> &str {
        self.provider(provider)
            .command
            .as_deref()
            .unwrap_or(provider.registration().default_command)
    }

    pub fn resolve_profile(
        &self,
        name: &str,
        provider: Provider,
        detached: bool,
    ) -> Result<ResolvedProfile> {
        self.validate()?;
        let default = Profile::default();
        let profile = if name == "default" {
            self.profiles.get(name).unwrap_or(&default)
        } else {
            self.profiles.get(name).ok_or_else(|| {
                let builtin = match name {
                    "locked" => Some(Preset::Locked),
                    "full" => Some(Preset::Full),
                    _ => None,
                };
                if let Some(preset) = builtin
                    && let Err(capped) = self.require_within_max_preset(preset, "profile")
                {
                    return capped;
                }
                if builtin.is_some() {
                    SeError::new(Detail::ConfigurationInvalid(
                        details::ConfigurationInvalid {
                            subject: "profile".into(),
                            reason: "saved named profile is absent".into(),
                            next_step: format!(
                                "Define [profiles.{name}] in config.toml or run `se init` to add missing built-in profiles within [delegation].max_preset, then retry."
                            ),
                        },
                    ))
                } else {
                    invalid("profile", "saved named profile is absent")
                }
            })?
        };
        let approval = profile.approval.unwrap_or(
            if profile.bypass || (provider.registration().detached_no_approval && detached) {
                Approval::Never
            } else {
                Approval::OnRequest
            },
        );
        Ok(ResolvedProfile {
            name: name.into(),
            sandbox: if profile.bypass {
                EffectiveSandbox::Bypass
            } else {
                match profile.sandbox {
                    Sandbox::ReadOnly => EffectiveSandbox::ReadOnly,
                    Sandbox::WorkspaceWrite => EffectiveSandbox::WorkspaceWrite,
                }
            },
            approval,
            network: profile.network,
            bypass: profile.bypass,
            preset: match (profile.bypass, profile.sandbox) {
                (true, _) => Preset::Full,
                (false, Sandbox::ReadOnly) => Preset::Locked,
                (false, Sandbox::WorkspaceWrite) => profile.preset.unwrap_or_default(),
            },
        })
    }
    /// The permissions a headless launch of this saved profile enforces.
    pub fn launch_permissions(&self, name: &str, provider: Provider) -> Result<LaunchPermissions> {
        Ok(self
            .resolve_profile(name, provider, true)?
            .launch_permissions())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedProfile {
    pub name: String,
    pub sandbox: EffectiveSandbox,
    pub approval: Approval,
    pub network: bool,
    pub bypass: bool,
    #[serde(default, skip_serializing_if = "Preset::is_default")]
    pub preset: Preset,
}
impl ResolvedProfile {
    /// The permissions a headless launch of this resolved profile enforces.
    pub fn launch_permissions(&self) -> LaunchPermissions {
        LaunchPermissions {
            preset: self.preset,
            network: self.network,
            approval: if self.approval == Approval::Never {
                ApprovalMode::NonInteractive
            } else {
                ApprovalMode::OwnerQueue
            },
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EffectiveSandbox {
    ReadOnly,
    WorkspaceWrite,
    Bypass,
}
/// Each provider's own config directory variable that is set, made absolute against this
/// process's directory: providers' commands may run elsewhere, so this one path is both
/// checked and handed to them. A value that cannot be made absolute is a named refusal.
pub fn provider_config_dirs()
-> std::result::Result<Vec<(Provider, &'static str, std::path::PathBuf)>, String> {
    let mut dirs = Vec::new();
    for (provider, name) in [
        (Provider::Codex, "CODEX_HOME"),
        (Provider::Claude, "CLAUDE_CONFIG_DIR"),
    ] {
        if let Some(value) = std::env::var_os(name) {
            let dir = std::path::absolute(&value)
                .map_err(|e| format!("{name} cannot be resolved: {e}"))?;
            dirs.push((provider, name, dir));
        }
    }
    Ok(dirs)
}
/// Why a provider config directory cannot be used, from its own metadata; `None` when it can.
pub fn unusable_config_dir(name: &str, dir: &std::path::Path, title: &str) -> Option<String> {
    let problem = match std::fs::metadata(dir) {
        Ok(found) if found.is_dir() => return None,
        Ok(_) => "is not a directory".to_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            format!("does not exist; sign in to {title} first or create it")
        }
        Err(e) => format!("cannot be read: {e}"),
    };
    Some(format!(
        "{name} points to {}, which {problem}",
        dir.display()
    ))
}
#[cfg(test)]
mod git_profile_tests {
    use super::*;

    #[test]
    fn git_permission_is_named_owner_only_and_does_not_extend_launch_receipts() -> Result<()> {
        let mut config = ConfigFile::default();
        config.profiles.insert(
            "git-workspace".into(),
            Profile {
                git_write: true,
                ..Default::default()
            },
        );
        config.validate()?;
        assert!(key_metadata("profiles.git-workspace.git_write")?.human_only());
        let selected = config.resolve_profile("git-workspace", Provider::Codex, true)?;
        assert_eq!(selected.sandbox, EffectiveSandbox::WorkspaceWrite);
        let wire = serde_json::to_value(selected)
            .map_err(|cause| invalid("test profile", &cause.to_string()))?;
        assert!(wire.get("git_write").is_none());
        assert!(!config.profiles["default"].git_write);
        Ok(())
    }

    #[test]
    fn default_read_only_and_bypass_profiles_cannot_silently_gain_git_permission() {
        for (name, sandbox, bypass) in [
            ("default", Sandbox::WorkspaceWrite, false),
            ("readonly", Sandbox::ReadOnly, false),
            ("unrestricted", Sandbox::WorkspaceWrite, true),
        ] {
            let mut config = ConfigFile::default();
            config.profiles.insert(
                name.into(),
                Profile {
                    sandbox,
                    bypass,
                    git_write: true,
                    ..Default::default()
                },
            );
            assert!(config.validate().is_err());
        }
    }
}

#[cfg(test)]
mod runtime_budget_tests {
    use super::*;
    #[test]
    fn atlas_is_enabled_unless_explicitly_disabled() -> Result<()> {
        assert!(ConfigFile::default().atlas.enabled);
        let omitted: AtlasConfig =
            serde_json::from_str("{}").map_err(|e| invalid("test Atlas config", &e.to_string()))?;
        let disabled: AtlasConfig = serde_json::from_str("{\"enabled\":false}")
            .map_err(|e| invalid("test Atlas config", &e.to_string()))?;
        assert!(omitted.enabled);
        assert!(!disabled.enabled);
        Ok(())
    }
    #[test]
    fn finite_work_cap_respects_native_cores_and_owner_configuration() -> Result<()> {
        for (cores, requested, expected) in [
            (2, None, 2),
            (4, None, 4),
            (48, None, 8),
            (48, Some(4), 4),
            (4, Some(8), 4),
        ] {
            let cores =
                NonZeroUsize::new(cores).ok_or_else(|| invalid("test cores", "positive"))?;
            let config = RuntimeConfig {
                blocking_jobs: requested,
                ..Default::default()
            };
            assert_eq!(config.resolve_blocking_jobs(Some(cores))?.get(), expected);
        }
        assert!(key_metadata("runtime.blocking_jobs")?.human_only());
        Ok(())
    }
    #[test]
    fn invalid_work_caps_are_refused_before_startup() -> Result<()> {
        let cores = NonZeroUsize::new(8).ok_or_else(|| invalid("test cores", "positive"))?;
        let one_core = NonZeroUsize::new(1).ok_or_else(|| invalid("test cores", "positive"))?;
        for observed in [None, Some(one_core)] {
            let configured = RuntimeConfig {
                blocking_jobs: Some(8),
                ..Default::default()
            };
            assert_eq!(configured.resolve_blocking_jobs(observed)?.get(), 1);
            assert_eq!(
                RuntimeConfig::default()
                    .resolve_blocking_jobs(observed)?
                    .get(),
                1
            );
        }
        for requested in [0, 1, 9, u32::MAX] {
            let mut config = ConfigFile::default();
            config.runtime.blocking_jobs = Some(requested);
            assert!(config.validate().is_err());
            assert!(config.runtime.resolve_blocking_jobs(Some(cores)).is_err());
        }
        Ok(())
    }
}

#[cfg(test)]
mod project_tests {
    use super::*;

    /// A path absolute on the target platform.
    fn abs(name: &str) -> String {
        if cfg!(windows) {
            format!("C:\\private\\{name}")
        } else {
            format!("/srv/private/{name}")
        }
    }

    fn parse(projects: serde_json::Value) -> Result<ConfigFile> {
        let config: ConfigFile =
            serde_json::from_value(serde_json::json!({"version": 1, "projects": projects}))
                .map_err(|e| invalid("test config", &e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    fn file<'a>(config: &'a ConfigFile, id: &str, name: Option<&str>) -> Option<&'a str> {
        match config.project_entry(id, name) {
            ProjectEntry::Id(entry) | ProjectEntry::Name(_, entry) => {
                entry.instructions_file.as_deref()
            }
            ProjectEntry::Unconfigured => None,
        }
    }

    #[test]
    fn project_instructions_resolve_by_id_before_name() -> Result<()> {
        let config = parse(serde_json::json!({
            "prj_fixture": {"instructions_file": abs("by-id.md")},
            "my-project": {"instructions_file": abs("by-name.md")},
            "bare": {},
        }))?;
        assert_eq!(
            file(&config, "prj_fixture", Some("my-project")),
            Some(abs("by-id.md").as_str())
        );
        assert_eq!(
            file(&config, "prj_other", Some("my-project")),
            Some(abs("by-name.md").as_str())
        );
        assert!(matches!(
            config.project_entry("prj_other", Some("my-project")),
            ProjectEntry::Name("my-project", _)
        ));
        assert!(matches!(
            config.project_entry("prj_other", None),
            ProjectEntry::Unconfigured
        ));
        assert_eq!(file(&config, "prj_other", Some("bare")), None);
        assert!(ConfigFile::default().projects.is_empty());
        Ok(())
    }

    /// An ID entry without a file opts that project out; it never falls
    /// through to an entry keyed by the project's name.
    #[test]
    fn an_id_entry_without_a_file_opts_out_of_the_name_entry() -> Result<()> {
        let config = parse(serde_json::json!({
            "prj_quiet": {},
            "shared-name": {"instructions_file": abs("by-name.md")},
        }))?;
        assert!(matches!(
            config.project_entry("prj_quiet", Some("shared-name")),
            ProjectEntry::Id(ProjectConfig {
                instructions_file: None
            })
        ));
        assert_eq!(file(&config, "prj_quiet", Some("shared-name")), None);
        Ok(())
    }

    /// A display name spelled like another project's ID never reaches that
    /// project's ID-keyed entry.
    #[test]
    fn a_name_spelled_like_a_project_id_is_never_a_name_key() -> Result<()> {
        let config = parse(serde_json::json!({
            "prj_secret": {"instructions_file": abs("secret.md")},
        }))?;
        assert!(matches!(
            config.project_entry("prj_other", Some("prj_secret")),
            ProjectEntry::Unconfigured
        ));
        assert_eq!(
            file(&config, "prj_secret", Some("anything")),
            Some(abs("secret.md").as_str())
        );
        Ok(())
    }

    #[test]
    fn unsafe_project_entries_are_refused() {
        for projects in [
            serde_json::json!({"p": {"instructions_file": "relative/notes.md"}}),
            serde_json::json!({"p": {"instructions_file": ""}}),
            serde_json::json!({"p": {"instructions_file": abs("a\u{0}b.md")}}),
            serde_json::json!({"p": {"instructions_file": abs("a\nb.md")}}),
            serde_json::json!({"p": {"instructions_file": abs(&"a".repeat(4096))}}),
            serde_json::json!({"p": {"instructions": abs("notes.md")}}),
            serde_json::json!({"": {"instructions_file": abs("notes.md")}}),
            serde_json::json!({"a\tb": {}}),
            serde_json::json!({"x".repeat(513): {}}),
        ] {
            assert!(parse(projects.clone()).is_err(), "accepted {projects}");
        }
    }
}
