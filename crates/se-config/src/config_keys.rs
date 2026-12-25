//! Who may change each configuration setting. No file or environment access.
use se_types::{Detail, Result, SeError, details};

/// The least caller authority a setting change needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigKeyAuthority {
    /// Any admitted caller, a managed agent included, for its own record.
    AnyCaller,
    /// The verified owner outside every StateEngine-managed agent tree: a
    /// person, or the owner's own standalone agent. Managed seats refuse.
    Owner,
    /// The owner at an interactive terminal no agent started.
    HumanTerminal,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigKeyMeta {
    pub authority: ConfigKeyAuthority,
    pub agent_record: bool,
}
impl ConfigKeyMeta {
    pub fn human_only(&self) -> bool {
        self.authority == ConfigKeyAuthority::HumanTerminal
    }
}

pub fn key_metadata(key: &str) -> Result<ConfigKeyMeta> {
    use ConfigKeyAuthority::{AnyCaller, HumanTerminal, Owner};
    if let Some((name, field)) = key
        .strip_prefix("agent.")
        .and_then(|key| key.rsplit_once('.'))
        && !name.is_empty()
        && (matches!(
            field,
            "model" | "profile" | "can-create" | "external" | "role"
        ) || se_types::ProviderSettings::is_field(field))
    {
        // A profile naming a bypass profile also needs the human terminal;
        // the kernel decides that from the profile the value resolves to.
        let authority = match field {
            "model" | "model_provider" | "reasoning_effort" | "context_window" => AnyCaller,
            _ => Owner,
        };
        return Ok(ConfigKeyMeta {
            authority,
            agent_record: true,
        });
    }
    let parts: Vec<_> = key.split('.').collect();
    let authority = match parts.as_slice() {
        ["launch", "provider"] | ["providers", "claude" | "codex" | "grapt" | "secode" | "acp", "model"] => AnyCaller,
        ["default_project"] | ["launch", "terminal"] | ["atlas", "enabled" | "hooks"] => Owner,
        // Who agents may start: changed only by the owner outside every managed agent tree.
        ["delegation", "allow" | "remote_allow" | "max_preset"] => Owner,
        ["profiles", name, "network"] if !name.is_empty() => Owner,
        ["runtime", "listen_port" | "blocking_jobs" | "mail_wake_interval_seconds" | "captain_nudge_idle_seconds" | "captain_nudge_attempts"] | ["capture", "enabled"] => HumanTerminal,
        ["providers", "claude" | "codex" | "grapt" | "secode" | "acp", "command" | "profile"] | ["providers", "grapt" | "secode", "seed_profile"] => HumanTerminal,
        ["acp", "arguments" | "environment" | "mode"] => HumanTerminal,
        ["profiles", name, "sandbox" | "approval" | "bypass" | "git_write" | "preset"] if !name.is_empty() => HumanTerminal,
        _ => return Err(SeError::new(Detail::InputUnknownField(details::InputUnknownField { op: "config".into(), field: key.into(), next_step: "Use se help config for available commands; saved agent fields are model, profile, role, can-create, external, model_provider, base_url, wire_api, reasoning_effort and context_window.".into() }))),
    };
    Ok(ConfigKeyMeta {
        authority,
        agent_record: false,
    })
}
