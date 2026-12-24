//! The entries of `[delegation].allow` and `remote_allow`: how one is written,
//! which agents it speaks for, and what a refusal tells the Owner to add.
use super::super::{Profile, Provider, Providers, harness::HarnessDescriptor, invalid};
use schemars::JsonSchema;
use se_types::{Detail, Result, SeError, details};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{collections::BTreeMap, fmt};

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

/// One allowed pair. With `harness`, it admits only that named ACP harness;
/// without it, an `acp` entry admits every ACP harness.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegationAllowEntry {
    pub provider: Provider,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub profile: String,
}

impl DelegationAllowEntry {
    /// Whether this entry speaks for agents of `provider` run by `harness`.
    pub(super) fn covers(&self, provider: Provider, harness: Option<&str>) -> bool {
        self.provider == provider && (self.harness.is_none() || self.harness.as_deref() == harness)
    }
}

/// `NAME:PROFILE`, the form `se config set` accepts and `se config get` shows.
impl fmt::Display for DelegationAllowEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.harness.as_deref().unwrap_or(self.provider.id());
        write!(f, "{name}:{}", self.profile)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub(super) enum AllowItem {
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
                    "a provider/harness name (such as \"claude\" or \"antigravity\"), NAME:PROFILE, or a table { provider = \"...\", profile = \"...\" }",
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

pub(super) fn split_items(items: Vec<AllowItem>) -> (Vec<DelegationAllowEntry>, Vec<String>) {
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

pub(super) fn resolve_list(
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
    let entry = |provider, harness: Option<&str>, profile| DelegationAllowEntry {
        provider,
        harness: harness.map(str::to_owned),
        profile,
    };
    if let Some((name, profile)) = name.split_once(':') {
        let profile = profile.to_owned();
        return match Provider::from_id(name) {
            Some(provider) => Some(entry(provider, None, profile)),
            None => {
                known_harness(name, harnesses).then(|| entry(Provider::Acp, Some(name), profile))
            }
        };
    }
    if let Some(provider) = Provider::from_id(name) {
        return Some(entry(
            provider,
            None,
            providers.get(provider).profile.clone(),
        ));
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
        return Some(entry(Provider::Acp, Some(name), profile));
    }
    if KNOWN_ACP_HARNESSES.contains(&name) {
        let profile = if providers.acp.profile != "default" {
            providers.acp.profile.clone()
        } else if profiles.contains_key("protocol") {
            "protocol".into()
        } else {
            "default".into()
        };
        return Some(entry(Provider::Acp, Some(name), profile));
    }
    None
}

/// A named ACP harness this file configures or the catalog ships. A built-in
/// provider's name always means the provider.
pub(super) fn known_harness(name: &str, harnesses: &BTreeMap<String, HarnessDescriptor>) -> bool {
    Provider::from_id(name).is_none()
        && (harnesses.contains_key(name) || KNOWN_ACP_HARNESSES.contains(&name))
}

pub(super) fn validate_list(
    field: &str,
    list: &[DelegationAllowEntry],
    unresolved: &[String],
    harnesses: &BTreeMap<String, HarnessDescriptor>,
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
        if let Some(harness) = &entry.harness
            && (entry.provider != Provider::Acp || !known_harness(harness, harnesses))
        {
            return Err(invalid(
                field,
                &format!(
                    "allowlist entry names harness '{harness}'; use provider = \"acp\" with a configured or catalog harness that is not a built-in provider"
                ),
            ));
        }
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

pub(super) fn listed(
    list: &[DelegationAllowEntry],
    provider: Provider,
    harness: Option<&str>,
    profile: &str,
) -> bool {
    list.iter()
        .any(|entry| entry.covers(provider, harness) && entry.profile == profile)
}

/// One of the two allowlists, with what a refusal needs to name it.
pub(super) struct AllowList<'a> {
    pub(super) field: &'static str,
    pub(super) who: &'static str,
    pub(super) entries: &'a [DelegationAllowEntry],
    pub(super) source: Option<&'a [AllowItem]>,
}

pub(super) fn require_listed(
    list: &AllowList<'_>,
    provider: Provider,
    harness: Option<&str>,
    profile: &str,
) -> Result<()> {
    let AllowList {
        field,
        who,
        entries: list,
        source,
    } = *list;
    if listed(list, provider, harness, profile) {
        return Ok(());
    }
    let name = harness.unwrap_or(provider.registration().id);
    let named = harness.map_or_else(String::new, |harness| format!(", harness = \"{harness}\""));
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
        "{{ provider = \"{}\"{named}, profile = \"{profile}\" }} under [delegation].{field} in config.toml",
        provider.registration().id
    );
    let next_step = if valid_profile_name(profile) {
        // The command replaces the list, so preserve existing shorthands and explicit pairs.
        let mut pairs: Vec<String> = match source {
            None => list.iter().map(ToString::to_string).collect(),
            Some(source) => source
                .iter()
                .map(|item| match item {
                    AllowItem::Shorthand(name) => name.clone(),
                    AllowItem::Explicit(entry) => entry.to_string(),
                })
                .collect(),
        };
        pairs.push(format!("{name}:{profile}"));
        format!(
            "Owner: run `se config set delegation.{field} {}` outside any managed agent tree (or add {table}), then retry.",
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
