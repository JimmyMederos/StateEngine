//! Legacy configuration keys and shared harness defaults, emitted from the registry.
use super::{Provider, default_profile};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_profile")]
    pub profile: String,
    /// Copied into a new private service profile, never used as its write target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_profile: Option<String>,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            command: None,
            model: String::new(),
            profile: default_profile(),
            seed_profile: None,
        }
    }
}

fn is_default_provider(value: &ProviderConfig) -> bool {
    value.command.is_none()
        && value.model.is_empty()
        && value.profile == "default"
        && value.seed_profile.is_none()
}

macro_rules! define_providers {
    ($($variant:ident $field:ident [$($default:tt)*] [$($skip:tt)*] [$($legacy_id:literal $legacy_variant:literal)?] $metadata:tt;)*) => {
        #[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct Providers {
            $(#[serde(default $(, alias = $legacy_id)?)] $($skip)* pub $field: ProviderConfig,)*
        }

        impl Providers {
            pub fn get(&self, provider: Provider) -> &ProviderConfig {
                match provider { $(Provider::$variant => &self.$field,)* }
            }
            pub fn set_default_profile(&mut self, profile: &str) -> bool {
                let mut changed = false;
                $(
                    if self.$field.profile != profile {
                        self.$field.profile = profile.into();
                        changed = true;
                    }
                )*
                changed
            }
            pub fn all_default_profile(&self, profile: &str) -> bool {
                true $(&& self.$field.profile == profile)*
            }
            pub fn set_init_default_profile(&mut self, profile: &str, include_grapt: bool) -> bool {
                let mut changed = false;
                for slot in [&mut self.claude, &mut self.codex, &mut self.acp] {
                    if slot.profile != profile {
                        slot.profile = profile.into();
                        changed = true;
                    }
                }
                if (include_grapt || !is_default_provider(&self.grapt))
                    && self.grapt.profile != profile
                {
                    self.grapt.profile = profile.into();
                    changed = true;
                }
                changed
            }
            pub fn all_init_default_profile(&self, profile: &str, include_grapt: bool) -> bool {
                self.claude.profile == profile
                    && self.codex.profile == profile
                    && self.acp.profile == profile
                    && (!(include_grapt || !is_default_provider(&self.grapt))
                        || self.grapt.profile == profile)
            }
        }
    };
}
se_types::with_harness_registry!(define_providers);
