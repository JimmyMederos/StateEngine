//! Built-in harness identity and declarative defaults shared by every ingress.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub struct HarnessRegistration {
    pub provider: Provider,
    pub id: &'static str,
    /// The id this harness carried before a rename; still accepted on read and
    /// kept as its persisted storage key so existing state needs no migration.
    pub legacy_id: Option<&'static str>,
    pub title: &'static str,
    pub selection_title: &'static str,
    pub driver: &'static str,
    pub default_command: &'static str,
    /// Built-in selections are distinct from named protocol descriptors.
    pub selectable: bool,
    pub seed_profile: bool,
    pub detached_no_approval: bool,
}

/// Apply a consumer macro to the canonical harness rows, in registry order.
///
/// Each row is `Variant field [default attr] [config skip attr] [legacy id and
/// variant] { declarative defaults }`. `harness/registry.json` carries the same
/// rows for scripts, and the `harness_registry` test holds the two equal.
#[macro_export]
macro_rules! with_harness_registry {
    ($consumer:ident) => {
        $consumer! {
            Claude claude [#[default]] [] [] {
                id: "claude", title: "Claude Code", selection_title: "Claude Code",
                driver: "claude-stream-json", command: "claude",
                selectable: true, seed_profile: false,
                detached_no_approval: false
            };
            Codex codex [] [] [] {
                id: "codex", title: "Codex", selection_title: "Codex",
                driver: "codex-app-server", command: "codex",
                selectable: true, seed_profile: false,
                detached_no_approval: false
            };
            Grapt grapt [] [#[serde(skip_serializing_if = "is_default_provider")]] ["secode" "SeCode"] {
                id: "grapt", title: "Grapt", selection_title: "Grapt",
                driver: "grapt-native", command: "grapt",
                selectable: true, seed_profile: true,
                detached_no_approval: true
            };
            Acp acp [] [#[serde(skip_serializing_if = "is_default_provider")]] [] {
                id: "acp", title: "ACP harness", selection_title: "Configured protocol agent",
                driver: "acp-stdio", command: "",
                selectable: false, seed_profile: false,
                detached_no_approval: false
            };
        }
    };
}

macro_rules! legacy_id {
    () => {
        None
    };
    ($id:literal) => {
        Some($id)
    };
}

macro_rules! define_registry {
    ($($variant:ident $field:ident [$($default:tt)*] [$($skip:tt)*] [$($legacy_id:literal $legacy_variant:literal)?] {
        id: $id:literal, title: $title:literal, selection_title: $selection_title:literal, driver: $driver:literal, command: $command:literal,
        selectable: $selectable:literal, seed_profile: $seed:literal,
        detached_no_approval: $detached:literal
    };)*) => {
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "lowercase")]
        pub enum Provider {
            $($($default)* #[serde(rename = $id $(, alias = $legacy_id)?)] $variant,)*
        }

        pub const HARNESS_REGISTRY: &[HarnessRegistration] = &[$(HarnessRegistration {
            provider: Provider::$variant,
            id: $id, legacy_id: legacy_id!($($legacy_id)?), title: $title, selection_title: $selection_title, driver: $driver, default_command: $command,
            selectable: $selectable, seed_profile: $seed, detached_no_approval: $detached,
        },)*];
    };
}
crate::with_harness_registry!(define_registry);

impl Provider {
    pub const fn registration(self) -> &'static HarnessRegistration {
        // The enum and table are emitted in the same registry order.
        &HARNESS_REGISTRY[self as usize]
    }

    pub const fn id(self) -> &'static str {
        self.registration().id
    }

    /// Accepts the canonical id and any legacy id a renamed harness carried.
    pub fn from_id(id: &str) -> Option<Self> {
        HARNESS_REGISTRY
            .iter()
            .find(|row| row.id == id || row.legacy_id == Some(id))
            .map(|row| row.provider)
    }

    /// The key persisted in store rows; a renamed harness keeps its legacy key
    /// so existing rows, unique indexes and lookups stay byte-identical.
    pub fn storage_key(self) -> &'static str {
        self.registration().legacy_id.unwrap_or(self.id())
    }

    /// Whether `schema` is `<id>.<name>` under this harness's current or legacy id.
    pub fn owns_schema(self, schema: Option<&str>, name: &str) -> bool {
        let under =
            |id: &str| schema.and_then(|s| s.strip_prefix(id)?.strip_prefix('.')) == Some(name);
        under(self.id()) || self.registration().legacy_id.is_some_and(under)
    }
}
