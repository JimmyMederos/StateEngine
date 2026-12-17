//! Exact unmodified legacy stock harness descriptor upgrades.
//! Customized descriptors and permission tables are preserved untouched.
use crate::config_policy::harness::{HarnessDescriptor, InvocationSettings, PermissionChoice};

const GROK_STOCK_ARGS: [&str; 6] = [
    "--no-auto-update",
    "--permission-mode",
    "default",
    "agent",
    "--no-leader",
    "stdio",
];

const HERMES_ADDED_ENV: [&str; 5] = [
    "HERMES_INFERENCE_PROVIDER",
    "OPENROUTER_BASE_URL",
    "CUSTOM_BASE_URL",
    "GEMINI_API_KEY",
    "XAI_API_KEY",
];

pub(crate) fn upgrade_stock_settings(
    name: &str,
    preset_name: &str,
    uses_stock_slot: bool,
    descriptor: &HarnessDescriptor,
    permission: &PermissionChoice,
    settings: &mut InvocationSettings,
) {
    if name == "grok"
        && descriptor.arguments == ["--no-auto-update", "agent", "stdio"]
        && permission.arguments.is_empty()
    {
        settings.arguments = GROK_STOCK_ARGS.into_iter().map(str::to_owned).collect();
    } else if name == "hermes"
        && uses_stock_slot
        && matches!(preset_name, "default" | "full")
        && descriptor.command == "hermes"
        && descriptor.arguments == ["acp"]
        && descriptor.model_arguments.is_empty()
        && descriptor.model_environment.as_deref() == Some("HERMES_MODEL")
        && permission.arguments.is_empty()
        && permission.environment.is_empty()
        && permission.mode.is_empty()
    {
        settings.mode = "default".into();
        settings.model_environment = None;
        for key in HERMES_ADDED_ENV {
            if !settings
                .environment
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(key))
            {
                settings.environment.push(key.into());
            }
        }
    }
}
