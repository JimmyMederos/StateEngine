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

const HERMES_LEGACY_STOCK_ENV: [&str; 6] = [
    "HERMES_HOME",
    "HERMES_MODEL",
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
];

fn is_legacy_stock_hermes_env(environment: &[String]) -> bool {
    environment.len() == HERMES_LEGACY_STOCK_ENV.len()
        && HERMES_LEGACY_STOCK_ENV.iter().all(|expected| {
            environment
                .iter()
                .any(|actual| actual.eq_ignore_ascii_case(expected))
        })
}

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
        && is_legacy_stock_hermes_env(&descriptor.environment)
        && permission.arguments.is_empty()
        && permission.environment.is_empty()
        && permission.mode.is_empty()
    {
        settings.mode = "default".into();
        settings.model_environment = None;
    }
}
