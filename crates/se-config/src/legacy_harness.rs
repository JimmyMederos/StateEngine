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

const OMP_STOCK_ARGS: [&str; 3] = ["acp", "--approval-mode", "always-ask"];

const OMP_LEGACY_STOCK_ENV: [&str; 10] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_OAUTH_TOKEN",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "PI_CONFIG_DIR",
    "PI_CODING_AGENT_DIR",
    "OMP_PROFILE",
];

const CLINE_LEGACY_STOCK_ENV: [&str; 2] = ["CLINE_DIR", "CLINE_DATA_DIR"];

fn is_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || path.starts_with(r"\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

fn is_stock_command(command: &str, name: &str, exe: &str) -> bool {
    if command == name {
        return true;
    }
    if !is_absolute_path(command) {
        return false;
    }
    let file_name = command.rsplit(['/', '\\']).next().unwrap_or("");
    file_name == name || file_name.eq_ignore_ascii_case(exe)
}

fn is_stock_cline_legacy_args(arguments: &[String]) -> bool {
    if arguments == ["--acp"] {
        return true;
    }
    arguments.len() == 2
        && arguments[1] == "--acp"
        && is_absolute_path(&arguments[0])
        && arguments[0]
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|file| file.eq_ignore_ascii_case("cline"))
}

fn is_exact_env_set(environment: &[String], expected: &[&str]) -> bool {
    environment.len() == expected.len()
        && expected.iter().all(|name| {
            environment
                .iter()
                .any(|actual| actual.eq_ignore_ascii_case(name))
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
        && is_exact_env_set(&descriptor.environment, &HERMES_LEGACY_STOCK_ENV)
        && permission.arguments.is_empty()
        && permission.environment.is_empty()
        && permission.mode.is_empty()
    {
        settings.mode = "default".into();
        settings.model_environment = None;
    } else if name == "omp"
        && uses_stock_slot
        && matches!(preset_name, "default" | "full")
        && is_stock_command(&descriptor.command, "omp", "omp.exe")
        && descriptor.arguments == ["acp"]
        && descriptor.model_arguments.is_empty()
        && descriptor.model_environment.is_none()
        && is_exact_env_set(&descriptor.environment, &OMP_LEGACY_STOCK_ENV)
        && permission.arguments.is_empty()
        && permission.environment.is_empty()
        && permission.mode.is_empty()
    {
        settings.arguments = OMP_STOCK_ARGS.into_iter().map(str::to_owned).collect();
        settings.mode = "default".into();
    } else if name == "cline"
        && uses_stock_slot
        && matches!(preset_name, "default" | "full")
        && is_stock_command(&descriptor.command, "node", "node.exe")
        && is_stock_cline_legacy_args(&descriptor.arguments)
        && descriptor.model_arguments.is_empty()
        && descriptor.model_environment.is_none()
        && is_exact_env_set(&descriptor.environment, &CLINE_LEGACY_STOCK_ENV)
        && permission.arguments.is_empty()
        && permission.environment.is_empty()
        && permission.mode.is_empty()
    {
        settings
            .arguments
            .extend(["--auto-approve".to_owned(), "false".to_owned()]);
        settings
            .values
            .insert("CLINE_NO_AUTO_UPDATE".into(), "1".into());
        settings.mode = "act".into();
    }
}
