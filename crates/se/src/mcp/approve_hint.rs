//! The `se external approve` command a bridge prints for a pending claim,
//! naming the data home when another terminal would not select it.
use std::path::PathBuf;

/// The data home to name in printed commands: absent when it is the default
/// home a terminal without `--home` or `SE_HOME` would select.
pub(super) fn home(state_home: &std::path::Path) -> Option<PathBuf> {
    match crate::bootstrap::default_home() {
        Ok(default) if default == state_home => None,
        _ => Some(state_home.to_owned()),
    }
}

/// `se external approve CLAIM`, naming the data home when it is not the
/// default, quoted for the platform shell.
pub(super) fn command(home: Option<&std::path::Path>, claim_id: &str) -> String {
    let mut argv = vec!["se".to_owned()];
    if let Some(home) = home {
        let Some(home) = se_core::ops::AgentCommand::home_argument(home) else {
            return format!(
                "se --home <this data home> external approve {claim_id} ({})",
                se_core::ops::AgentCommand::HOME_UNAVAILABLE
            );
        };
        argv.extend(["--home".to_owned(), home.to_owned()]);
    }
    argv.extend(["external".into(), "approve".into(), claim_id.to_owned()]);
    se_core::ops::AgentCommand::from_argv(argv).map_or_else(
        || format!("se external approve {claim_id}"),
        |command| command.command,
    )
}
