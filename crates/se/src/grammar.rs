//! Presentation parsing over core's generated grammar. No state is accessed.
use clap::{
    Command,
    error::{ContextKind, ContextValue, ErrorKind},
};
use se_cli_spec::{self as cli_spec, CommonArgs};
use se_core::ops::{self, AnyOp};
use se_types::{Detail, IdempotencyKey, SeError, details};
use std::ffi::{OsStr, OsString};

#[path = "grammar/remote_failure.rs"]
mod remote_failure;

pub struct Invocation {
    pub operation: AnyOp,
    pub common: CommonArgs,
}

pub struct Failure {
    pub error: Box<SeError>,
    pub json: bool,
    pub remote: Option<RemoteFailure>,
}

pub struct RemoteFailure {
    pub key: Option<IdempotencyKey>,
}

/// Includes argv[0]. Compatibility refuses before clap or any state consumer.
pub fn parse(args: Vec<OsString>) -> std::result::Result<Invocation, Failure> {
    let args = cli_spec::spell_out_question(args);
    let arguments = args.get(1..).unwrap_or_default();
    let json = json_requested(&args);
    let parse = || -> se_types::Result<Invocation> {
        if let Some(error) = crate::compat::refusal(arguments) {
            return Err(error);
        }
        let mut command = cli_spec::cli_command();
        let matches = match command.try_get_matches_from_mut(&args) {
            Ok(matches) => matches,
            Err(error)
                if error.kind() == ErrorKind::MissingRequiredArgument
                    && has_flag(arguments, &["--help", "-h"]) =>
            {
                // The generated help selector is an operation, rather than
                // clap's early-exit action. Required input is irrelevant to it.
                help_grammar(command)
                    .try_get_matches_from(&args)
                    .map_err(|error| usage_error(error, &args))?
            }
            Err(error) => return Err(usage_error(error, &args)),
        };
        let common = CommonArgs::from_matches(&matches)?;
        let generated = if cli_spec::selected_meta(&matches)?.mutates() && common.key.is_none() {
            Some(IdempotencyKey::new(uuid::Uuid::new_v4().to_string())?)
        } else {
            None
        };
        let operation = cli_spec::from_matches_with_key(&matches, generated)?;
        Ok(Invocation { operation, common })
    };
    parse().map_err(|error| Failure {
        error: Box::new(error),
        json,
        remote: remote_failure::classify(&args),
    })
}

pub fn json_requested(args: &[OsString]) -> bool {
    has_flag(args.get(1..).unwrap_or_default(), &["--json"])
}

#[cfg(any(not(feature = "remote"), test))]
pub fn unavailable_remote_subject(
    args: &[OsString],
) -> Option<(&'static str, Option<RemoteFailure>)> {
    let arguments = args.get(1..).unwrap_or_default();
    if has_flag(arguments, &["--help", "-h", "--version", "-V"]) {
        return None;
    }
    let matches = cli_spec::cli_command()
        .ignore_errors(true)
        .try_get_matches_from(args)
        .ok()?;
    let subject = match matches.subcommand_name() {
        Some("watch") => "`se watch`",
        Some("remote") => "`se remote`",
        _ => return None,
    };
    Some((subject, remote_failure::classify(args)))
}

fn has_flag(args: &[OsString], names: &[&str]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_os_str() != OsStr::new("--"))
        .any(|arg| names.iter().any(|name| arg.as_os_str() == OsStr::new(name)))
}

pub(crate) fn help_grammar(command: Command) -> Command {
    command
        .mut_args(|arg| arg.required(false))
        .mut_subcommands(help_grammar)
}

fn context(error: &clap::Error, kind: ContextKind) -> String {
    error.get(kind).map(ToString::to_string).unwrap_or_default()
}

pub(crate) fn usage_error(error: clap::Error, args: &[OsString]) -> SeError {
    let argument = ops::diagnostic_word(&context(&error, ContextKind::InvalidArg)).to_owned();
    let command = error_command(args);
    let flag = argument.split_whitespace().next().unwrap_or_default();
    let missing_value = error.kind() == ErrorKind::InvalidValue
        && context(&error, ContextKind::InvalidValue).is_empty()
        && flag.starts_with('-')
        && args
            .iter()
            .position(|arg| arg == flag || arg.to_string_lossy() == format!("{flag}="))
            .is_some_and(|index| {
                args[index].to_string_lossy().ends_with('=')
                    || args
                        .get(index + 1)
                        .is_none_or(|next| next.to_string_lossy().starts_with('-'))
            });
    if missing_value {
        return SeError::new(Detail::UsageMissingArgument(
            details::UsageMissingArgument {
                command,
                argument: format!("a value for {argument}"),
            },
        ));
    }
    let detail = match error.kind() {
        ErrorKind::UnknownArgument if argument.starts_with('-') => Detail::UsageUnknownFlag(details::UsageUnknownFlag {
            reason: match argument.as_str() {
                "--registry-root" => "use --home DIR for the StateEngine state directory",
                "--project-root" | "--repo-root" | "--root" => "use se init --repo DIR to register a folder; --home selects StateEngine state",
                "--actor" | "--agent-id" | "--user-id" | "--human-actor" => "identity comes from the verified owner or launched session",
                _ => "unknown or inapplicable flag; inspect this command's --help",
            }.into(),
            flag: ops::diagnostic_word(&argument).into(),
            command,
        }),
        ErrorKind::InvalidSubcommand | ErrorKind::UnknownArgument => {
            let got = if argument.is_empty() { ops::diagnostic_word(&context(&error, ContextKind::InvalidSubcommand)).to_owned() } else { argument };
            let suggestion = match error.get(ContextKind::ValidSubcommand) {
                Some(ContextValue::Strings(commands)) => spelling(&got, commands),
                _ => None,
            };
            Detail::UsageUnknownCommand(details::UsageUnknownCommand { got, suggestion })
        }
        ErrorKind::ArgumentConflict => Detail::UsageConflictingFlags(details::UsageConflictingFlags {
            flags: vec![argument, ops::diagnostic_word(&context(&error, ContextKind::PriorArg)).into()],
        }),
        ErrorKind::MissingRequiredArgument => Detail::UsageMissingArgument(details::UsageMissingArgument {
            command, argument,
        }),
        _ => Detail::UsageInvalidValue(details::UsageInvalidValue {
            argument: argument.clone(),
            got: if context(&error, ContextKind::ValidValue).is_empty() {
                "<redacted>".into()
            } else {
                let value = context(&error, ContextKind::InvalidValue);
                if value.is_empty() { "<empty>".into() } else { value }
            },
            expected: {
                let expected = context(&error, ContextKind::ValidValue);
                if expected.is_empty() { format!("a valid value for {argument}") } else { expected }
            },
        }),
    };
    SeError::new(detail)
}

/// A second, diagnostics-only parse retains the recognized command prefix.
/// It consumes option values through Clap, so a home or task named after a
/// subcommand cannot be mistaken for the help target. Its matches never execute.
fn error_command(args: &[OsString]) -> String {
    let mut path = vec!["se".to_owned()];
    if let Ok(matches) = cli_spec::cli_command()
        .ignore_errors(true)
        .try_get_matches_from(args)
    {
        let mut current = &matches;
        while let Some((name, child)) = current.subcommand() {
            path.push(name.to_owned());
            current = child;
        }
    }
    path.join(" ")
}

/// Suggestions are selected only from clap's generated live siblings.
fn spelling(got: &str, commands: &[String]) -> Option<String> {
    if got.len() > 128 {
        return None;
    }
    commands
        .iter()
        .filter(|command| command.len() <= 128)
        .map(|command| (edit_distance(got, command), command))
        .filter(|(distance, _)| *distance <= 2)
        .min_by_key(|(distance, command)| (*distance, command.as_str()))
        .map(|(_, command)| command.clone())
}

fn edit_distance(left: &str, right: &str) -> usize {
    let right: Vec<_> = right.chars().collect();
    let mut row: Vec<_> = (0..=right.len()).collect();
    for (index, character) in left.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = index + 1;
        for (column, other) in right.iter().enumerate() {
            let previous = row[column + 1];
            row[column + 1] = (row[column + 1] + 1)
                .min(row[column] + 1)
                .min(diagonal + usize::from(character != *other));
            diagonal = previous;
        }
    }
    row[right.len()]
}

pub struct McpOptions {
    pub home: Option<std::path::PathBuf>,
    pub external_as: Option<String>,
    pub project: Option<String>,
    pub require_approval: bool,
    pub no_role: bool,
}

/// Streaming transport entry uses the same generated clap tree and global
/// syntax. Metadata/help stays on the ordinary store-free presentation path.
pub fn mcp_options(args: &[OsString]) -> Option<se_types::Result<McpOptions>> {
    let matches = cli_spec::cli_command().try_get_matches_from(args).ok()?;
    let m = matches.subcommand_matches("mcp")?;
    if m.get_flag("help") || m.get_flag("version") {
        return None;
    }
    let result = (|| {
        let external_as = m.get_one::<String>("as").cloned();
        let project = m.get_one::<String>("project").cloned();
        let require_approval = m.get_flag("require-approval");
        if require_approval && external_as.is_none() {
            return Err(SeError::invalid(
                "--require-approval",
                "`--as <agent>`: only an external seat bridge waits for Owner approval",
            ));
        }
        let no_role = m.get_flag("no-role");
        if no_role && external_as.is_none() {
            return Err(SeError::invalid(
                "--no-role",
                "`--as <agent>`: only an external seat bridge reads a saved agent role during initialize",
            ));
        }
        if project.is_some() && external_as.is_none() {
            return Err(SeError::invalid(
                "--project",
                "MCP session identity and request keys come from each protocol call; pass `--as <agent>` for an external seat",
            ));
        }
        if m.get_one::<String>("key").is_some() {
            return Err(SeError::invalid(
                "--key",
                "MCP session identity and request keys come from each protocol call",
            ));
        }
        if m.get_flag("read-only") {
            return Err(ops::unknown_flag(
                "--read-only",
                "se mcp",
                "only se status inspects a home read-only",
            ));
        }
        if m.get_flag("json") || m.get_flag("quiet") {
            return Err(SeError::invalid(
                "MCP output flags",
                "MCP owns its JSON-RPC stdout; use se mcp --stdio",
            ));
        }
        Ok(McpOptions {
            home: m.get_one::<String>("home").map(std::path::PathBuf::from),
            external_as,
            project,
            require_approval,
            no_role,
        })
    })();
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negative_values_are_invalid_and_empty_assignments_need_a_value()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for words in [
            vec!["se", "history", "--limit", "-5"],
            vec!["se", "history", "--limit=-5"],
        ] {
            let failure = parse(words.into_iter().map(OsString::from).collect())
                .err()
                .ok_or("negative limit accepted")?;
            assert!(
                matches!(failure.error.body.detail(), Detail::UsageInvalidValue(_)),
                "{:?}",
                failure.error.body
            );
        }
        for words in [
            vec!["se", "history", "--limit="],
            vec!["se", "init", "--provider="],
            vec!["se", "history", "--limit", "--json"],
        ] {
            let failure = parse(words.into_iter().map(OsString::from).collect())
                .err()
                .ok_or("empty value accepted")?;
            assert!(matches!(
                failure.error.body.detail(),
                Detail::UsageMissingArgument(_)
            ));
        }
        Ok(())
    }
    #[test]
    fn unenumerated_rejected_values_do_not_enter_diagnostics()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let args: Vec<OsString> = ["se", "--budget", "private-validator-capability"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let error = clap::Command::new("se")
            .arg(
                clap::Arg::new("budget")
                    .long("budget")
                    .value_parser(clap::value_parser!(u64)),
            )
            .try_get_matches_from(&args)
            .err()
            .ok_or("numeric validator unexpectedly accepted its input")?;
        let error = usage_error(error, &args);
        let Detail::UsageInvalidValue(detail) = error.body.detail() else {
            panic!("the invalid-value diagnostic must remain classified");
        };
        assert_eq!(detail.got, "<redacted>");
        assert!(!serde_json::to_string(&error.body)?.contains("private-validator-capability"));
        let args = ["se", "init", "--provider", "cloude"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let Err(failure) = parse(args) else {
            panic!("provider typo must refuse")
        };
        let Detail::UsageInvalidValue(detail) = failure.error.body.detail() else {
            panic!("the enumerated diagnostic must remain classified");
        };
        assert_eq!(detail.got, "cloude");
        Ok(())
    }

    #[test]
    fn explicit_help_never_retains_option_values()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for (path, expected) in [
            (vec!["--token=private-inline-capability"], "--token"),
            (vec!["-tprivate-inline-capability"], "-t"),
            (vec!["foo", "--x=private-inline-capability"], "foo --x"),
            (vec!["msg", "-tprivate-inline-capability"], "msg -t"),
        ] {
            let args = ["se", "help", "--"]
                .into_iter()
                .chain(path)
                .map(OsString::from)
                .collect();
            let invocation = match parse(args) {
                Ok(invocation) => invocation,
                Err(_) => panic!("explicit help must reach the metadata reader"),
            };
            let error = cli_spec::metadata_output(&invocation.operation)
                .err()
                .ok_or("unknown help target must refuse")?;
            let Detail::UsageUnknownCommand(detail) = error.body.detail() else {
                panic!("unknown help target must retain its command diagnostic");
            };
            assert_eq!(detail.got, expected);
            assert!(!serde_json::to_string(&error.body)?.contains("private-inline-capability"));
        }
        Ok(())
    }
    #[test]
    fn unknown_options_never_retain_values() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        for prefix in [
            vec!["se"],
            vec!["se", "doctor"],
            vec!["se", "msg", "send"],
            vec!["se", "--"],
            vec!["se", "doctor", "--"],
        ] {
            for (option, expected) in [
                ("--token=private-inline-capability", "--token"),
                ("-tprivate-inline-capability", "-t"),
                ("-t=private-inline-capability", "-t"),
            ] {
                let args = prefix
                    .iter()
                    .copied()
                    .chain([option])
                    .map(OsString::from)
                    .collect();
                let Err(failure) = parse(args) else {
                    panic!("an unknown option must refuse");
                };
                match failure.error.body.detail() {
                    Detail::UsageUnknownFlag(detail) => assert_eq!(detail.flag, expected),
                    Detail::UsageUnknownCommand(detail) => assert_eq!(detail.got, expected),
                    _ => panic!("the option must retain its diagnostic"),
                }
                assert!(
                    !serde_json::to_string(&failure.error.body)?
                        .contains("private-inline-capability")
                );
            }
        }
        Ok(())
    }
    #[test]
    fn project_refusal_on_machine_ops_explains_the_scope()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for (leaf, command) in [("up", "se up"), ("down", "se down")] {
            let args = ["se", leaf, "--project", "p"]
                .into_iter()
                .map(OsString::from)
                .collect();
            let Err(failure) = parse(args) else {
                panic!("the project selector must refuse on {command}");
            };
            let Detail::UsageUnknownFlag(detail) = failure.error.body.detail() else {
                panic!("the refusal must stay usage-classified for {command}");
            };
            assert_eq!(detail.flag, "--project");
            assert_eq!(detail.command, command);
            assert!(detail.reason.contains("whole machine"), "{}", detail.reason);
            assert!(
                detail.reason.contains("without --project"),
                "{}",
                detail.reason
            );
            let envelope = se_types::ErrorEnvelope::new(
                failure.error.body.clone(),
                &se_types::RenderCx::default(),
            )?;
            assert_eq!(
                envelope.message(),
                format!("`{command}` does not accept --project: {}", detail.reason)
            );
            assert_eq!(envelope.remedy().text, format!("Use `{command} --help`"));
            let json = serde_json::to_string(&envelope)?;
            assert!(json.contains("whole machine"), "{json}");
            assert!(json.contains("without --project"), "{json}");
        }
        Ok(())
    }
    #[test]
    fn help_advertises_project_only_where_supported()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let usage = |args: &[&str]| -> std::result::Result<String, Box<dyn std::error::Error>> {
            let argv = std::iter::once("se")
                .chain(args.iter().copied())
                .map(OsString::from)
                .collect();
            let invocation = match parse(argv) {
                Ok(invocation) => invocation,
                Err(_) => return Err("help invocation must parse".into()),
            };
            let Some(se_core::ops::AnyOutput::MetaHelp(envelope)) =
                cli_spec::metadata_output(&invocation.operation)?
            else {
                return Err("help must produce help output".into());
            };
            Ok(envelope.value.usage)
        };
        for (args, label) in [
            (&["help", "watch"][..], "se watch"),
            (&["help", "up"][..], "se up"),
            (&["help", "down"][..], "se down"),
            (&["help", "doctor"][..], "se doctor"),
            (&["help", "remote"][..], "se remote"),
        ] {
            let text = usage(args)?;
            assert!(
                !text.contains("--project"),
                "{label} help must not advertise --project:\n{text}"
            );
        }
        for (args, label) in [
            (&["help", "msg", "send"][..], "se msg send"),
            (&["--help"][..], "se"),
        ] {
            let text = usage(args)?;
            assert!(
                text.contains("--project"),
                "{label} help keeps --project:\n{text}"
            );
        }
        Ok(())
    }
}
