//! Native human controls use a separate IPC branch, never a core/MCP data verb.
use super::{OwnerCommands, Presentation, grammar, init, pair, permissions, progress};
use clap::ArgMatches;
use se_core::ops::{AnyOp, AnyOutput, HelpOutput, Validate};
use se_host::remote::OwnerInput;
use se_types::{Detail, Result, SeError, details, terminal};
use std::{
    ffi::OsString,
    io::{self, Write},
};
pub enum Input {
    Ready(OwnerInput),
}
impl Input {
    pub fn is_bootstrap(&self) -> bool {
        matches!(self, Self::Ready(OwnerInput::Bootstrap { .. }))
    }
    pub fn requires_terminal(&self) -> bool {
        match self {
            Self::Ready(input) => input.requires_terminal(),
        }
    }
    pub fn resolve(self) -> OwnerInput {
        match self {
            Self::Ready(input) => input,
        }
    }
}
pub fn help(operation: &AnyOp) -> Option<AnyOutput> {
    let AnyOp::MetaHelp(input) = operation else {
        return None;
    };
    input.validate().ok()?;
    if input.path.first().is_some_and(|part| part != "remote") {
        return None;
    }
    let mut command = grammar::command();
    command.build();
    for part in &input.path {
        command = command.find_subcommand(part)?.clone();
    }
    Some(
        HelpOutput {
            path: input.path.clone(),
            usage: command.render_long_help().to_string(),
        }
        .into(),
    )
}
pub fn entry<H: OwnerCommands + Presentation + 'static>(
    args: &[OsString],
    host: &'static H,
) -> Option<io::Result<u8>> {
    // A cheap candidate filter avoids constructing optional control grammar
    // for ordinary local CLI reads. Only the full parse below selects a route.
    if !args.iter().any(|word| word == "remote") {
        return None;
    }
    let command = if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        host.help_grammar(grammar::command())
    } else {
        grammar::command()
    };
    match command.clone().try_get_matches_from(args) {
        Ok(matches) => selected_control(&matches).map(|(name, selected)| run(name, selected, host)),
        Err(error) => {
            // Only a refused invocation needs diagnostic recognition. Parsed
            // option values cannot select a privileged control route.
            let matches = command
                .ignore_errors(true)
                .try_get_matches_from(args)
                .ok()?;
            selected_control(&matches)?;
            Some(host.write_error(
                &host.usage_error(error, args),
                &se_types::RenderCx::default(),
                host.json_requested(args),
                &mut io::stdout().lock(),
                &mut io::stderr().lock(),
            ))
        }
    }
}
fn selected_control(matches: &ArgMatches) -> Option<(&str, &ArgMatches)> {
    let (name, selected) = matches.subcommand_matches("remote")?.subcommand()?;
    grammar::CONTROLS
        .contains(&name)
        .then_some((name, selected))
}
fn run<H: OwnerCommands + Presentation + 'static>(
    name: &str,
    m: &ArgMatches,
    host: &'static H,
) -> io::Result<u8> {
    let (mut stdout, mut stderr) = (io::stdout().lock(), io::stderr().lock());
    // Saved bindings from earlier releases omit the flag, but this private
    // pipe always owes the source a structured native refusal.
    let json = m.get_flag("json") || name == "__authorize";
    if m.get_flag("read-only") && !m.get_flag("help") {
        let error = SeError::new(Detail::UsageUnknownFlag(details::UsageUnknownFlag {
            flag: "--read-only".into(),
            command: format!("se remote {name}"),
            reason: se_cli_spec::NOT_READ_ONLY.into(),
        }));
        let cx = se_types::RenderCx::default();
        return host.write_error(&error, &cx, json, &mut stdout, &mut stderr);
    }
    if name == "permissions" && !m.get_flag("help") {
        return permissions::command(m, json, &mut stdout, &mut stderr, host);
    }
    if name == "init" && !m.get_flag("help") {
        return init::run(m, json, &mut stdout, &mut stderr, host);
    }
    if matches!(name, "approvals" | "approve" | "deny")
        && !m.get_flag("help")
        && !m.get_flag("version")
    {
        drop((stdout, stderr));
        return host.approvals(name, m);
    }
    let result = (|| {
        if m.get_flag("help") {
            return Ok((Some(control_help(name)?.into()), None));
        }
        if m.get_flag("version") || m.get_one::<String>("project").is_some() {
            return Err(invalid(
                "remote controls accept --home, not --project or --version",
            ));
        }
        if name == "__accept" && !json {
            return Err(invalid(
                "protected SSH bootstrap requires structured pipe output",
            ));
        }
        let input = grammar::decode(name, m)?;
        let cx = host.resolve_owner(
            text(m, "home").map(Into::into),
            m.get_flag("no_color"),
            json,
        )?;
        let output = pair::execute(host, &cx, input, &mut |event| {
            progress::write(event, json, &mut stderr)
        })?;
        Ok((None, Some(output)))
    })();
    match result {
        Ok((Some(help), _)) => host.write_output(&help, json, false, &mut stdout),
        Ok((_, Some(se_host::remote::OwnerOutput::Bootstrap(session)))) => {
            write_bootstrap_json(&mut stdout, &session)?;
            stdout.flush()?;
            Ok(0)
        }
        Ok((_, Some(se_host::remote::OwnerOutput::Plain(mut output)))) => {
            if name == "__authorize" {
                return authorize(m, &output.value, &mut stdout, host);
            }
            if json && name == "add" {
                output.value["permission_review"] = serde_json::json!({
                    "state":"skipped",
                    "reason":"Launch permission review requires a native Owner terminal.",
                    "launch_command":["se","remote","permissions","--name",required(m,"name").map_err(io::Error::other)?,"--launch"],
                });
            }
            if json {
                write_owner_json(&mut stdout, *output)?;
            } else if name == "add" {
                writeln!(
                    stdout,
                    "Connected to {} ({}).",
                    terminal::line(output.value["name"].as_str().unwrap_or("machine")),
                    if output.value["reused"].as_bool() == Some(true) {
                        "reused"
                    } else {
                        "saved"
                    }
                )?;
            } else {
                let text = serde_json::to_string_pretty(&output.value).map_err(io::Error::other)?;
                writeln!(stdout, "{}", terminal::json(&text))?;
            }
            stdout.flush()?;
            if name == "add" && !json {
                permissions::review(m, &mut stdout, host)?;
            }
            Ok(0)
        }
        Ok(_) => Err(io::Error::other("remote control produced no result")),
        Err(error) => host.write_error(
            &error,
            &se_types::RenderCx::default(),
            json,
            &mut stdout,
            &mut stderr,
        ),
    }
}
fn control_help(name: &str) -> Result<HelpOutput> {
    let mut command = grammar::command();
    command.build();
    let command = command
        .find_subcommand("remote")
        .and_then(|c| c.find_subcommand(name))
        .ok_or_else(|| invalid("known control help"))?;
    Ok(HelpOutput {
        path: vec!["remote".into(), name.into()],
        usage: command.clone().render_long_help().to_string(),
    })
}
fn write_owner_json(out: impl Write, output: se_host::OperationOutput) -> io::Result<()> {
    terminal::write_json_line(
        out,
        &serde_json::json!({"schema":output.schema,"value":output.value}),
    )
}
/// Serializes a protected bootstrap reply straight from its zeroized struct
/// without passing the `LinkSecret` through an unzeroized `serde_json::Value`.
fn write_bootstrap_json(
    out: impl Write,
    session: &se_host::remote::BootstrapSession,
) -> io::Result<()> {
    #[derive(serde::Serialize)]
    struct Envelope<'a> {
        schema: &'static str,
        value: &'a se_host::remote::BootstrapSession,
    }
    terminal::write_json_line(
        out,
        &Envelope {
            schema: "stateengine.remote-control/v1",
            value: session,
        },
    )
}

pub(crate) fn text(m: &ArgMatches, name: &str) -> Option<String> {
    m.get_one::<String>(name).cloned()
}
pub(crate) fn required(m: &ArgMatches, name: &str) -> Result<String> {
    text(m, name).ok_or_else(|| invalid(name))
}
pub(crate) fn invalid(expected: &str) -> SeError {
    SeError::invalid("remote control", expected)
}

/// This SSH command exits after authorizing one native application channel.
/// The shared forward and native host retain all persistent connection state.
fn authorize<H: OwnerCommands + Presentation>(
    m: &ArgMatches,
    identity: &serde_json::Value,
    stdout: &mut impl Write,
    host: &H,
) -> io::Result<u8> {
    let cx = host
        .resolve_owner(
            text(m, "home").map(Into::into),
            m.get_flag("no_color"),
            true,
        )
        .map_err(io::Error::other)?;
    let mut input = io::stdin().lock();
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(32769));
    let mut limited = std::io::Read::take(&mut input, 32769);
    let count = std::io::BufRead::read_until(&mut limited, b'\n', &mut bytes)?;
    if count == 0 || count > 32768 || bytes.last() != Some(&b'\n') {
        return Err(io::Error::other(
            "SSH authorization requires one bounded input frame",
        ));
    }
    let request: se_host::remote::ssh::SshRequest = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("SSH authorization input is malformed"))?;
    use se_host::remote::ssh::{AuthorizationResult, PermissionsResult, SshRequest, StartResult};
    let mut permissions = |destination, input| {
        let result = host
            .execute_owner(&cx, Input::Ready(input))
            .and_then(se_host::remote::OwnerOutput::into_plain)
            .map(|output| output.value)
            .map_err(|error| error.body);
        ssh_reply(
            stdout,
            &PermissionsResult {
                host: destination,
                result,
            },
        )
    };
    let request = match request {
        SshRequest::Authorize(request) => request,
        SshRequest::Start(request) => {
            let actual: StartResult = serde_json::from_value(identity.clone())
                .map_err(|_| io::Error::other("native SSH restart identity is malformed"))?;
            if request.start != actual.host {
                return Err(io::Error::other(
                    "native SSH restart refused a different saved machine",
                ));
            }
            return ssh_reply(stdout, &actual);
        }
        SshRequest::Permissions(request) => {
            return permissions(request.permissions, OwnerInput::SourcePermissions(request));
        }
        SshRequest::LaunchPermissions(request) => {
            return permissions(
                request.launch_permissions,
                OwnerInput::LaunchPermissions(request),
            );
        }
    };
    let channel = request.channel;
    let result = host
        .execute_owner(&cx, Input::Ready(OwnerInput::Authorize(request)))
        .and_then(se_host::remote::OwnerOutput::into_plain)
        .and_then(|output| {
            serde_json::from_value(output.value)
                .map_err(|_| invalid("native SSH authorization result"))
        })
        .map_err(|error| error.body);
    ssh_reply(stdout, &AuthorizationResult { channel, result })
}

fn ssh_reply(out: &mut impl Write, value: &impl serde::Serialize) -> io::Result<u8> {
    terminal::write_json_line(&mut *out, value)?;
    out.flush()?;
    Ok(0)
}

#[test]
fn owner_json_escapes_controls_without_changing_names() -> io::Result<()> {
    let name = "worker\u{0080}\u{009f}\u{200e}\u{2028}\u{202e}\u{2066}";
    let output = se_host::OperationOutput {
        schema: "fixture".into(),
        value: serde_json::json!({ (name): name }),
        window: None,
    };
    let mut bytes = Vec::new();
    write_owner_json(&mut bytes, output)?;
    let serialized = String::from_utf8(bytes).map_err(io::Error::other)?;
    assert!(serialized.contains(r"\u0080\u009f\u200e\u2028\u202e\u2066"));
    assert!(serialized.is_ascii(), "{serialized:?}");
    let decoded: serde_json::Value = serde_json::from_str(&serialized).map_err(io::Error::other)?;
    assert_eq!(decoded["value"][name], name);
    Ok(())
}
