//! The commands that carry an agent between data homes.
use super::{positional, required, text, value};
use clap::{ArgMatches, Command};
use se_core::ops::{AgentExport, AgentImport, AgentMove, AnyOp};
use se_types::{IdempotencyKey, Result};

pub(super) fn help(name: &str) -> Option<&'static str> {
    Some(match name {
        "agent.export" | "agent.move" => {
            "Write a saved agent's settings, note and history to a bundle for another data home; --move-to also closes it here"
        }
        "agent.import" => {
            "Recreate an exported agent in this project, with its settings, note and history"
        }
        _ => return None,
    })
}

pub(super) fn input_command(name: &str, c: Command) -> Command {
    match name {
        "agent.export" => c
            .arg(positional("agent", 1, true).help("Saved agent name or ID to export"))
            .arg(value("output").value_name("FILE").help("Write the bundle to this new file instead of printing it; an existing file is never replaced")),
        "agent.move" => c.arg(
            value("move-to")
                .value_name("HOME")
                .requires("output")
                .help("Also close the agent in this home, recording where it goes: it never launches or changes here again, and its history stays readable. HOME is your own label, such as laptop"),
        ),
        "agent.import" => c
            .arg(positional("file", 1, true).help("Bundle file from se agent export, or - for standard input"))
            .arg(value("name").help("Name for the agent here instead of the bundle's"))
            .arg(value("profile").help("Named permission profile here instead of the bundle's")),
        _ => c,
    }
}

pub(super) fn decode(
    name: &str,
    m: &ArgMatches,
    key: &impl Fn() -> Result<IdempotencyKey>,
) -> Result<Option<AnyOp>> {
    Ok(Some(match name {
        "agent.export" => AnyOp::AgentExport(AgentExport {
            agent: required(m, "agent")?,
            output: text(m, "output").map(Into::into),
        }),
        "agent.move" => AnyOp::AgentMove(AgentMove {
            agent: required(m, "agent")?,
            to: required(m, "move-to")?,
            through: None,
            idempotency_key: key()?,
            output: text(m, "output").map(Into::into),
        }),
        "agent.import" => AnyOp::AgentImport(AgentImport {
            bundle: serde_json::Value::Null,
            name: text(m, "name"),
            profile: text(m, "profile"),
            idempotency_key: key()?,
            source: Some(required(m, "file")?.into()),
        }),
        _ => return Ok(None),
    }))
}
