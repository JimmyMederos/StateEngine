//! `se chief`: the Owner's Chief of Staff controls. Attach and revoke name
//! their project as a positional that selects it exactly like `-p`.
use super::*;

pub(super) fn command(name: &str, c: Command) -> Command {
    match name {
        "chief.init" => c
            .arg(value("name").help("Saved name for the Chief of Staff (default: chief)"))
            .arg(
                value("provider")
                    .value_parser(clap::builder::PossibleValuesParser::new([
                        "claude", "codex",
                    ]))
                    .help("Provider saved in the Chief of Staff's profile: claude or codex"),
            ),
        "chief.attach" => c.arg(
            positional("target", 1, true)
                .help("Registered project name or ID to attach to the Chief of Staff"),
        ),
        "chief.revoke" => c.arg(
            positional("target", 1, true)
                .help("Registered project name or ID whose attachment ends now"),
        ),
        _ => c,
    }
}

/// The project a `chief attach`/`chief revoke` positional selects. Naming it
/// twice, with `-p` as well, is refused rather than silently preferring one.
pub(super) fn selected_project(name: &str, m: &ArgMatches) -> Result<Option<String>> {
    let flag = text(m, "project");
    if !matches!(name, "chief.attach" | "chief.revoke") {
        return Ok(flag);
    }
    match (text(m, "target"), flag) {
        (Some(_), Some(_)) => Err(SeError::invalid(
            "--project",
            "the project named once, as the positional argument; drop --project",
        )),
        (target, None) => Ok(target),
        (None, flag) => Ok(flag),
    }
}

pub(super) fn decode(
    name: &str,
    m: &ArgMatches,
    key: &impl Fn() -> Result<IdempotencyKey>,
) -> Result<AnyOp> {
    Ok(match name {
        "chief.init" => AnyOp::ChiefInit(ChiefInit {
            name: text(m, "name"),
            provider: text(m, "provider")
                .map(|value| {
                    serde_json::from_value(serde_json::Value::String(value))
                        .map_err(|_| SeError::invalid("provider", "claude or codex"))
                })
                .transpose()?,
            idempotency_key: key()?,
        }),
        "chief.show" => AnyOp::ChiefShow(ChiefShow {}),
        "chief.attach" => AnyOp::ChiefAttach(ChiefAttach {
            idempotency_key: key()?,
        }),
        "chief.revoke" => AnyOp::ChiefRevoke(ChiefRevoke {
            idempotency_key: key()?,
        }),
        _ => return Err(unknown(name)),
    })
}
