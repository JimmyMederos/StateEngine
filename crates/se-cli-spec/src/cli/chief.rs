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
        "chief.launch" => c
            .arg(value("task").help("Task text handed to the Chief of Staff for this launch"))
            .arg(toggle("detach").help("Run headless instead of in a window"))
            .arg(
                toggle("override_live")
                    .long("force")
                    .help("Stop the Chief of Staff's existing sessions before relaunching"),
            ),
        "chief.resume" => c
            .arg(
                positional("session", 1, false)
                    .help("Saved session to reopen; the latest when omitted"),
            )
            .arg(toggle("detach").help("Run headless instead of in a window"))
            .arg(
                toggle("override_live")
                    .long("force")
                    .help("Stop the Chief of Staff's existing sessions before resuming"),
            ),
        "chief.stop" => {
            c.arg(toggle("release").help("Also release the Chief of Staff's reserved resources"))
        }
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
        "chief.status" => AnyOp::ChiefStatus(ChiefStatus {}),
        "chief.launch" | "chief.resume" => {
            let launch = AgentLaunch {
                target_agent_id: None,
                resume: (name == "chief.resume")
                    .then(|| {
                        se_types::ResumeSelection::from_cli(Some(
                            text(m, "session").unwrap_or_else(|| "latest".into()),
                        ))
                    })
                    .transpose()?
                    .flatten(),
                model: None,
                task: (name == "chief.launch").then(|| text(m, "task")).flatten(),
                detach: flag(m, "detach"),
                override_live: flag(m, "override_live"),
                force_selection: None,
                idempotency_key: key()?,
                owner_agent: None,
                owner_provider: None,
            };
            if name == "chief.launch" {
                AnyOp::ChiefLaunch(ChiefLaunch(launch))
            } else {
                AnyOp::ChiefResume(ChiefResume(launch))
            }
        }
        "chief.stop" => AnyOp::ChiefStop(ChiefStop(AgentStop {
            target_agent_id: None,
            idempotency_key: key()?,
            owner_agent: None,
            all: false,
            release: flag(m, "release"),
        })),
        "chief.attach" => AnyOp::ChiefAttach(ChiefAttach {
            idempotency_key: key()?,
        }),
        "chief.revoke" => AnyOp::ChiefRevoke(ChiefRevoke {
            idempotency_key: key()?,
        }),
        _ => return Err(unknown(name)),
    })
}
