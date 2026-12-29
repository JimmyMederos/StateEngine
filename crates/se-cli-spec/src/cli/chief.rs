//! `se chief`: the Owner's Chief of Staff controls, the Chief of Staff's
//! directives and inbox, and a captain's escalation. Attach and revoke name
//! their project as a positional that selects it exactly like `-p`; the
//! directives name an attached project the host resolves for the caller.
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
        "chief.send" => mail(
            attached(c).arg(body("Message text; - reads it from stdin")),
            "note",
        ),
        "chief.assign" => {
            attached(c).arg(body("What the captain should do; - reads it from stdin"))
        }
        "chief.wake" => attached(c),
        "chief.inbox" => c
            .arg(
                positional("target", 1, false)
                    .help("Attached project name or ID; every attached project when omitted"),
            )
            .arg(toggle("all").help("Include read and dismissed mail, not only unread"))
            .arg(
                value("limit")
                    .default_value("20")
                    .help("Most messages per project"),
            )
            .arg(value("cursor").help("Cursor from a previous page of the same one project")),
        "chief.read" => attached(c)
            .arg(positional("msg_id", 2, true).help("Message ID from se chief inbox"))
            .arg(
                value("budget")
                    .default_value("262144")
                    .help("Maximum serialized reply bytes, checked before marking read"),
            ),
        "chief.dismiss" => {
            attached(c).arg(positional("msg_id", 2, true).help("Message ID from se chief inbox"))
        }
        "chief.escalate" => mail(
            c.arg(
                positional("body", 1, true)
                    .help("What the Chief of Staff should know or decide; - reads it from stdin"),
            ),
            "blocker",
        ),
        _ => c,
    }
}

fn attached(c: Command) -> Command {
    c.arg(positional("target", 1, true).help("Attached project name or ID"))
}

fn body(help: &'static str) -> Arg {
    positional("body", 2, true).help(help)
}

/// The mail options `se msg send` also takes, with this command's default kind.
fn mail(c: Command, kind: &'static str) -> Command {
    c.arg(
        value("kind")
            .default_value(kind)
            .value_parser([
                "note", "task", "question", "answer", "blocker", "done", "handoff", "finding",
            ])
            .help("Message kind: note, task, question, answer, blocker, done, handoff or finding"),
    )
    .arg(
        Arg::new("refs")
            .long("ref")
            .action(ArgAction::Append)
            .help("Event ID this one references; repeat for each"),
    )
    .arg(
        value("reply_to")
            .long("reply-to")
            .help("Message ID this one directly answers"),
    )
    .arg(
        toggle("no_wake")
            .long("no-wake")
            .help("Keep it unread without waking the recipient"),
    )
}

fn kind(m: &ArgMatches) -> Result<se_core::commit::MessageKind> {
    serde_json::from_value(serde_json::Value::String(required(m, "kind")?))
        .map_err(|_| SeError::invalid("kind", "a registered message kind"))
}

fn message_id(m: &ArgMatches) -> Result<se_types::MessageId> {
    required(m, "msg_id")?
        .parse()
        .map_err(|_| SeError::invalid("message ID", "a canonical msg_ ID"))
}

fn reply_to(m: &ArgMatches) -> Result<Option<se_types::MessageId>> {
    text(m, "reply_to")
        .map(se_types::MessageId::from_legacy)
        .transpose()
}

/// The project a `chief attach`/`chief revoke` positional selects. Naming it
/// twice, with `-p` as well, is refused rather than silently preferring one.
pub(super) fn selected_project(name: &str, m: &ArgMatches) -> Result<Option<String>> {
    if name == "remote.atlas" {
        // `--project` names the destination project ID on the paired remote host,
        // never a local project selector.
        return Ok(None);
    }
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
        "chief.launch" | "chief.resume" => decode_launch(name, m, key)?,
        "chief.stop" => AnyOp::ChiefStop(ChiefStop(AgentStop {
            target_agent_id: None,
            expected_session_id: None,
            if_idle: false,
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
        "chief.send" => AnyOp::ChiefSend(ChiefSend {
            project: required(m, "target")?,
            body: required(m, "body")?,
            kind: kind(m)?,
            refs: many(m, "refs"),
            reply_to: reply_to(m)?,
            quiet: flag(m, "no_wake"),
            idempotency_key: key()?,
            chief: None,
        }),
        "chief.assign" => AnyOp::ChiefAssign(ChiefAssign {
            project: required(m, "target")?,
            body: required(m, "body")?,
            idempotency_key: key()?,
            chief: None,
        }),
        "chief.wake" => AnyOp::ChiefWake(ChiefWake {
            project: required(m, "target")?,
        }),
        "chief.inbox" => AnyOp::ChiefInbox(ChiefInbox {
            project: text(m, "target"),
            all: flag(m, "all"),
            limit: number(m, "limit")?,
            cursor: text(m, "cursor").map(Cursor::new).transpose()?,
        }),
        "chief.read" => AnyOp::ChiefRead(ChiefRead {
            project: required(m, "target")?,
            msg_id: message_id(m)?,
            budget: required(m, "budget")?
                .parse()
                .map_err(|_| SeError::invalid("budget", "512..1048576 bytes"))?,
        }),
        "chief.dismiss" => AnyOp::ChiefDismiss(ChiefDismiss {
            project: required(m, "target")?,
            msg_id: message_id(m)?,
        }),
        "chief.escalate" => AnyOp::ChiefEscalate(ChiefEscalate {
            body: required(m, "body")?,
            kind: kind(m)?,
            refs: many(m, "refs"),
            reply_to: reply_to(m)?,
            quiet: flag(m, "no_wake"),
            idempotency_key: key()?,
            chief: None,
        }),
        _ => return Err(unknown(name)),
    })
}

fn decode_launch(
    name: &str,
    m: &ArgMatches,
    key: &impl Fn() -> Result<IdempotencyKey>,
) -> Result<AnyOp> {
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
        expected_harness: None,
        expected_model: None,
        expected_profile: None,
        idempotency_key: key()?,
        owner_agent: None,
        owner_provider: None,
    };
    Ok(if name == "chief.launch" {
        AnyOp::ChiefLaunch(ChiefLaunch(launch))
    } else {
        AnyOp::ChiefResume(ChiefResume(launch))
    })
}
