use super::*;
use se_types::remote::*;
pub(super) fn command(name: &str, c: Command) -> Command {
    let c =
        if name.starts_with("remote.") {
            c.arg(value("host").required(true).help(
                "Saved nonsecret remote host alias configured by the Owner; never a URL or key",
            ))
        } else {
            c
        };
    if name == "remote.launch" {
        c.arg(value("target").required(true).help(
            "Exact Owner-approved destination project-ID/agent-ID; uses its saved launch profile",
        )).arg(value("resume").num_args(0..=1).default_missing_value("latest").value_name("SESSION").help("Reopen the destination's latest saved conversation, or the one identified by SESSION"))
    } else if name == "remote.stop" {
        c.arg(
            value("target")
                .required(true)
                .help("Exact remote project-ID/agent-ID your remote launch started"),
        )
        .arg(
            value("session")
                .required(true)
                .help("Session ID returned by that remote launch; other sessions are refused"),
        )
    } else if name == "remote.delegate" {
        c.arg(value("target").required(true).help(
            "Exact Owner-approved destination project-ID/agent-ID; the worker starts beside it",
        ))
        .arg(value("task").required(true).help("Initial task prompt for the worker (1..16384 bytes)"))
        .arg(value("role").help("Short role label for the worker name tmp-<role>-<8hex>"))
        .arg(value("provider").value_parser(provider_value_parser()).help(format!(
            "Destination provider (default: the anchor's): {}",
            provider_list()
        )))
        .arg(value("profile").help(
            "Destination named profile (default: the anchor's); the destination must list the pair in [delegation].remote_allow",
        ))
        .arg(value("ttl").help("Lifetime in seconds (1..=86400); each machine lowers it to its cap"))
    } else if name == "remote.send" {
        c.arg(
            value("expected_host")
                .long("expected-host")
                .requires("expected_grant")
                .help("Pinned host ID from an earlier send; preserve for an uncertain retry"),
        )
        .arg(
            value("expected_grant")
                .long("expected-grant")
                .requires("expected_host")
                .help("Grant ID from the original pending/send receipt"),
        )
        .arg(
            value("target")
                .required(true)
                .help("Exact remote project-ID/agent-ID; never a local project selector"),
        )
        .arg(
            value("session")
                .required(true)
                .help("Expected current remote session ID"),
        )
        .arg(
            positional("body", 1, true)
                .help("Direct message UTF-8 text (1..32768 bytes); - reads stdin"),
        )
    } else {
        view_command(name, c)
    }
}

fn view_command(name: &str, c: Command) -> Command {
    let c = c
            .arg(value("target").action(ArgAction::Append).help(
                if name == "client.watch" {
                    "Agent name or project/agent pair; repeat, or omit for the current project's saved agents"
                } else {
                    "Exact remote project-ID/agent-ID; repeat, or omit for the grant's exact set"
                },
            ))
            .arg(
                value("budget")
                    .default_value("32768")
                    .help("Maximum encoded response bytes (1024..65536)"),
            );
    if name == "remote.list" {
        c.arg(
            value("limit")
                .default_value("20")
                .help("Maximum whole rows (1..100)"),
        )
        .arg(value("cursor").help("Opaque continuation from this same remote grant"))
    } else {
        c.arg(
            toggle("measure")
                .help("Include host observation ages for matched terminal timing comparisons"),
        )
        .arg(toggle("once").help("Return one page and exit; otherwise follow with bounded waits"))
        .arg(
            value("wait_ms")
                .long("wait-ms")
                .default_value("29000")
                .help("Bounded wait for this page (0..30000 milliseconds)"),
        )
        .arg(value("cursors").help("Opaque token or legacy JSON from the preceding watch page"))
        .arg(value("visible").help("Exact project-ID/agent-ID currently visible"))
    }
}

pub fn parse_remote_target(text: &str) -> Result<RemoteTarget> {
    let (project, agent) = text
        .split_once('/')
        .ok_or_else(|| SeError::invalid("remote target", "an exact project-ID/agent-ID"))?;
    Ok(RemoteTarget {
        project: se_types::ProjectId::from_legacy(project)?,
        agent: se_types::AgentId::from_legacy(agent)?,
    })
}
pub(super) fn decode(
    name: &str,
    m: &ArgMatches,
    key: impl FnOnce() -> Result<IdempotencyKey>,
) -> Result<AnyOp> {
    let host = if name.starts_with("remote.") {
        required(m, "host")?
    } else {
        String::new()
    };
    let number = |id| unsigned(m, id);
    Ok(match name {
        "remote.list" => AnyOp::RemoteList(RemoteListCall {
            host,
            request: RemoteList {
                targets: many(m, "target")
                    .iter()
                    .map(|s| parse_remote_target(s))
                    .collect::<Result<_>>()?,
                cursor: text(m, "cursor").map(Cursor::new).transpose()?,
                limit: super::number(m, "limit")?,
                budget: number("budget")?,
            },
        }),
        "remote.watch" | "client.watch" => watch(name, host, m)?,
        "remote.launch" => AnyOp::RemoteLaunch(RemoteLaunchCall {
            host,
            request: RemoteLaunch {
                target: parse_remote_target(&required(m, "target")?)?,
                resume: se_types::ResumeSelection::from_cli(text(m, "resume"))?,
                idempotency_key: key()?,
                ceiling: None,
            },
        }),
        "remote.stop" => AnyOp::RemoteStop(RemoteStopCall {
            host,
            request: RemoteStop {
                target: parse_remote_target(&required(m, "target")?)?,
                session: se_types::SessionId::from_legacy(required(m, "session")?)?,
                idempotency_key: key()?,
            },
        }),
        "remote.delegate" => delegate(host, m, key)?,
        "remote.send" => AnyOp::RemoteSend(RemoteSendCall {
            expected_binding: text(m, "expected_host")
                .map(|host| {
                    Ok::<_, SeError>(Box::new(se_core::ops::remote::RemoteBindingSelection {
                        host: RemoteHostId(se_types::Sha256::parse_hex(&host)?),
                        grant: required(m, "expected_grant")?.parse()?,
                    }))
                })
                .transpose()?,
            host,
            request: RemoteSend {
                target: parse_remote_target(&required(m, "target")?)?,
                session: se_types::SessionId::from_legacy(required(m, "session")?)?,
                body: se_types::Body::new(required(m, "body")?)?,
                idempotency_key: key()?,
            },
        }),
        _ => {
            return Err(SeError::invalid(
                "remote command",
                "list, watch, send, launch, stop or delegate",
            ));
        }
    })
}

/// Watch pages share one decoder for the source CLI and the destination viewer.
fn watch(name: &str, host: String, m: &ArgMatches) -> Result<AnyOp> {
    let local = name == "client.watch";
    let selectors = many(m, "target");
    let (targets, target_selectors) = if local {
        (Vec::new(), selectors)
    } else {
        let targets = selectors
            .iter()
            .map(|selector| parse_remote_target(selector))
            .collect::<Result<_>>()?;
        (targets, Vec::new())
    };
    let visible = text(m, "visible")
        .map(|selector| {
            parse_remote_target(&selector).map_err(|error| {
                if local {
                    SeError::invalid(
                        "watch target",
                        "--visible needs an exact project-ID/agent-ID",
                    )
                } else {
                    error
                }
            })
        })
        .transpose()?;
    let request = RemoteWatch {
        measure: flag(m, "measure"),
        targets,
        cursors: text(m, "cursors")
            .as_deref()
            .map(parse_watch_cursors)
            .transpose()?
            .unwrap_or_default(),
        visible,
        budget: unsigned(m, "budget")?,
    };
    let follow = !flag(m, "once");
    let wait_ms = unsigned(m, "wait_ms")?;
    Ok(if local {
        AnyOp::ClientWatch(ClientWatchCall {
            request,
            target_selectors,
            reader_id: None,
            wait_ms,
            follow,
        })
    } else {
        AnyOp::RemoteWatch(RemoteWatchCall {
            host,
            request,
            reader_id: None,
            follow,
            wait_ms,
        })
    })
}

fn unsigned(m: &ArgMatches, id: &str) -> Result<u32> {
    required(m, id)?
        .parse::<u32>()
        .map_err(|_| SeError::invalid(id, "a bounded unsigned integer"))
}

fn delegate(
    host: String,
    m: &ArgMatches,
    key: impl FnOnce() -> Result<IdempotencyKey>,
) -> Result<AnyOp> {
    Ok(AnyOp::RemoteDelegate(RemoteDelegateCall {
        host,
        request: RemoteDelegate {
            target: parse_remote_target(&required(m, "target")?)?,
            task: required(m, "task")?,
            role: text(m, "role"),
            provider: text(m, "provider")
                .map(|value| {
                    serde_json::from_value(serde_json::Value::String(value))
                        .map_err(|_| SeError::invalid("provider", provider_list()))
                })
                .transpose()?,
            profile: text(m, "profile"),
            ttl_seconds: text(m, "ttl")
                .map(|v| {
                    v.parse::<u32>()
                        .map_err(|_| SeError::invalid("ttl", "1..=86400 seconds"))
                })
                .transpose()?,
            idempotency_key: key()?,
        },
    }))
}
