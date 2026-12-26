use super::*;
use se_types::code::{AtlasText as _, RelativePath};
use se_types::remote::*;
const ATLAS_SUBCOMMANDS: &[(&str, &str)] = &[
    ("find", "atlas.find"),
    ("inspect", "atlas.inspect"),
    ("refs", "atlas.refs"),
    ("impact", "atlas.impact"),
    ("outline", "atlas.outline"),
    ("map", "atlas.map"),
    ("changes", "atlas.changes"),
    ("trace", "atlas.trace"),
    ("callers", "atlas.callers"),
    ("calls", "atlas.calls"),
    ("coverage", "atlas.coverage"),
];

pub(super) fn is_atlas_subcommand(name: &str) -> bool {
    ATLAS_SUBCOMMANDS.iter().any(|(sub, _)| *sub == name)
}

fn atlas_command(mut c: Command) -> Command {
    c = c.after_help(
        "Pass --host <alias> and --project <project-id> on any subcommand. Discover destination project IDs with `se remote list --host <alias>`. Maximum remote --budget is 49152 bytes.",
    );
    for &(sub, atlas_name) in ATLAS_SUBCOMMANDS {
        let leaf = super::atlas::command_for(atlas_name, bare_command(sub, ""), true)
            .arg(value("host").required(true).help(
                "Saved nonsecret remote host alias configured by the Owner; never a URL or key",
            ))
            .after_help(
                "Requires --project <project-id> (exact destination project ID from `se remote list --host <alias>`). Maximum remote --budget is 49152 bytes.",
            );
        c = c.subcommand(leaf);
    }
    c
}

pub(super) fn command(name: &str, c: Command) -> Command {
    if name == "remote.atlas" {
        return atlas_command(c);
    }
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
    path: &[String],
    json: bool,
    m: &ArgMatches,
    key: impl FnOnce() -> Result<IdempotencyKey>,
) -> Result<AnyOp> {
    if name == "remote.atlas" {
        return decode_atlas(path, json, m);
    }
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

fn decode_atlas(path: &[String], json: bool, m: &ArgMatches) -> Result<AnyOp> {
    let sub = path.get(2).map(String::as_str).unwrap_or("");
    let Some(&(_, atlas_name)) = ATLAS_SUBCOMMANDS.iter().find(|(name, _)| *name == sub) else {
        return Err(SeError::invalid(
            "remote atlas subcommand",
            "find, inspect, refs, impact, outline, map, changes, trace, callers, calls or coverage",
        ));
    };
    let host = required(m, "host")?;
    let project_raw = text(m, "project").ok_or_else(|| {
        SeError::invalid(
            "remote atlas --project",
            &format!(
                "an exact destination project ID; run `se remote list --host {host}` to list allowed destination project IDs"
            ),
        )
    })?;
    let project: se_types::ProjectId = project_raw.parse().map_err(|_| {
        SeError::invalid(
            "remote atlas --project",
            &format!(
                "an exact destination project ID (prj_...); run `se remote list --host {host}` to find it"
            ),
        )
    })?;
    let query = match super::atlas::decode_for(atlas_name, m, json, true)? {
        AnyOp::AtlasFind(v) => RemoteAtlasQuery::Find {
            query: v.query,
            search_kind: v.kind,
            paths: v.paths,
            languages: v.languages,
            mode: v.mode,
            order: v.order,
            full: v.full,
            regex: v.regex,
            options: RemoteAtlasOptions::from(&v.options),
        },
        AnyOp::AtlasInspect(v) => RemoteAtlasQuery::Inspect {
            target: v.target,
            section: v.section,
            include_body: v.include_body,
            options: RemoteAtlasOptions::from(&v.options),
        },
        AnyOp::AtlasRefs(v) => RemoteAtlasQuery::Refs {
            target: v.target,
            kinds: v.kinds,
            include_name_only: v.include_name_only,
            options: RemoteAtlasOptions::from(&v.options),
        },
        AnyOp::AtlasImpact(v) => RemoteAtlasQuery::Impact {
            target: v.target,
            diff: v.diff,
            depth: v.depth,
            include_name_only: v.include_name_only,
            options: RemoteAtlasOptions::from(&v.options),
        },
        AnyOp::AtlasOutline(v) => RemoteAtlasQuery::Outline {
            path: RelativePath::new(v.path.as_str())?,
            options: RemoteAtlasOptions::from(&v.options),
        },
        AnyOp::AtlasMap(v) => RemoteAtlasQuery::Map {
            options: RemoteAtlasOptions::from(&v.options),
        },
        AnyOp::AtlasChanges(v) => RemoteAtlasQuery::Changes {
            since: v.since,
            paths: v.paths,
            languages: v.languages,
            options: RemoteAtlasOptions::from(&v.options),
        },
        AnyOp::AtlasTrace(v) => traced(v),
        AnyOp::AtlasCallers(v) => traced(v.into()),
        AnyOp::AtlasCalls(v) => traced(v.into()),
        AnyOp::AtlasCoverage(v) => RemoteAtlasQuery::Coverage {
            options: RemoteAtlasOptions::from(&v.options),
        },
        _ => {
            return Err(SeError::invalid(
                "remote atlas query",
                "one of the listed remote atlas subcommands",
            ));
        }
    };
    let op = AnyOp::RemoteAtlas(RemoteAtlasCall {
        host,
        request: Box::new(RemoteAtlas { project, query }),
    });
    op.validate()?;
    Ok(op)
}

/// Callers and calls are traces with one end.
fn traced(input: AtlasTrace) -> RemoteAtlasQuery {
    RemoteAtlasQuery::Trace {
        options: RemoteAtlasOptions::from(&input.options),
        from: input.from.map(|end| *end),
        to: input.to.map(|end| *end),
        depth: input.depth,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cli_command, from_matches, selected_meta};

    fn parse(args: &[&str]) -> Result<AnyOp> {
        let matches = cli_command()
            .try_get_matches_from(args)
            .map_err(|e| SeError::invalid("cli", &e.to_string()))?;
        from_matches(&matches)
    }

    fn assert_sub(sub_and_args: &[&str], expected: RemoteAtlasKind) -> Result<()> {
        let prj = se_types::ProjectId::from_parts(1, [1; 10])?.to_string();
        let mut argv = vec!["se", "remote", "atlas"];
        argv.extend_from_slice(sub_and_args);
        argv.extend_from_slice(&["--host", "box", "--project", &prj]);
        let AnyOp::RemoteAtlas(call) = parse(&argv)? else {
            return Err(SeError::invalid("test", "expected AnyOp::RemoteAtlas"));
        };
        assert_eq!(call.host, "box");
        assert_eq!(call.request.project.to_string(), prj);
        assert_eq!(call.request.query.kind(), expected);
        Ok(())
    }

    #[test]
    fn remote_atlas_parses_every_subcommand() -> Result<()> {
        assert_sub(&["map"], RemoteAtlasKind::Map)?;
        assert_sub(&["find", "Auth", "--regex"], RemoteAtlasKind::Find)?;
        assert_sub(&["inspect", "Auth", "--no-body"], RemoteAtlasKind::Inspect)?;
        assert_sub(&["refs", "Auth"], RemoteAtlasKind::Refs)?;
        assert_sub(
            &["impact", "--diff", "HEAD", "--require-complete"],
            RemoteAtlasKind::Impact,
        )?;
        assert_sub(&["outline", "src/lib.rs"], RemoteAtlasKind::Outline)?;
        assert_sub(&["changes", "10m"], RemoteAtlasKind::Changes)?;
        assert_sub(&["trace", "main", "Auth::check"], RemoteAtlasKind::Trace)?;
        assert_sub(&["callers", "Auth", "--depth", "3"], RemoteAtlasKind::Trace)?;
        assert_sub(&["calls", "Auth"], RemoteAtlasKind::Trace)?;
        assert_sub(&["coverage"], RemoteAtlasKind::Coverage)?;
        Ok(())
    }

    #[test]
    fn remote_callers_and_calls_are_traces_with_one_end() -> Result<()> {
        let prj = se_types::ProjectId::from_parts(1, [1; 10])?.to_string();
        let ends = |sub: &str| {
            let argv = [
                "se",
                "remote",
                "atlas",
                sub,
                "Auth",
                "--depth",
                "3",
                "--host",
                "box",
                "--project",
                &prj,
            ];
            let AnyOp::RemoteAtlas(call) = parse(&argv)? else {
                return Err(SeError::invalid("test", "expected AnyOp::RemoteAtlas"));
            };
            let RemoteAtlasQuery::Trace {
                from, to, depth, ..
            } = call.request.query
            else {
                return Err(SeError::invalid("test", "expected a trace"));
            };
            Ok((from.is_some(), to.is_some(), depth))
        };
        assert_eq!(ends("callers")?, (false, true, Some(3)));
        assert_eq!(ends("calls")?, (true, false, Some(3)));
        Ok(())
    }

    #[test]
    fn remote_atlas_enforces_project_budget_and_bare_help() -> Result<()> {
        let prj = se_types::ProjectId::from_parts(1, [1; 10])?.to_string();
        let missing = parse(&["se", "remote", "atlas", "map", "--host", "box"])
            .err()
            .ok_or_else(|| SeError::invalid("test", "expected missing project refusal"))?;
        assert!(
            missing.to_string().contains("se remote list --host box"),
            "{missing}"
        );

        let oversized = parse(&[
            "se",
            "remote",
            "atlas",
            "map",
            "--host",
            "box",
            "--project",
            &prj,
            "--budget",
            "65536",
        ])
        .err()
        .ok_or_else(|| SeError::invalid("test", "expected oversized budget refusal"))?;
        assert!(oversized.to_string().contains("49152"), "{oversized}");

        let bare = cli_command()
            .try_get_matches_from(["se", "remote", "atlas"])
            .map_err(|e| SeError::invalid("cli", &e.to_string()))?;
        assert_eq!(selected_meta(&bare)?.name, "meta.help");

        for record_kind in ["message", "working", "edit", "commit", "turn"] {
            assert!(
                parse(&[
                    "se",
                    "remote",
                    "atlas",
                    "find",
                    "secret",
                    "--kind",
                    record_kind,
                    "--require-complete",
                    "--host",
                    "box",
                    "--project",
                    &prj,
                ])
                .is_err(),
                "remote atlas find --kind {record_kind} must be refused"
            );
        }

        let mut root = cli_command();
        let find_help = root
            .find_subcommand_mut("remote")
            .and_then(|c| c.find_subcommand_mut("atlas"))
            .and_then(|c| c.find_subcommand_mut("find"))
            .ok_or_else(|| SeError::invalid("test", "missing remote atlas find"))?
            .render_long_help()
            .to_string();
        assert!(find_help.contains("49152"), "{find_help}");
        assert!(!find_help.contains("262144"), "{find_help}");
        assert!(
            find_help.contains("[possible values: all, code, symbol, text, path]"),
            "{find_help}"
        );
        for excluded in ["message", "working", "edit", "commit", "turn"] {
            assert!(
                !find_help.contains(&format!(", {excluded}")),
                "remote find --help advertised excluded kind {excluded}: {find_help}"
            );
        }
        let map_help = root
            .find_subcommand_mut("remote")
            .and_then(|c| c.find_subcommand_mut("atlas"))
            .and_then(|c| c.find_subcommand_mut("map"))
            .ok_or_else(|| SeError::invalid("test", "missing remote atlas map"))?
            .render_long_help()
            .to_string();
        assert!(map_help.contains("49152"), "{map_help}");
        assert!(!map_help.contains("262144"), "{map_help}");
        Ok(())
    }
}
