//! Clap consumes the operation catalogue; no filesystem or ambient configuration is read here.
mod chief;
mod remote;
use crate::number;
use clap::{Arg, ArgAction, ArgMatches, Command};
use remote::command as remote_command;
pub use remote::parse_remote_target;
use se_core::ops::*;
use se_core::registry::{CliExposure, Scope, Selector};
use se_types::{Cursor, Detail, IdempotencyKey, Result, SeError, details};
use std::path::PathBuf;

mod atlas;
pub use atlas::spell_out_question;
mod config;
mod decode;
mod help;
pub use decode::{from_matches, from_matches_with_key};

#[derive(Clone, Debug, Default)]
pub struct CommonArgs {
    pub home: Option<PathBuf>,
    pub project: Option<String>,
    pub json: bool,
    pub quiet: bool,
    pub no_color: bool,
    pub key: Option<IdempotencyKey>,
    pub selections: CliSelections,
}
impl CommonArgs {
    pub fn from_matches(matches: &ArgMatches) -> Result<Self> {
        let (path, m) = deepest(matches);
        let name = selected_meta(matches)?.name;
        let act_as = text(m, "as");
        if act_as.is_some() && !name.starts_with("meta.") {
            se_core::external_seat::check_operation(name)?;
        }
        let mut selections = CliSelections::default();
        match name {
            "continuity.resume" => {
                selections.preview = text(m, "preview");
                selections.resume_agent = text(m, "agent");
            }
            "project.status" => selections.status_all = !path.is_empty() && flag(m, "all"),
            "working_state.get" => {
                selections.agent = text(m, "agent").or_else(|| {
                    m.try_get_one::<String>("agent_flag")
                        .ok()
                        .flatten()
                        .cloned()
                });
            }
            "working_state.set" | "agent.show" | "agent.wake" | "history.list"
            | "history.search" => selections.agent = text(m, "agent"),
            "agent.launch" => {
                selections.agent = text(m, "agent");
                selections.launch_provider = text(m, "provider")
                    .map(|value| {
                        serde_json::from_value(serde_json::Value::String(value))
                            .map_err(|_| SeError::invalid("provider", provider_list()))
                    })
                    .transpose()?;
            }
            "agent.stop" => {
                selections.agent = text(m, "agent");
                selections.control_all = flag(m, "all");
                selections.stop_release = flag(m, "release");
            }
            "project.remove" => selections.control_all = flag(m, "all"),
            "message.list" => {
                selections.mail_to = text(m, "to");
                selections.mail_list = true;
                selections.mail_follow = flag(m, "follow");
            }
            _ => {}
        }
        selections.act_as = act_as;
        selections.validate()?;
        Ok(Self {
            home: text(m, "home").map(PathBuf::from),
            project: chief::selected_project(name, m)?,
            json: flag(m, "json"),
            quiet: flag(m, "quiet"),
            no_color: flag(m, "no_color"),
            key: text(m, "key").map(IdempotencyKey::new).transpose()?,
            selections,
        })
    }
}
fn text(m: &ArgMatches, id: &str) -> Option<String> {
    m.get_one::<String>(id).cloned()
}
fn flag(m: &ArgMatches, id: &str) -> bool {
    m.get_flag(id)
}
fn required(m: &ArgMatches, id: &str) -> Result<String> {
    text(m, id).ok_or_else(|| {
        SeError::new(Detail::UsageMissingArgument(
            details::UsageMissingArgument {
                command: "se".into(),
                argument: id.into(),
            },
        ))
    })
}
fn many(m: &ArgMatches, id: &str) -> Vec<String> {
    m.get_many::<String>(id)
        .map(|v| v.cloned().collect())
        .unwrap_or_default()
}
pub(crate) fn value(id: &'static str) -> Arg {
    Arg::new(id)
        .long(id)
        .num_args(1)
        .allow_negative_numbers(true)
        .value_parser(clap::builder::NonEmptyStringValueParser::new())
}
pub(crate) fn toggle(id: &'static str) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue)
}
pub(crate) fn positional(id: &'static str, index: usize, required: bool) -> Arg {
    Arg::new(id).index(index).required(required)
}
pub(crate) fn bare_command(name: &'static str, about: &'static str) -> Command {
    Command::new(name)
        .about(about)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
}
/// Provider set phrasing for help text and invalid-value errors. The
/// `--provider` value parsers keep grapt accepted in every build because the
/// public headless launch fixture pins grapt admission in standard builds.
fn provider_list() -> &'static str {
    if cfg!(feature = "grapt") {
        "claude, codex, grapt or acp"
    } else {
        "claude, codex or acp"
    }
}
/// Clap value parser for `--provider` that hides `grapt` from `--help`
/// possible values in standard builds while preserving hidden decode
/// compatibility; the legacy `secode` name stays a hidden alias.
fn provider_value_parser() -> clap::builder::PossibleValuesParser {
    clap::builder::PossibleValuesParser::new([
        clap::builder::PossibleValue::new("claude"),
        clap::builder::PossibleValue::new("codex"),
        clap::builder::PossibleValue::new("grapt")
            .alias("secode")
            .hide(!cfg!(feature = "grapt")),
        clap::builder::PossibleValue::new("acp"),
    ])
}
/// Harness choice phrasing for help text; named protocol harnesses stay.
fn harness_list() -> &'static str {
    if cfg!(feature = "grapt") {
        "claude, codex, grapt"
    } else {
        "claude, codex"
    }
}
fn deepest(mut matches: &ArgMatches) -> (Vec<String>, &ArgMatches) {
    let mut path = Vec::new();
    while let Some((name, next)) = matches.subcommand() {
        path.push(name.to_owned());
        matches = next;
    }
    (path, matches)
}
fn unknown(command: &str) -> SeError {
    SeError::new(Detail::UsageUnknownCommand(details::UsageUnknownCommand {
        got: diagnostic_word(command).into(),
        suggestion: None,
    }))
}

/// The global `--home`, `-p/--project`, `--as`, `--json`, `-q/--quiet` and
/// `--no-color` flags, shared by the catalogue grammar and the dedicated
/// host-transport grammar so both accept the same spellings in any position.
pub fn output_global_args() -> [Arg; 6] {
    [
        value("as")
            .help("Act as this registered external seat (Owner only; agent commands only)")
            .global(true),
        value("home")
            .help("Data home directory for this StateEngine installation")
            .global(true),
        value("project")
            .short('p')
            .help("Saved project name or ID")
            .global(true),
        toggle("json")
            .help("Print structured JSON instead of the default readable output")
            .global(true),
        toggle("quiet")
            .short('q')
            .help("Suppress informational output; refusals still print")
            .global(true),
        Arg::new("no_color")
            .long("no-color")
            .action(ArgAction::SetTrue)
            .help("Disable color in the plain rendering")
            .global(true),
    ]
}

pub fn cli_command() -> Command {
    let mut root = bare_command("se", "StateEngine — durable agent work and context")
        .arg(
            Arg::new("version")
                .long("version")
                .short('V')
                .action(ArgAction::SetTrue)
                .help("Show the installed se version and exit")
                .global(true),
        )
        .arg(
            Arg::new("help")
                .long("help")
                .short('h')
                .action(ArgAction::SetTrue)
                .help("Show help for this command and exit")
                .global(true),
        )
        .args(output_global_args())
        .arg(
            value("key")
                .help("Request key: reuse it to repeat the same change; use a new key for a different change")
                .global(true),
        );
    for meta in CATALOGUE {
        if let CliExposure::Leaf { path, hidden, .. } = meta.cli {
            root = insert(root, path, meta.name, hidden);
        }
    }
    root = root.mut_subcommand("atlas", atlas::group);
    // MCP, external-seat lifecycle, blocking mail wait and external turn state
    // are dedicated host transports rather than store catalogue operations.
    crate::transport::commands(root)
}
fn insert(command: Command, path: &[&'static str], name: &str, hidden: bool) -> Command {
    let Some((head, tail)) = path.split_first() else {
        return command;
    };
    let update = |child| {
        if tail.is_empty() {
            input_command(name, child).hide(hidden)
        } else {
            insert(child, tail, name, hidden)
        }
    };
    if command.find_subcommand(head).is_some() {
        command.mut_subcommand(*head, update)
    } else {
        let mut child = bare_command(head, "").hide(hidden);
        if let Some(summary) = help::group(head) {
            child = child.about(summary);
        }
        command.subcommand(update(child))
    }
}
fn input_command(name: &str, c: Command) -> Command {
    let c = match name {
        name if name.starts_with("atlas.") => atlas::command(name, c),
        name if name.starts_with("chief.") => chief::command(name, c),
        "remote.list" | "remote.watch" | "remote.send" | "remote.launch" | "remote.stop"
        | "remote.delegate" | "remote.atlas" | "client.watch" => remote_command(name, c),
        _ => c,
    };
    let c = input_command_meta(name, c);
    let c = input_command_project(name, c);
    let c = input_command_agent(name, c);
    let c = input_command_message(name, c);
    let c = input_command_history(name, c);
    let c = input_command_store(name, c);
    let c = input_command_config(name, c);
    let c = input_command_ops(name, c);
    if let Some(summary) = help::command(name) {
        c.about(summary)
    } else {
        c
    }
}
fn input_command_meta(name: &str, c: Command) -> Command {
    match name {
        "meta.help" => c
            .arg(
                Arg::new("path")
                    .num_args(0..)
                    .action(ArgAction::Append)
                    .help("Command words to explain, e.g. help msg send; omit them for the full catalogue"),
            )
            .arg(toggle("all").help("Also show hidden commands")),
        "meta.guide" => c.arg(positional("topic", 1, false).help("Exact topic name from se guide; omit to list names and short summaries")),
        "meta.schema" => c.arg(
            positional("op", 1, false)
                .help("Exact registered operation name, e.g. project.status; omit it for the full catalogue"),
        ),
        _ => c,
    }
}
fn input_command_project(name: &str, c: Command) -> Command {
    match name {
        "project.init" => c
            .arg(value("harness").help(format!("Choose {}, copilot, devin, droid, cline, antigravity, opencode, hermes, muse, pi, omp, deepseek, amp, goose, cursor, gemini, qwen-code or a configured protocol harness", harness_list())))
            .arg(value("repo").help("Existing repository folder to register as this project"))
            .arg(value("name").help("Project name shown in status and listings"))
            .arg(value("agent").default_value("main").help("Name for your first saved agent"))
            .arg(
                value("provider")
                    .value_parser(provider_value_parser())
                    .help(format!("Provider for the first agent: {}", provider_list())),
            )
            .arg(value("model").help("Model for the first agent"))
            .arg(value("preset").value_parser(["locked", "default", "full"]).help("What headless agents may do unattended (defaults to full on a new home): full (full access), default (workspace/auto mode; outside edits ask approval), or locked (read and search only)"))
            .arg(value("profile").help("Named permission profile for the first agent only (does not change home defaults)"))
            .arg(toggle("external").help("Mark the first agent eligible for owner-approved external seat leases"))
            .arg(toggle("no_provider_mcp").long("no-provider-mcp").help("Skip configuring provider MCP settings (claude mcp add / codex mcp add)"))
            .arg(toggle("no_config_write").long("no-config-write").help("Register the project without creating or modifying home config.toml"))
            .arg(toggle("launch").hide(true))
            .arg(toggle("adopt").help("Capture sessions started directly in Claude Code or Codex")),
        "project.move" => c.arg(
            positional("root", 1, true)
                .help("The folder the repository now lives in; verified against the git identity recorded at se init"),
        ),
        "worktree.remove" => c
            .arg(
                positional("path", 1, true)
                    .help("Path to the linked Git worktree directory to remove"),
            )
            .arg(
                toggle("force").short('f').help(
                    "Remove even with uncommitted or untracked files; never bypasses the link/junction guard",
                ),
            ),
        "project.status" => c.arg(toggle("all").help("Also summarize every registered project, with its owner-mail counts"))
            .arg(value("cursor").requires("all").help("With --all, continue from a previous page of this read"))
            .arg(value("limit").requires("all").help("With --all, maximum projects in this page, 1 to 100 [default: 100]"))
            .arg(toggle("fresh").help("Scan the working tree now instead of using watched status"))
            .arg(toggle("include-temp").help("Include retired temporary agents in the status roster")),
        "project.remove" => c
            .arg(toggle("all").conflicts_with("project").help("Remove every registered project in this home"))
            .arg(toggle("keep-integrations").help("Keep registered integrations while removing the project")),
        _ => c,
    }
}
fn input_command_agent(name: &str, c: Command) -> Command {
    match name {
        "agent.launch" => c
            .arg(positional("agent", 1, true).help("Saved agent name or ID to start in a fresh conversation"))
            .arg(value("resume").num_args(0..=1).default_missing_value("latest").value_name("SESSION").help("Reopen the latest saved conversation, or the one identified by SESSION"))
            .arg(value("provider").help(format!("Override the saved provider for this launch: {}", provider_list())))
            .arg(value("model").help("Override the saved model for this launch"))
            .arg(value("task").help("Task text handed to the agent for this launch"))
            .arg(toggle("detach").help("Run headless instead of in a window"))
            .arg(toggle("override_live").long("force").alias("override-live").help("Stop the existing agent sessions and their scoped jobs before relaunching; a terminal asks for confirmation")),
        "agent.stop" => c
            .arg(positional("agent", 1, false).conflicts_with("all").help("Saved agent name or ID to stop"))
            .arg(toggle("all").conflicts_with("release").help("Stop every running agent in this project"))
            .arg(toggle("release").help("Also release the stopped agent's reserved resources; one target only"))
            .arg(value("expected_session").long("expected-session").conflicts_with("all").help("Refuse with state-conflict unless this exact session is the target's session")),
        "agent.wake" => c.arg(
            positional("agent", 1, true).help("Running saved agent whose pending mail to offer"),
        ),
        "agent.show" => c.arg(positional("agent", 1, true).help("Saved agent name or ID to inspect")),
        "agent.list" => c
            .arg(value("limit").default_value("20").help("Maximum agents in this page"))
            .arg(value("cursor").help("Cursor from a previous page of this same read"))
            .arg(toggle("include-temp").help("Include retired temporary agents in this page"))
            .arg(toggle("only-temp").help("List only temporary agents; add --include-temp for retired ones too"))
            .arg(toggle("only-active").help("List only agents with an open session or a process not known to have exited")),
        "agent.create" => c
            .arg(value("harness").help(format!("Choose {} or a configured protocol harness", harness_list())))
            .arg(positional("name", 1, true).help("Name for the new saved agent"))
            .arg(value("provider").value_parser(provider_value_parser()).help(format!("Provider for the new agent: {}", provider_list())))
            .arg(value("model").help("Model for the new agent"))
            .arg(value("profile").help("Named permission profile for the new agent"))
            .arg(value("role").help("Saved role included in status and start instructions"))
            .arg(value("model-provider").help("Per-agent Codex model provider name"))
            .arg(value("base-url").help("Non-secret provider endpoint; requires --model-provider"))
            .arg(value("wire-api").help("Provider wire protocol: responses"))
            .arg(value("reasoning-effort").help("Per-agent reasoning effort"))
            .arg(value("context-window").help("Per-agent positive token count"))
            .arg(toggle("external").help("Mark this agent eligible for owner-approved external seat leases"))
            .arg(toggle("temporary").help("Retire this external agent after it sits idle, with no live seat, for --idle-ttl; requires --external"))
            .arg(value("idle-ttl").value_name("SECONDS").help("Idle seconds before a --temporary agent is retired (1..=2592000, default 86400)"))
            .arg(toggle("can-create").help("Also grant can-create, so this agent may delegate within [delegation]")),
        "delegate.start" => c
            .subcommand_negates_reqs(true)
            .arg(value("task").required(true).help("Initial task prompt for the temporary agent"))
            .arg(value("role").help("Short role label for the temporary name tmp-<role>-<8hex>"))
            .arg(value("provider").value_parser(provider_value_parser()).help(format!("Provider for the temporary agent: {}", provider_list())))
            .arg(value("harness").help("Native provider or named declarative ACP harness"))
            .arg(value("model").help("Model override for the temporary agent"))
            .arg(value("profile").help("Named permission profile (must be in [delegation].allow for agent callers)"))
            .arg(toggle("handoff").help("Prepend a bounded cross-model context handoff to --task"))
            .arg(value("handoff_from").long("handoff-from").help("Agent name or ID to export context handoff from (implies --handoff)"))
            .arg(value("handoff_budget").long("handoff-budget").help("Maximum UTF-8 bytes in the handoff packet (256..=8192, implies --handoff)"))
            .arg(value("handoff_since").long("handoff-since").help("Continuity cursor for incremental handoff export (implies --handoff)"))
            .arg(value("ttl").help("TTL backstop in seconds (1..=86400)"))
            .arg(toggle("worktree").help("Work in a new Git worktree and se/delegate/<name> branch, kept outside the repository and removed afterwards only if nothing changed")),
        "delegate.cancel" => c.arg(
            positional("agent", 1, true).help("Temporary agent name or ID to stop and retire"),
        )
        .arg(value("expected_creator_session").long("expected-creator-session").value_name("SESSION").help("Refuse with state-conflict unless this exact session created the agent")),
        "agent.rename" => c
            .arg(positional("agent", 1, true).help("Saved agent name or ID to rename"))
            .arg(positional("name", 2, true).help("New display name for the saved agent")),
        "agent.configure" => c
            .arg(positional("agent", 1, true).help("Saved agent name or ID to configure"))
            .arg(value("harness").help(format!("Switch harness ({} or a configured protocol harness)", harness_list())))
            .arg(value("model").help("Model override (pass empty string to clear)"))
            .arg(value("reasoning-effort").help("Reasoning effort (pass empty string to clear)"))
            .arg(value("profile").help("Named permission profile"))
            .arg(value("role").help("Saved agent role (pass empty string to clear)"))
            .arg(value("expected-harness").help("Refuse with state-conflict unless the saved harness matches"))
            .arg(value("expected-model").help("Refuse with state-conflict unless the saved model matches (empty string matches unset)"))
            .arg(value("expected-profile").help("Refuse with state-conflict unless the saved permission profile matches")),
        _ => c,
    }
}
fn input_command_message(name: &str, c: Command) -> Command {
    match name {
        "message.read" => c
            .arg(positional("msg_id", 1, true).help("Message ID from se msg list or inbox"))
            .arg(value("budget").default_value("262144").help("Maximum serialized reply bytes, checked before marking read")),
        "message.ack" | "message.dismiss" => c
            .arg(positional("msg_id", 1, true).help("Message ID from se msg list or inbox")),
        "message.send" => c
            .arg(positional("to", 1, false).help("Recipient, or omit for a crew question, blocker, or done report"))
            .arg(positional("body", 2, false).help("Message text; - reads it from stdin"))
            .arg(toggle("no_wake").long("no-wake").help("Keep this note unread in the inbox without notifying recipients"))
            .arg(value("kind").default_value("note").value_parser([
                "note", "task", "question", "answer", "blocker", "done", "handoff", "finding",
            ]).help("Message kind: note, task, question, answer, blocker, done, handoff or finding"))
            .arg(Arg::new("refs").long("ref").action(ArgAction::Append).help("Message ID this one references; repeat for each"))
            .arg(value("reply_to").long("reply-to").help("Message ID this one directly answers"))
            .arg(value("supersedes").help("ID of an earlier direct message from you to the same recipient that this one replaces; it stops being active unread work and stays in history"))
            .arg(value("work_action").long("work-action").value_parser(["admit","assign","return","question","ruling_request","ruling","finding","notify"]).help("For floor: what the message does: admit, assign, return, question, ruling_request, ruling, finding or notify"))
            .arg(Arg::new("addressees").long("addressee").action(ArgAction::Append).help("Explicit floor addressee; repeat for each")),
        "message.list" => c
            .arg(toggle("follow").help("Stream your own inbox over one connection; resume with the last printed cursor"))
            .arg(value("to").help("Only messages to this recipient"))
            .arg(value("from").help("Only messages from this sender"))
            .arg(value("kind").value_parser([
                "note", "task", "question", "answer", "blocker", "done", "handoff", "finding",
            ]).help("Only messages of this kind"))
            .arg(toggle("all").help("Include read messages, not only unread"))
            .arg(toggle("full").help("Return complete bodies instead of previews"))
            .arg(value("limit").default_value("20").help("Maximum messages in this page"))
            .arg(value("preview_chars").long("preview-chars").help("Maximum body preview characters when the full body is not requested"))
            .arg(value("cursor").help("Cursor from a previous page of this same read"))
            .arg(toggle("newest").help("Read the page newest-first; the cursor continues toward the oldest message"))
            .arg(
                value("box")
                    .value_parser(["inbox", "sent"])
                    .default_value("inbox")
                    .help("inbox or sent"),
            ),
        "message.inbox" => c
            .arg(positional("agent", 1, false).help("Saved agent name or ID whose unread inbox the owner lists; omit it for your own"))
            .arg(toggle("full").help("Return complete bodies instead of previews"))
            .arg(value("limit").default_value("20").help("Maximum messages in this page"))
            .arg(value("preview_chars").long("preview-chars").help("Maximum body preview characters"))
            .arg(value("cursor").help("Cursor from a previous page of this same read")),
        _ => c,
    }
}
fn input_command_history(name: &str, c: Command) -> Command {
    match name {
        "history.event_read" => c
            .arg(
                value("event")
                    .conflicts_with_all(["agent", "session", "kind", "position", "limit", "cursor"])
                    .help("One committed event ID from se history"),
            )
            .arg(value("offset").requires("event").help("UTF-8 byte offset into the event text; a partial read prints the offset to continue from"))
            .arg(
                value("max_bytes")
                    .long("max-bytes")
                    .requires("event")
                    .help("Largest event text slice to return, in JSON-encoded bytes (1..131072, the default)"),
            ),
        "history.list" => c
            .arg(value("agent").help("Saved agent name or ID to filter on"))
            .arg(value("session").help("Session ID to filter on"))
            .arg(value("kind").action(ArgAction::Append).help("Event kind to include (defaults to conversation turns and permission refusals; pass --kind session.turn for turns only); repeat for several"))
            .arg(
                toggle("all")
                    .visible_alias("raw")
                    .conflicts_with("kind")
                    .help("Include all public lifecycle and raw provider events instead of only conversation turns"),
            )
            .arg(
                value("position")
                    .help("An opaque history position cursor, the position value from se history --event, scoped to this caller and project; not a time"),
            )
            .arg(value("limit").default_value("20").help("Maximum events in this page"))
            .arg(value("cursor").help("Cursor from a previous page of this same read"))
            .arg(toggle("newest").help("Read the page newest-first; the cursor continues toward the oldest event")),
        "history.search" => c
            .arg(positional("query", 1, true).help("Text to search for across authorized history (case-insensitive)"))
            .arg(value("agent").help("Saved agent name or ID to filter on"))
            .arg(value("session").help("Session ID to filter on"))
            .arg(value("kind").action(ArgAction::Append).help("Event kind to include; repeat for several"))
            .arg(
                value("position")
                    .help("An opaque history position cursor, the position value from se history --event, scoped to this caller and project; not a time"),
            )
            .arg(value("limit").default_value("20").help("Maximum candidate events scanned in this page (1..100)"))
            .arg(value("budget").default_value("196608").help("Maximum UTF-8 bytes scanned in this page (1024..1048576)"))
            .arg(value("cursor").help("Cursor from a previous page of this same search"))
            .arg(toggle("newest").help("Scan newest-first; the cursor continues toward older events")),
        _ => c,
    }
}
fn input_command_store(name: &str, c: Command) -> Command {
    match name {
        #[cfg(feature = "import")]
        "store.import_node" => c
            .arg(value("from_node").long("from-node").required(true).help("Copy of an earlier StateEngine data directory to import"))
            .arg(value("source_owner").long("source-owner").help("Source human ID explicitly adopted as the importing owner"))
            .arg(value("map_human").long("map-human").action(ArgAction::Append).help("Historical human ID=existing target human ID; repeat for each explicit correspondence")),
        "store.restore" => c.arg(toggle("yes").help("Restore after reviewing the printed plan; without it nothing changes")),
        "store.forget" => c
            .arg(value("event").long("event").action(ArgAction::Append).required(true).help("Message or captured-turn event ID to forget; repeat for several from one project"))
            .arg(value("plan").help("Digest printed with the plan; --yes erases only that exact plan"))
            .arg(toggle("yes").help("Erase after reviewing the printed plan; without it nothing is erased")),
        _ => c,
    }
}
fn input_command_config(name: &str, c: Command) -> Command {
    match name {
        "config.get" => c
            .arg(positional("setting_key", 1, true).help("Saved agent setting: agent.<AGENT>.model, .profile, .can-create, .external, .model_provider, .base_url, .wire_api, .reasoning_effort or .context_window; or delegation.allow, .remote_allow, .max_preset, .max_active_per_parent, .ttl_seconds, .max_depth or .allow_captain_owner_profiles"))
            .arg(toggle("origin").help("Report where the value comes from")),
        "config.list" => c
            .arg(toggle("origin").help("Report where the settings come from"))
            .arg(value("limit").default_value("100").help("Maximum settings rows in this page"))
            .arg(value("cursor").help("Cursor from a previous page of this same read")),
        "config.set" => {
            c.arg(positional("setting_key", 1, true).help("Saved agent setting: agent.<AGENT>.model, agent.<AGENT>.profile, .can-create, .external, .model_provider, .base_url, .wire_api, .reasoning_effort or .context_window; or, Owner only, delegation.allow, delegation.remote_allow or delegation.max_preset in config.toml. Edit permission profiles directly in your state home's config.toml."))
                .arg(positional("setting_value", 2, true).help("Model/provider/endpoint/effort string, positive context token count, null to inherit, an existing permission profile, or true/false for can-create or external. delegation.allow/remote_allow: comma-separated NAME or NAME:PROFILE entries, NAME being a provider or a named harness (such as claude,codex:worker,opencode:default), replacing the list, or none to allow nothing; delegation.max_preset: locked, default, full or none"))
        }
        "harness.add" => c
            .arg(positional("harness_name", 1, true).help("New harness name: 1..64 letters, digits, underscore or hyphen"))
            .arg(value("command").required(true).help("Native executable that speaks ACP version 1 over stdio; StateEngine runs it without a shell"))
            .arg(value("arg").action(ArgAction::Append).allow_hyphen_values(true).help("Argument passed to the command, such as --arg=--acp; repeat in order"))
            .arg(value("env").action(ArgAction::Append).help("Environment variable name the harness may read, such as OPENAI_API_KEY; repeat for each. Names only, never values")),
        _ => c,
    }
}
fn input_command_ops(name: &str, c: Command) -> Command {
    match name {
        "doctor.repair" => c.arg(
            value("fix")
                .help("Apply only this currently diagnosed CHECK-ID after printing its plan"),
        ),
        "assignment.write" => c
            .arg(
                value("action")
                    .required(true)
                    .help("Assignment action: open, accept, block, hand-back, or done"),
            )
            .arg(
                value("assignee").help("Agent name or ID assigned to the work (required for open)"),
            )
            .arg(
                value("assignment").help(
                    "Existing assignment ID (required for accept, block, hand-back, and done)",
                ),
            )
            .arg(
                value("body")
                    .required(true)
                    .help("Assignment description or transition note; - reads from stdin"),
            ),
        "assignment.list" => c
            .arg(
                value("limit")
                    .default_value("20")
                    .help("Maximum assignments per page"),
            )
            .arg(value("cursor").help("Cursor from a previous page of this read"))
            .arg(
                toggle("all")
                    .conflicts_with("status")
                    .help("Include closed assignments"),
            )
            .arg(
                value("status")
                    .value_parser(["open", "closed", "all"])
                    .help("Filter: open, closed, or all"),
            ),
        "captain.set" => {
            c.arg(positional("captain", 1, true).help("Registered agent name or ID, or me"))
        }
        _ => input_command_continuity(name, c),
    }
}
fn input_command_continuity(name: &str, c: Command) -> Command {
    match name {
        "continuity.resume" => c
            .arg(
                positional("agent", 1, false)
                    .conflicts_with("preview")
                    .help("Show the launch command that reopens this agent's saved conversation"),
            )
            .arg(
                value("since")
                    .value_parser(clap::builder::StringValueParser::new())
                    .help("An opaque cursor from resume for this same agent"),
            )
            .arg(
                value("budget")
                    .default_value("8192")
                    .help("Maximum UTF-8 bytes in the JSON reply (1024..1048576)"),
            )
            .arg(
                value("limit")
                    .default_value("3")
                    .help("Maximum recent turns per section (1..100)"),
            )
            .arg(
                value("preview")
                    .help("Owner: inspect this saved agent without binding or acknowledging it"),
            ),
        "handoff.export" => c
            .arg(
                positional("agent", 1, false)
                    .conflicts_with("from")
                    .help("Agent name or ID to export; same as --from"),
            )
            .arg(value("from").help(
                "Agent name or ID to export; same as the positional agent argument (bound agents default to self)",
            ))
            .arg(
                value("budget")
                    .default_value("8192")
                    .help("Maximum UTF-8 bytes in the handoff text (256..16384)"),
            )
            .arg(
                value("since")
                    .value_parser(clap::builder::StringValueParser::new())
                    .help("An opaque continuity cursor for incremental export"),
            ),
        "session.context" => c
            .arg(value("since").help("An opaque cursor from context for this same agent"))
            .arg(
                value("budget")
                    .default_value("32768")
                    .help("Maximum UTF-8 bytes in the context reply"),
            )
            .arg(
                value("limit")
                    .default_value("20")
                    .help("Maximum recent entries per context section"),
            ),
        "working_state.get" => working_state_get_command(c),
        "session.publish_turn" => c.arg(positional("turn", 1, true).help(
            "The turn as one JSON object with the stateengine_session_publish_turn fields; --key supplies idempotency_key, and \"body_text\":\"-\" reads the body from stdin",
        )),
        "working_state.set" => c
            .arg(
                positional("text", 1, true)
                    .help("The new working-state text; - reads it from stdin"),
            )
            .arg(
                value("expect")
                    .required(true)
                    .help("The revision you last read, or absent for the first write"),
            )
            .arg(
                value("agent")
                    .help("Saved agent name or ID whose working state the owner replaces"),
            ),
        "runtime.up" => c.arg(
            toggle("foreground").help("Run the runtime in this terminal instead of detaching"),
        ),
        "runtime.down" => c
            .arg(
                value("expected-generation")
                    .value_parser(clap::value_parser!(u64))
                    .help("Stop only the host with this generation, as se status reports it"),
            )
            .arg(toggle("if-idle").help(
                "Refuse, naming each one, while an agent, external seat or pending claim is live",
            )),
        "installation.uninstall" => c.arg(toggle("yes").help(
            "Confirm unattended removal; OS ownership and agent ancestry checks still apply",
        )),
        "hook.claude" => c.arg(
            positional("event", 1, true)
                .help("Claude Code lifecycle event carried on stdin")
                .value_parser(["session-start", "prompt", "stop", "stop-failure"]),
        ),
        _ => c,
    }
}
fn working_state_get_command(c: Command) -> Command {
    let help = "Saved agent name or ID whose working state the owner reads";
    c.arg(value("agent").help(help)).subcommand(
        bare_command("get", "Read an agent's saved working notes")
            .arg(
                positional("agent", 1, false)
                    .conflicts_with("agent_flag")
                    .help(help),
            )
            .arg(
                value("agent_flag")
                    .long("agent")
                    .value_name("AGENT")
                    .help(help),
            ),
    )
}
pub fn selected_meta(matches: &ArgMatches) -> Result<&'static se_core::registry::OpMeta> {
    let (path, m) = deepest(matches);
    if flag(m, "version") {
        return Ok(&MetaVersion::META);
    }
    if flag(m, "help") {
        return Ok(&MetaHelp::META);
    }
    if path.is_empty() {
        return Ok(&ProjectStatus::META);
    }
    if is_group(&path) {
        return Ok(&MetaHelp::META);
    }
    if path.len() == 2 && path[0] == "working-state" && path[1] == "get" {
        return Ok(&WorkingStateGet::META);
    }
    if path.len() == 2 && path[0] == "remote" && path[1] == "atlas" {
        return Ok(&MetaHelp::META);
    }
    if path.len() == 3
        && path[0] == "remote"
        && path[1] == "atlas"
        && remote::is_atlas_subcommand(&path[2])
    {
        return Ok(&RemoteAtlasCall::META);
    }
    let same_path = |meta: &se_core::registry::OpMeta| {
        matches!(meta.cli,
        CliExposure::Leaf {path: registered, ..} if registered.iter().copied().eq(path.iter().map(String::as_str)))
    };
    CATALOGUE
        .iter()
        .copied()
        .find(|meta| {
            same_path(meta)
                && matches!(meta.cli,
        CliExposure::Leaf {select: Selector::Flag(flag), ..}
            if m.value_source(flag) == Some(clap::parser::ValueSource::CommandLine))
        })
        .or_else(|| {
            CATALOGUE.iter().copied().find(|meta| {
                same_path(meta)
                    && matches!(
                        meta.cli,
                        CliExposure::Leaf {
                            select: Selector::Always,
                            ..
                        }
                    )
            })
        })
        .ok_or_else(|| {
            unknown(
                &path
                    .iter()
                    .map(|part| diagnostic_word(part))
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        })
}
/// A command group named without a subcommand, such as `se captain`: show its help.
pub(crate) fn is_group(path: &[String]) -> bool {
    let leaf = |meta: &se_core::registry::OpMeta| match meta.cli {
        CliExposure::Leaf {
            path: registered, ..
        } => Some(registered),
        _ => None,
    };
    let starts = |registered: &[&str]| {
        registered.len() >= path.len() && registered.iter().zip(path).all(|(a, b)| *a == b)
    };
    !path.is_empty()
        && !CATALOGUE
            .iter()
            .filter_map(|meta| leaf(meta))
            .any(|registered| registered.len() == path.len() && starts(registered))
        && CATALOGUE
            .iter()
            .filter_map(|meta| leaf(meta))
            .any(|registered| registered.len() > path.len() && starts(registered))
}
