use crate::cli::{bare_command, positional, toggle, value};
use clap::{Arg, Command};

pub(crate) fn commands(root: Command) -> Command {
    let root = root.mut_subcommand("msg", |msg| {
        msg.subcommand(
            bare_command(
                "wait",
                "Block on the host's recipient-scoped mail registry until mail arrives or the seat closes",
            )
            .arg(value("after").help("Cursor returned by a previous wait"))
            .arg(value("timeout").help("Wait timeout in seconds (1..=300; default 25)")),
        )
        .subcommand(
            bare_command(
                "activity",
                "Report an external seat's turn state so `se msg wait` holds mail while it is busy",
            )
            .arg(
                Arg::new("state")
                    .required(true)
                    .value_parser(["busy", "idle"])
                    .help("busy when a turn starts, idle when it ends"),
            ),
        )
    });
    root.subcommand(
        bare_command(
            "external",
            "Manage owner-approved external seats (Owner authority outside StateEngine agent trees)",
        )
        .subcommand(bare_command(
            "list",
            "List pending external seat claims and active external leases",
        ))
        .subcommand(
            bare_command("approve", "Approve a pending external seat claim once").arg(
                positional("target", 1, true).help(
                    "Pending claim ID, or the agent name or ID whose one pending claim to approve (use the agent ID if its name looks like a claim ID)",
                ),
            ),
        )
        .subcommand(
            bare_command("revoke", "Revoke an active external seat").arg(
                positional("agent", 1, true)
                    .help("Agent name or ID whose active external seat to revoke"),
            ),
        ),
    )
    .subcommand(
        bare_command(
            "approve",
            "List or approve pending tool-approval requests from agents (Owner authority outside StateEngine agent trees)",
        )
        .arg(
            positional("target", 1, false).help(
                "Pending approval ID (`apr_...`), or the agent name or ID with one pending request; omit to list open approvals",
            ),
        )
        .arg(
            value("option")
                .requires("target")
                .help("ID of the offered answer to approve with, needed when a request offers several"),
        )
        .arg(
            value("form")
                .requires("target")
                .help("Your answers to a form, as a JSON object with one entry per field"),
        ),
    )
    .subcommand(
        bare_command(
            "deny",
            "Deny a pending tool-approval request from an agent (Owner authority outside StateEngine agent trees)",
        )
        .arg(
            positional("target", 1, true).help(
                "Pending approval ID (`apr_...`), or the agent name or ID with one pending request",
            ),
        )
        .arg(value("option").help("ID of the offered answer to deny with"))
        .arg(value("reason").help("Optional denial reason (forwarded to harnesses that accept denial text, such as Claude, and recorded on ACP)")),
    )
    .subcommand(
        bare_command(
            "mcp",
            "Serve session tools over newline-delimited JSON-RPC on stdin/stdout",
        )
        .arg(toggle("stdio").help("Read JSON-RPC on stdin and write replies on stdout"))
        .arg(toggle("require-approval").help(
            "With --as, wait for `se external approve` even when this bridge is the verified Owner",
        ))
        .arg(toggle("no-role").help(
            "With --as, omit the agent's saved role from MCP initialize instructions",
        )),
    )
}
