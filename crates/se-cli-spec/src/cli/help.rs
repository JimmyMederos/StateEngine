//! One-line summaries for the live CLI grammar. The catalogue plus this table
//! are the only source of public command help; wording states the supported
//! effect, starts with an ordinary verb and avoids fleet vocabulary.

/// Group summaries, keyed by the visible root group name. Groups are command
/// families whose own node carries no operation; the first inserted leaf
/// cannot name them.
pub(super) fn group(name: &str) -> Option<&'static str> {
    Some(match name {
        "captain" => "Set or inspect the project captain",
        "chief" => "Set up the Chief of Staff and choose the projects it may act on",
        "assignment" => "Open, update and list project assignments",
        "project" => "Manage registered projects",
        "worktree" => "Manage linked Git worktrees safely",
        "remote" => "List, watch and message agents through an Owner-configured remote binding",
        "msg" => "Send and read direct or shared project messages",
        "working-state" => "Read or save an agent's working notes",
        "agent" => "Create and inspect saved agents",
        "atlas" => "Ask about code: names, paths, text or a description; callers, impact, changes",
        "credential" => "Recover this data home's missing machine credential",
        "config" => "Read or change user configuration and saved agent settings",
        "harness" => "Register protocol agents that saved agents can run",
        "hook" => "Receive provider lifecycle events",
        "handoff" => "Export bounded cross-model context handoffs",
        "delegate" => "Create and manage one-shot temporary child agents",
        "session" => "Read the current agent session",
        _ => return None,
    })
}

/// Operation summaries, keyed by catalogue name. A leaf that is itself the
/// root entry (status, up, down, ...) takes its summary here.
fn remote_command(name: &str) -> Option<&'static str> {
    Some(match name {
        "client.watch" => "Watch live and durable agent activity with bounded waits",
        "remote.list" => "List the agents allowed by a saved remote binding",
        "remote.watch" => "Read one bounded live/durable page; disconnect never stops work",
        "remote.launch" => "Start an existing Owner-approved remote agent with its saved profile",
        "remote.stop" => "Stop a remote agent session that your remote launch started",
        "remote.delegate" => {
            "Start one bounded temporary worker beside an Owner-approved remote agent"
        }
        "remote.send" => "Send keyed direct mail to an exact remote agent session",
        "remote.atlas" => "Query a paired remote project's Atlas index (read-only)",
        _ => return None,
    })
}

pub(super) fn command(name: &str) -> Option<&'static str> {
    if let Some(summary) = remote_command(name).or_else(|| super::transfer::help(name)) {
        return Some(summary);
    }
    Some(match name {
        "captain.set" => "Set the project captain",
        "captain.clear" => "Clear the project captain",
        "assignment.write" => "Open or update an assignment",
        "assignment.list" => "List project assignments (open by default; use --all or --status)",
        "captain.show" => "Show the project captain",
        "chief.init" => "Set up the Chief of Staff in its own coordination home",
        "chief.show" => "Show the Chief of Staff and the projects attached to it",
        "chief.attach" => "Let the Chief of Staff act on a project",
        "chief.revoke" => "Stop the Chief of Staff acting on a project, effective now",
        "chief.launch" => "Start the Chief of Staff in its coordination home",
        "chief.resume" => "Reopen the Chief of Staff's saved conversation",
        "chief.stop" => "Stop the running Chief of Staff",
        "chief.status" => {
            "Show each attached project's captain, assignments, unread mail and alerts"
        }
        "chief.send" => "Send mail to an attached project's captain",
        "chief.assign" => "Assign work to an attached project's captain",
        "chief.wake" => "Wake an attached project's running captain for its mail",
        "chief.inbox" => "List mail to the Chief of Staff in attached projects",
        "chief.read" => "Read one message in an attached project and mark yours read",
        "chief.dismiss" => "Dismiss one message to the Chief of Staff without reading it",
        "chief.escalate" => "As a project's captain, send mail up to the Chief of Staff",
        "identity.whoami" => "Show your bound identity, session and grants",

        "meta.help" => "Explain a command and its options",
        "meta.guide" => "List guide topics or read one named topic",
        "meta.schema" => "Show registered operation input and output schemas",
        #[cfg(feature = "import")]
        "store.import_node" => "Import retained history without changing its source files",
        "store.restore" => "Restore history from the newest verified automatic backup",
        "credential.recover" => {
            "Create a new machine credential after the original file was deleted, keeping saved work"
        }
        "store.forget" => "Permanently erase message or captured-turn bodies you name",
        "project.init" => "Register this folder and save your first agent",
        "project.move" => "Re-attach a project after moving its repository folder",
        "worktree.remove" => {
            "Safely remove a linked Git worktree after checking for symlinks, junctions and unreadable entries"
        }
        "diagnostic.bundle" => "Save a private redacted diagnostic file to share for support",
        "doctor.inspect" => "Check this installation and name exact supported repairs",
        "project.status" => "Show project, agent and unread-message status",
        "history.event_read" => "Read one committed event by ID",
        "history.list" => {
            "Read the public timeline: conversations, mail, decisions, working state and saved identity changes"
        }
        "history.search" => {
            "Search authorized project history text with bounded candidate scanning"
        }
        "message.send" => "Send one direct message or a shared project message (the floor)",
        "message.read" => "Read one complete message and mark it read as its recipient",
        "message.ack" => "Mark your received message read without returning its body",
        "message.dismiss" => "Dismiss your received message without marking it read",
        "message.list" => "List authorized messages with explicit completeness",
        "message.inbox" => "List unread inbox messages",
        "session.context" => "Read context for the currently bound agent session",
        "hook.claude" => "Receive a Claude Code lifecycle event on stdin",
        "working_state.get" => "Read or save an agent's working notes",
        "working_state.set" => "Save working notes only if their revision still matches",
        "session.publish_turn" => {
            "Publish one completed turn: summary, usage, diff counts and decision"
        }
        "runtime.up" => "Start this data home's background runtime",
        "runtime.down" => "Stop this data home's runtime",
        "installation.uninstall" => "Remove this installation while preserving retained data",
        "agent.create" => {
            "Create an agent without launching it. Owners create permanent seats. Agent callers create temporary children subject to the delegation TTL"
        }
        "agent.rename" => "Rename a saved agent's display name",
        "agent.configure" => {
            "Atomically update a saved agent's harness, model, reasoning effort, profile, and/or role"
        }
        "continuity.resume" => {
            "Read the current session's saved context; owners use --preview AGENT"
        }
        "handoff.export" => {
            "Export a bounded, model-agnostic context handoff from committed history"
        }
        "agent.list" => "List the saved agents in this project",
        "agent.launch" => {
            "Start a saved agent fresh; --resume reopens a conversation; --detach runs without a window"
        }
        "agent.stop" => "Stop a selected agent's running session",
        "agent.wake" => "Offer a running agent's pending mail and report the committed result",
        "delegate.start" => {
            "Create and launch a one-shot temporary agent with optional context handoff"
        }
        "delegate.cancel" => "Stop a running temporary agent and terminally retire it",
        "project.remove" => "Unregister projects while preserving repository files and history",
        "agent.show" => "Show one saved agent's identity and saved settings",
        "config.get" => "Read one saved agent setting",
        "config.list" => "List the effective user configuration settings",
        "config.set" => "Change one saved agent setting or [delegation] policy",
        "harness.add" => "Register an ACP agent command as a named harness in config.toml",
        "harness.list" => "List built-in, preset, and configured harnesses with detection status",
        _ => return None,
    })
}
