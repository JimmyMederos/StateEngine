# Owner and agent trust boundary

You and the agents StateEngine launches for you usually run as the same OS user. StateEngine
still treats you, the Owner, differently from its agents: some operations are only for you.
This page explains what that check enforces and where it stops.

## What StateEngine checks

Owner-only operations include approving an external seat (`se external approve`, and a bridge
approving its own claim), reading and answering what waits for approval here (`se approve`,
`se deny`) or on a paired machine (`se remote approvals`, `se remote approve`,
`se remote deny`), changing delegation policy (`se config set delegation.*`),
`se doctor --fix`, `se diagnostic-bundle`, `se credential recover` and the host's `Rebind`
handshake (see [IPC.md](IPC.md)). They run only when every check below passes:

- **The OS says who is calling.** The host learns the caller's OS user and process from the
  local IPC connection itself (Unix peer credentials or the Windows pipe client), never from
  arguments, environment variables or a label. It reads the caller's process start time
  before and after its checks, so a process ID that was reused by another process is refused.
- **The caller is outside every agent tree StateEngine manages.** Each unfinished agent launch
  is recorded. A caller counts as inside an agent's tree when any of these is true:
  - it is the agent's root process, or one of its ancestors is;
  - it shares the agent's process group or session (Linux and macOS);
  - it is in the agent's Windows Job object, including through a nested job;
  - it is in a Linux cgroup recorded for the agent, or in any cgroup below it. Cgroups are
    compared as kernel objects, not by path text, so `agent2` never matches a recorded
    `agent`;
  - it, or a process it still descends from, is recorded as a member of the agent's process
    group, even after that process left the group or session. StateEngine saves the members
    it has seen whenever it saves the agent's record (for example on recovery or stop), not
    on every check.
- **Unreadable facts refuse rather than read as "outside".** If the caller's process, its
  cgroup, a verified ancestor, or a recorded agent's scope cannot be read, or changes while
  it is being checked, the operation is refused. On Linux the parent walk reaches PID 0 and
  refuses any unreadable ancestor. On macOS and Windows, verified birth checks stop at a
  protected ancestor owned by another privilege level (or, on Windows, an exited/reused
  creator); StateEngine still checks numeric parent PIDs above a protected ancestor and
  refuses if any matches a recorded agent root (or tracked member on macOS), and Windows
  independently checks Job object membership on the caller.
- **Agent markers.** A process with `SE_SESSION` set is treated as an agent. Operations that
  need a human (destructive removal, secret erasure, `doctor --fix`) also require stdin and
  stdout on a terminal and none of the coding-agent markers StateEngine knows
  (`CLAUDECODE`, `CODEX_THREAD_ID`, `CODEX_CI`). Other harnesses may set no marker, so a
  marker is a hint, not a check you can rely on.

## Session handles across agents

`SE_SESSION` holds a session handle, not a secret: the credential itself stays in owner-only
files under the StateEngine home, and the handle only selects it. Any process running as
your OS user can therefore present any agent's handle. The host checks where its local IPC
caller runs for every session operation it serves, including hooks, `se msg wait` and event
subscriptions. `se` checks itself the same way before it reads the store directly, including
`se mcp --stdio` initialization and the hook check that runs before a host is reached or
started. Both apply the same tree rules as above:

- **Inside a different agent's tree: refused.** A process witnessed inside one agent's
  tree that presents another agent's session is refused with an error naming both agents.
  This holds even when the process is also witnessed in the session's own agent's tree:
  StateEngine starts every agent itself, never inside another agent, so membership in two
  agents' trees is a conflict and is refused.
- **Inside that agent's own tree: allowed.** This is the normal case: the agent's shell
  commands, hooks and MCP server.
- **Outside every agent tree: allowed.** Your own shell, an IDE extension or an external
  bridge shares your OS user's trust, so it may act as an agent you name, for example while
  debugging.

Only witnessed membership counts here. A Windows Job object that can no longer be observed,
or a shared provider helper that serves several agents, does not tie the caller to one
agent, so such a caller is treated as outside. If the caller's ancestry or the recorded
agent records cannot be read, the session call is refused. A process that left its agent's
tree as described below also looks like one of yours. While a launch is still in
progress, before StateEngine has recorded its process root, processes in its tree are not yet
recorded either, so on Linux and macOS they look like yours until the launch commits (on
Windows, an in-flight pending Job scope is refused outright until the launch settles). A refused caller
never counts toward finishing another agent's launch. The loopback HTTP MCP endpoint takes
its own bearer secret from the agent's MCP configuration and has no caller process to check.

## What it cannot guarantee

These checks stop mistakes and drift: an agent running an Owner command by accident, a
child of an agent approving itself, a stale process ID. They are not a security boundary
against an agent that is deliberately trying to act as you while it runs as your OS user.

- **Process groups are not containers.** On Linux and macOS, StateEngine tracks each agent's
  process group and session; it does not place agents in a cgroup or other kernel container.
  An agent's process can start a new session, fork twice so that it is reparented away from
  the agent, and clear `SE_SESSION`. Unless StateEngine had already recorded that process as
  a member of the agent's group, nothing in its ancestry, group or session ties it to the
  agent any more, and it looks like any other process you started.
- **Your OS user can reach outside any tree.** Any process running as you can start programs
  through the operating system's own launchers (a login item, a scheduled task, a user
  service), edit your shell startup files, or control your other processes. Programs started
  that way run outside every agent tree, even on Windows, where a Job object keeps the
  agent's own descendants inside.
- **Bypass profiles add no sandbox.** With the `full` preset (`bypass = true`), each harness
  runs in its native full-access mode, so nothing limits the steps above. The `default` and
  `locked` presets narrow what an agent may run, using each harness's own sandbox or
  permission mode; see [Permission profiles and presets](HARNESSES.md#permission-profiles-and-presets).

## When you need a hard boundary

The operating system enforces the boundary between OS users, and between a machine and the
containers or virtual machines on it. To keep an agent away from your own files,
credentials and Owner authority, run StateEngine and its agents under a separate OS account,
or inside a container or virtual machine, and keep your own account's credentials out of it.
StateEngine's Owner checks then work on top of that boundary: a process running as a
different OS user can never pass the OS identity check.
