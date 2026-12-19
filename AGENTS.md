# StateEngine agent guide

StateEngine is a local control plane for coding agents (`se` CLI, host daemon, Atlas code index, MCP server, and SSH remote orchestration), written in Rust.
It must work for a stranger on their first try, on a clean machine, with no manual steps.

## Public repository hygiene

Treat everything in this repository as public: code, tests, fixtures, comments, docs, and commits.

- Never commit secrets, tokens, personal names/emails (outside required license notices), hostnames, non-loopback IPs, real home/drive paths, or internal run/issue/wave IDs. Tests use throwaway homes and obviously fake credentials.
- Keep diagnostics, evidence, operator defaults, and local tool folders (`.codex/`, `.aws/`, `.agents/`) out of the repo.
- Never copy code from other projects without maintainer approval and proper license notices. Describe StateEngine on its own terms; only name external tools/providers that StateEngine directly integrates.
- Maintainers own license, contributor-agreement, and `.github/workflows` edits.

## Architecture and trust boundaries

- **Workspace layout:** Read dependency tiers from left to right and top to bottom. Workspace library and build dependencies point to earlier tiers, including optional and target-specific dependencies.
  - `se-native-path`, `se-types`, `se-windows-ipc-client` → `se-config`, `se-custody`, `se-state-files`
  - `se-native-ipc`, `se-source-watch` → `se-native-proc`, `se-uninstall`
  - `se-proc` → `se-atlas`, `se-local-socket`, `se-repository`, `se-store`
  - `se-core` → `se-cli-spec`, `se-mcp`, `se-remote`
  - `se-atlas-host`, `se-harness` → `se-adoption`, `se-grapt-service`, `se-history-import`, `se-remote-host`
  - `se-host` → `se-render`
  - `se`
- **Unsafe quarantine (8 crates only):** Only `se-local-socket`, `se-native-ipc`, `se-native-path`, `se-native-proc`, `se-source-watch`, `se-state-files`, `se-uninstall`, and `se-windows-ipc-client` may allow `unsafe_code` (each with `undocumented_unsafe_blocks = "deny"`). Every other crate stays `unsafe_code = "forbid"`.
- **Security boundaries:**
  - **Owner vs managed agent:** Owner-only ops, `ExternalClaim` handshakes, `doctor --fix`, `diagnostic-bundle`, and `rebind` must verify OS peer identity AND exclude processes inside any StateEngine-managed agent tree. Unreadable caller/scope facts, mid-check changes, and bounded ancestor walks reaching a recorded agent PID refuse rather than read as outside. Under one OS user this is a mistake/drift guard, not containment; keep `docs/TRUST.md` true to the code.
  - **Delegation & creation parity:** Agent-initiated `agent.create`, `agent.launch`, `delegate.start`, and `remote.launch` must enforce `[delegation].allow` / `[delegation].remote_allow` (`remote.stop` needs only its recorded launch, even after consent is revoked), enforce the parent ceiling and `[delegation].max_preset` (a child never exceeds its parent; local delegation allows `NamedFullBypass` only when the parent holds it, while remote delegation stays capped below `NamedFullBypass`), forbid `external: true`, and verify caller authority *inside* the SQLite write transaction (never only in a pre-plan read).
  - **Coordination home isolation:** Chief of Staff's coordination home is never a repository project and must be excluded from repository/remote wildcard targets while remaining handled across lifecycle recovery, hooks, and MCP.
  - **Untrusted outputs:** All agent, remote-host, and repository text rendered to a terminal must pass through a shared ANSI/C0/C1/BiDi sanitizer.

## Non-negotiable engineering invariants

- **Honest results:** Absent, unreadable, truncated, and zero are distinct facts (`se_types::Read<T>`). Never collapse them, discard failures (`let _ =` on I/O or security ops), or report unwitnessed success.
- **Protect user & agent data:** Anything that can delete user files, leak secrets (in logs, bundles, `se forget` leftovers, or reallocating `Zeroizing<Vec<u8>>`), or kill an unrelated PID is a blocker.
- **Refusals that help:** Name the real cause and a working recovery step. Fix gaps in source rather than documenting manual steps.
- **Enforce read ceilings at write time:** Never permit unbounded writes (notices, sessions, transcripts, assignments, backups) that a bounded non-paginated reader later refuses as fatal.
- **No catch-all `_ =>` on security, authority, or lifecycle enums:** Exhaustively match `EventBody` project/lifecycle variants, `AnyOp` (including `idempotency_key()`), `Actor`, and `Visibility` so adding a variant forces compile-time review of every consumer.
- **Zero-wake idle & async hygiene:** Idle host CPU must stay `< 0.1%`—never loop with fixed sleeps on persistent errors (add backoff/circuit-breakers). No `std::sync::MutexGuard` across `.await`, no blocking `std::fs`/SQLite/`/proc` on Tokio workers, and always `pin!` + `.enable()` Tokio `Notify::notified()` before checking shared state.
- **No panics:** Zero `unwrap`, `expect`, `unreachable!`, or unguarded UTF-8 byte slicing in production code. Check `is_char_boundary` before slicing any user/external string.

## Unsafe Rust & FFI rules

Every `unsafe` change must satisfy and document:
- **Pointer provenance:** Never materialize `&Struct` or `&field` for variable-length C/Win32 structs (flexible arrays, `ACCESS_ALLOWED_ACE::SidStart`, `JOBOBJECT_BASIC_PROCESS_ID_LIST`), and never mutate through `.as_ptr().cast_mut()` derived from `&self`.
- **Windows security invariants:** Client named-pipe opens must pass `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (or `ANONYMOUS`); `ShareAccess` pins must include a data/list/delete right (`FILE_LIST_DIRECTORY`/`FILE_READ_DATA`) or NT ignores `ShareAccess`; normalize verbatim `\\?\` paths from validated components (never rewrite `/` after `Path::parent()`), check DACLs on ancestor reparse points, and never grant `JOB_OBJECT_LIMIT_BREAKAWAY_OK` on contained jobs.
- **Unix & signal safety:** Preserve `errno` in signal handlers, never block or race FD close against active handlers, pass `O_NONBLOCK` before checking `S_ISREG` on untrusted paths (FIFO DoS), never run destructive `MADV_DONTNEED` from a stale `/proc/self/smaps` snapshot, and handle `EINTR` + seccomp `ENOSYS`/`EPERM` fallbacks.
- **Cross-platform parity:** Check `sh` (POSIX + BSD `wc`/`tar` on macOS, `fish`/PowerShell on SSH), Linux, Windows, and macOS. Never ship a Windows/macOS FFI or installer change without target verification.

## Craft and structure

- **Algebraic state machines, not flag bags:** Replace sprawling multi-bool/multi-Option structs (like `process::Work`) with typed phase enums.
- **Single responsibility, never rule-gaming:** Limits in `clippy.toml` and `structure_guardrails.rs` are warning signs, not puzzles to game. These are blocking review findings:
  - Stripping blank lines to fit a physical line count (keep idiomatic spacing; guardrails should measure SLOC).
  - Laundering code or unit tests out of budgeted modules via upward `#[path = "../..."]`, unbudgeted sibling dirs, or `super::super::`.
  - Adding unratcheted `#[allow(...)]` (especially `too_many_arguments` without a `reason`—use a parameter struct instead) or rubber-stamping `module-budgets.json` bumps instead of refactoring.
  - Leaving dead crates, unmounted test files, or zombie code after removing a feature. Deleting dead code and collapsing thin pass-through crates counts as much as shipping features.

## Testing, verification, and review

- **Real-consumer & external-oracle proof:** Prove behavior through its real consumer (real compiled `se` binary, real OS IPC/process tree, real `sh`/BSD tools, real SSH/harness protocol), not only an isolated unit test or self-written mock.
- **Author vs reviewer roles:** Authors verify their change end-to-end before review and add minimal focused unit tests for pure invariants; reviewers own adversarial regression tests (fail-on-base, pass-on-fix) and check twin paths (CLI and MCP, Linux and Windows, Claude/Codex/ACP, read and write).
- **Broken tests:** Never silently weaken or delete a failing test; prove it tested an incidental detail rather than a contract.
- **Risk-tiered review:**

| Risk | Scope | Required review |
|---|---|---|
| Low | Docs, copy, test-only cleanups | CI only (small docs-sync PRs are allowed) |
| Medium | Ordinary product changes | One reviewer (correctness + craft separately) |
| High | Any `unsafe` FFI, credentials, authority/delegation, installers, migrations, process control, data deletion | Two reviewers (cross-model when available); target-OS CI required for Windows/macOS/release changes |

- **Stop thrashing:** After 3 review rounds or 3 CI failures, stop patching and reconsider the approach. On regressions, run `git log -S` and reproduce on `main` first. Restart live hosts before verifying runtime changes.

## Git and commits

- Work on your own branch in your own worktree; never commit directly to `main`, `git stash`, `git commit --amend` in a shared repo, or `git add -A` (use path-limited commits: `git commit -F - -- PATH1 PATH2`).
- One PR per outcome (squash-merged). Subject: `type(scope): imperative summary` (<=72 chars). Body: <=2 short lines of *why*.
- Author: configured project identity or GitHub noreply address. Automated commits end with one harness trailer (`Co-Authored-By: Claude <noreply@anthropic.com>` or `Co-Authored-By: Codex <noreply@openai.com>`).
- PR body: **Testing** (how verified + what was not exercised), **Risk** (tier + why), **How to revert**.
- Safe process & Windows hygiene: stop processes only by exact PID after checking full cmdline; read exit codes directly (not through pipes); never rewrite UTF-8 source via PowerShell `Get-Content`/`Set-Content`; never link shared folders into a worktree.

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy -p se-host --no-default-features --locked -- -D warnings
cargo clippy --workspace --target x86_64-pc-windows-gnu --all-targets --all-features --locked -- -D warnings   # from Linux
cargo clippy --workspace --target x86_64-pc-windows-msvc --all-targets --all-features --locked -- -D warnings  # native Windows
cargo nextest run -p <crate>
cargo nextest run -p se-types --test structure_guardrails
cargo test --workspace --all-features --locked --doc
```
