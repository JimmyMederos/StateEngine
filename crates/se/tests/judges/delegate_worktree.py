"""Acceptance judge for `se delegate --worktree` on a real host.

Drives the public CLI and MCP of a compiled `se` with the Claude protocol
double of delegate_acceptance.py. Git facts are read with the git program.
Run: python3 delegate_worktree.py --se SE --output NEW_OWNED_DIRECTORY
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import uuid

from delegate_acceptance import (PROVIDER, append_config, cancel, delegate, delegated, history,
                                 notices, refused, retirement, temporary_names, until)
from judge_records import wait_json
from mail_cli import Fixture


def git(folder, *args, check=True):
    result = subprocess.run(["git", "-C", str(folder), *args], capture_output=True, text=True,
                            timeout=20)
    assert not check or result.returncode == 0, (args, result.stdout, result.stderr)
    return result.stdout.strip()


def commit_first(repo):
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.name", "Judge")
    git(repo, "config", "user.email", "judge@example.invalid")
    (repo / "README.md").write_text("first line\n")
    git(repo, "add", "README.md")
    git(repo, "commit", "-m", "first")


def primary(repo):
    """Everything about the primary checkout that a delegation must not change."""
    return {"head": git(repo, "rev-parse", "HEAD"), "branch": git(repo, "branch", "--show-current"),
            "status": git(repo, "status", "--porcelain", "--ignored"),
            "staged": git(repo, "diff", "--cached"), "text": (repo / "README.md").read_text(),
            "stash": git(repo, "stash", "list")}


def native(path):
    assert path["encoding"] == "unix_bytes", path
    return Path(bytes(path["units"]).decode())


def branches(repo):
    return git(repo, "branch", "--list", "se/delegate/*", "--format=%(refname:short)").split()


def notes(f, tag):
    return wait_json(f.root / "notes" / f"child-{tag}-ready.json", seconds=60)


def notice_text(f, agent, reason="completed"):
    row = until(lambda: retirement(f, agent), "retirement")
    assert row["payload"]["reason"] == reason, row
    found = until(lambda: notices(f, agent), "completion notice")
    assert len(found) == 1, found
    text = found[0]["payload"]["body"]["text"]
    assert "\x1b" not in text, repr(text)
    return text


def started(f, result):
    path, branch = native(result["worktree_path"]), result["worktree_branch"]
    assert branch == "se/delegate/" + result["name"], result
    assert path == f.home.resolve() / "worktrees" / f.project / result["agent_id"], result
    assert f.repo.resolve() not in path.parents, path
    return path, branch


def run_clean(f):
    before, head = primary(f.repo), git(f.repo, "rev-parse", "HEAD")
    help_text = subprocess.run([str(f.se), "delegate", "--help"], capture_output=True, text=True,
                               env=f.env, timeout=20).stdout
    assert "--worktree" in help_text, help_text
    held = delegated(f, "w1", "hold", "--worktree", key="held")
    path, branch = started(f, held)
    ready = notes(f, "w1")
    assert Path(ready["cwd"]) == path, ready
    assert held["worktree_base_sha"] == head == git(path, "rev-parse", "HEAD"), held
    assert git(path, "branch", "--show-current") == branch
    assert (path / "README.md").read_text() == "first line\n"
    assert primary(f.repo) == before, (before, primary(f.repo))
    assert (path.parent.stat().st_mode & 0o777) == 0o700
    print("ok 1 - the worker runs at HEAD on its own branch outside an unchanged primary", flush=True)

    again = delegated(f, "w1", "hold", "--worktree", key="held")
    for field in ("agent_id", "session_id", "worktree_path", "worktree_branch", "worktree_base_sha"):
        assert again[field] == held[field], (field, held, again)
    assert branches(f.repo) == [branch] and git(f.repo, "worktree", "list").count("\n") == 1
    print("ok 2 - a same-key retry reuses the worker and its one worktree", flush=True)

    (f.root / "notes" / "release-w1").touch()
    text = notice_text(f, held["agent_id"])
    assert "Worktree: cleaned (no changes)" in text and "Path:" not in text, text
    assert "2 captured turns (1 user, 1 assistant); no tool calls captured" in text, text
    assert not path.exists() and not branches(f.repo), (path, branches(f.repo))
    assert not (f.repo / ".git/worktrees").exists(), "an empty shared-metadata marker was left"
    assert primary(f.repo) == before
    print("ok 3 - an untouched worktree and its branch are removed and the notice says so", flush=True)

    late = delegated(f, "w1", "hold", "--worktree", key="held")
    assert late["agent_id"] == held["agent_id"] and not path.exists() and not branches(f.repo), late
    print("ok 4 - a retry after completion never brings the worktree back", flush=True)

    stopped = delegated(f, "w2", "hold", "--worktree")
    path, _ = started(f, stopped)
    notes(f, "w2")
    result = cancel(f, stopped["agent_id"])
    assert result["worktree"]["state"] == "cleaned", result
    assert not path.exists() and not branches(f.repo)
    failed = delegate(f, "w3", "fail", "--worktree")
    assert failed.returncode != 0 and b"worktree" not in failed.stdout, failed.stdout
    assert not branches(f.repo) and not temporary_names(f)
    assert not list((f.home / "worktrees" / f.project).iterdir())
    assert primary(f.repo) == before
    print("ok 5 - cancel and a failed launch both remove an untouched worktree", flush=True)

    plain = delegated(f, "w4", "complete")
    assert not any(key.startswith("worktree") for key in plain), plain
    text = notice_text(f, plain["agent_id"])
    assert "Worktree:" not in text and "Session activity: 2 captured turns" in text, text
    print("ok 6 - a plain delegation reports its activity and mentions no worktree", flush=True)


def run_kept(f):
    # The primary has its own unfinished work throughout.
    (f.repo / "README.md").write_text("first line\nthe owner's edit\n")
    (f.repo / "staged.txt").write_text("staged\n")
    git(f.repo, "add", "staged.txt")
    before, head = primary(f.repo), git(f.repo, "rev-parse", "HEAD")

    edited = delegated(f, "k1", "edit", "--worktree")
    path, branch = started(f, edited)
    text = notice_text(f, edited["agent_id"])
    for part in ("Worktree: retained (it has uncommitted changes)", f"Path: {path}",
                 f"Branch: {branch}", f"base {head[:12]} -> HEAD {head[:12]} (0 ahead)",
                 "0 staged, 1 unstaged, 1 untracked", "modified README.md (+1 -0)",
                 "untracked new\\u{1b}[31m.txt (+1 -0)", f"se worktree remove '{path}' (add --force",
                 "1 tool call (Edit 1)"):
        assert part in text, (part, text)
    assert "edited by the child" in (path / "README.md").read_text() and branch in branches(f.repo)
    assert primary(f.repo) == before, (before, primary(f.repo))
    print("ok 1 - uncommitted work is kept and the notice lists what the host saw", flush=True)

    held = delegated(f, "k2", "holdedit", "--worktree")
    held_path, _ = started(f, held)
    notes(f, "k2")
    result = cancel(f, held["agent_id"])["worktree"]
    assert result["state"] == "retained" and result["path"] == str(held_path), result
    assert result["changes"]["unstaged"] == 1 and held_path.exists(), result
    again = cancel(f, held["agent_id"])["worktree"]
    assert again["state"] == "retained" and held_path.exists(), again
    human = subprocess.run([str(f.se), "--home", str(f.home), "--project", f.project, "delegate",
                            "cancel", held["agent_id"]], env=f.env, capture_output=True, text=True,
                           timeout=60)
    assert "Worktree: retained" in human.stdout and str(held_path) in human.stdout, human
    print("ok 2 - cancel keeps edits and reports them, again on a retry", flush=True)

    expiring = delegated(f, "k3", "holdedit", "--worktree", "--ttl", "4")
    late_path, _ = started(f, expiring)
    notes(f, "k3")
    text = notice_text(f, expiring["agent_id"], reason="expired")
    assert "expired after reaching its TTL" in text and f"Path: {late_path}" in text, text
    assert late_path.exists()
    print("ok 3 - expiry keeps edits and sends their location", flush=True)

    # Bypass alone may commit: the shared .git is outside every workspace profile.
    committed = delegated(f, "k4", "commit", "--worktree", "--profile", "full")
    done_path, done_branch = started(f, committed)
    text = notice_text(f, committed["agent_id"])
    tip = git(f.repo, "rev-parse", done_branch)
    for part in ("retained (it has new commits)", f"HEAD {tip[:12]} (1 ahead)",
                 "added committed.txt (+2 -0)", "0 staged, 0 unstaged, 0 untracked"):
        assert part in text, (part, text)
    assert tip != head and done_path.exists() and primary(f.repo) == before
    removed = f.ok("worktree", "remove", str(done_path))
    assert removed["pruned"] and git(f.repo, "rev-parse", done_branch) == tip, removed
    print("ok 4 - commits are kept, and the advertised removal leaves their branch", flush=True)


def nothing_made(f):
    assert not temporary_names(f, "--include-temp"), "a refused delegation left an agent behind"
    folder = f.home / "worktrees"
    assert not folder.exists() or not list(folder.rglob("*")), "a refused delegation left a folder"


def run_refused(f):
    error = refused(delegate(f, "r1", "complete", "--worktree"), "repo-invalid")
    assert "not a Git repository" in json.dumps(error), error
    nothing_made(f)
    git(f.repo, "init", "-b", "main")
    error = refused(delegate(f, "r2", "complete", "--worktree"), "repo-invalid")
    assert "no commit yet" in json.dumps(error), error
    nothing_made(f)
    commit_first(f.repo)
    print("ok 1 - a non-Git folder and an unborn HEAD are refused with a next step", flush=True)

    error = refused(delegate(f, "r3", "complete", "--worktree", "--profile", "git-work"),
                    "configuration-invalid")
    assert "git_write" in json.dumps(error) and "--worktree" in json.dumps(error), error
    nothing_made(f)
    assert not branches(f.repo) and not (f.repo / ".git/worktrees").exists()
    print("ok 2 - a Git-write profile is refused before an agent, branch or folder exists", flush=True)

    outside = f.root / "outside"
    outside.mkdir()
    (f.home / "worktrees").symlink_to(outside)
    failed = delegate(f, "r4", "complete", "--worktree")
    assert failed.returncode != 0 and b"managed worktree folder" in failed.stdout, failed.stdout
    assert not list(outside.iterdir()) and not branches(f.repo) and not temporary_names(f)
    (f.home / "worktrees").unlink()
    made = delegated(f, "r5", "complete", "--worktree")
    assert "Worktree: cleaned" in notice_text(f, made["agent_id"])
    print("ok 3 - a linked worktree folder is never followed, and a real one then works", flush=True)

    f.launch()
    tools = subprocess.run([str(f.se), "--home", str(f.home), "mcp"],
                           input=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n',
                           env={**f.env, "SE_SESSION": f.session}, capture_output=True, timeout=30)
    listed = {tool["name"]: tool for tool in json.loads(tools.stdout)["result"]["tools"]}
    schema = listed["stateengine_delegate"]["inputSchema"]["properties"]
    assert schema["worktree"]["type"] == "boolean", schema
    assert "worktree" not in json.dumps(listed["stateengine_remote_delegate"]["inputSchema"])
    print("ok 4 - MCP advertises worktree locally and never for remote delegation", flush=True)


def run_restart(f):
    kept = delegated(f, "s1", "holdedit", "--worktree")
    clean = delegated(f, "s2", "hold", "--worktree")
    kept_path, clean_path = started(f, kept)[0], started(f, clean)[0]
    for tag in ("s1", "s2"):
        notes(f, tag)
    owner = json.loads((f.home / "endpoint.json").read_text())["epoch"]["owner"]
    pid = owner["pid"]
    stat = Path(f"/proc/{pid}/stat")
    assert stat.read_text().rsplit(") ", 1)[1].split()[19] == str(owner["started"]["start_ticks"]), owner
    assert b"--stateengine-private-runtime-bootstrap" in Path(f"/proc/{pid}/cmdline").read_bytes()
    os.kill(pid, signal.SIGKILL)
    until(lambda: not stat.exists() or stat.read_text().rsplit(") ", 1)[1][0] == "Z", "host exit")
    f.ok("up")
    assert kept_path.exists() and clean_path.exists(), "a restart touched a live agent's worktree"
    # Shutdown ends both sessions without a notice; the next host finds the
    # recorded worktrees and settles them.
    f.ok("down")
    assert kept_path.exists() and clean_path.exists()
    f.ok("up")
    text = notice_text_any(f, kept["agent_id"])
    assert "Worktree: retained" in text and f"Path: {kept_path}" in text and kept_path.exists(), text
    text = notice_text_any(f, clean["agent_id"])
    assert "Worktree: cleaned (no changes)" in text and not clean_path.exists(), text
    print("ok 1 - after a host crash and a shutdown the edited worktree is kept and the untouched one removed",
          flush=True)


def notice_text_any(f, agent):
    until(lambda: retirement(f, agent), "retirement after restart", seconds=90)
    found = notices(f, agent)
    assert len(found) == 1, (found, history(f, "agent.retired"))
    return found[0]["payload"]["body"]["text"]


CASES = {"clean": run_clean, "kept": run_kept, "refused": run_refused, "restart": run_restart}
GIT_WORK = ('[profiles.git-work]\nsandbox = "workspace-write"\napproval = "never"\n'
            'network = true\ngit_write = true\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--se", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", choices=tuple(CASES), required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    f = Fixture(args.se, args.output / args.case, provider_helper=PROVIDER)
    append_config(f, "[delegation]\nmax_active_per_parent = 4\n")
    if args.case == "refused":
        append_config(f, GIT_WORK)
    else:
        commit_first(f.repo)
    f.ok("down")
    try:
        CASES[args.case](f)
    finally:
        f.close()


if __name__ == "__main__":
    main()
