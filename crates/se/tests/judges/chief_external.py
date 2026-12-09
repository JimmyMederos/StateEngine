"""Chief of Staff and external seat judge through the real `se` CLI, a real host
and a native Claude protocol double. It proves, in an isolated owner home:
the external and managed Chief of Staff list their tools; a bridge started
inside a managed agent tree cannot open an external claim; and a host crash
recovers a moved project's agent and the Chief of Staff, which then stop.
Run: python3 chief_external.py --se SE --output NEW_OWNED_DIRECTORY
"""
import argparse
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import time
import uuid
from judge_records import wait_json
from mail_cli import Fixture

ATLAS_TOOLS = {"stateengine_atlas_find", "stateengine_atlas_inspect"}


class Judge(Fixture):
    """The mail fixture over a git repository, so the project can be moved."""

    def ok(self, *args, recipient=False):
        if "init" in args and not (self.repo / ".git").exists():
            for words in (["init", "-q", "-b", "main", "."],
                          ["config", "user.email", "judge@stateengine.invalid"],
                          ["config", "user.name", "Judge"]):
                self.git(*words)
            (self.repo / "note.txt").write_text("chief judge\n")
            self.git("add", ".")
            self.git("commit", "-qm", "base")
        return super().ok(*args, recipient=recipient)

    def git(self, *words):
        subprocess.run(["git", "-C", str(self.repo), *words], env=self.env, check=True,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=30)

    def birth(self, pid):
        return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19]

    def pin(self, ready):
        for pid in [ready["native_root_pid"], ready["helper_pid"]]:
            self.processes.append((pid, self.birth(pid)))


def tool_names(reply):
    assert "result" in reply, reply
    return {tool["name"] for tool in reply["result"]["tools"]}


def assert_chief_tools(reply, how):
    names = tool_names(reply)
    assert "stateengine_chief_status" in names and "stateengine_chief_read" in names, (how, names)
    assert not names & ATLAS_TOOLS, (how, "the coordination home has no Atlas", names)


def instructions(reply):
    assert "result" in reply, reply
    return reply["result"].get("instructions", "")


def assert_seat_surfaces(listed, chief):
    """stdio and HTTP MCP discovery and initialize instructions for one seat.
    A repository agent is the control: Atlas is on, so its absence for the
    Chief of Staff is the coordination home's, not the configuration's."""
    assert not listed["whoami"]["result"]["isError"], listed["whoami"]
    for how in ("tools", "repository_tools", "http_tools"):
        names = tool_names(listed[how])
        if chief:
            assert_chief_tools(listed[how], f"managed Chief of Staff {how}")
        else:
            assert names >= ATLAS_TOOLS, (how, "control seat lost Atlas", names)
    for how in ("initialize", "repository_initialize", "http_initialize"):
        text = instructions(listed[how])
        assert ("stateengine_atlas" in text) != chief, (how, chief, text)


def assert_claims_refused(f, directory, who):
    claims = wait_json(directory / "provider-claims.json", seconds=90)
    for seat, outcome in claims.items():
        assert outcome["exit"] not in (None, 0), (who, seat, "claim was not refused", outcome)
        assert "external seat claim" in outcome["stderr"], (who, seat, outcome)
    # No refused bridge holds a pending slot the Owner could approve by name.
    assert not f.ok("external", "list")["pending_claims"], (who, "a pending claim was opened")


def move_project(f):
    moved = f.root / "moved-repo"
    f.repo.rename(moved)
    f.repo = moved
    f.ok("--project", f.project, "project", "move", str(moved))
    # Every stand-in seat also runs its stdio bridge from this registered root.
    (f.home / "judge-repository").write_text(str(moved))


class Bridge:
    """The Owner's `se mcp --stdio --as SEAT` external bridge."""

    def __init__(self, f, seat, *extra):
        self.log = (f.log_root / f"bridge-{seat}.stderr").open("wb")
        self.process = subprocess.Popen(
            [str(f.se), "--home", str(f.home), "mcp", "--stdio", "--as", seat, *extra],
            cwd=f.repo, env=f.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log)
        self.buffer, self.next = b"", 0

    def request(self, method, params=None):
        self.next += 1
        frame = {"jsonrpc": "2.0", "id": self.next, "method": method}
        if params is not None:
            frame["params"] = params
        self.process.stdin.write((json.dumps(frame) + "\n").encode())
        self.process.stdin.flush()
        end = time.monotonic() + 30
        while time.monotonic() < end:
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                reply = json.loads(line)
                if reply.get("id") == self.next:
                    return reply
            ready, _, _ = select.select([self.process.stdout], [], [], 1)
            if ready:
                chunk = os.read(self.process.stdout.fileno(), 65536)
                assert chunk, "the external bridge closed its output"
                self.buffer += chunk
        raise AssertionError(f"no reply to {method}")

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=30)
        self.log.close()


def external_chief(f, chief):
    f.ok("up")
    bridge = Bridge(f, "chief")
    opened = bridge.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "clientInfo": {"name": "judge", "version": "1"}})
    assert "stateengine_atlas" not in instructions(opened), opened
    # The Owner's own bridge, outside every agent tree, binds without approval.
    whoami = bridge.request("tools/call", {"name": "stateengine_whoami", "arguments": {}})
    assert whoami["result"]["structuredContent"]["agent"]["id"] == chief, whoami
    assert_chief_tools(bridge.request("tools/list"), "approved external Chief of Staff")
    # Closing the Owner's bridge ends its seat; nothing is left to revoke.
    bridge.close()


def crash_host(f):
    owner = json.loads((f.home / "endpoint.json").read_text())["epoch"]["owner"]
    pid = owner["pid"]
    assert f.birth(pid) == str(owner["started"]["start_ticks"]), owner
    assert b"--stateengine-private-runtime-bootstrap" in Path(f"/proc/{pid}/cmdline").read_bytes()
    os.kill(pid, signal.SIGKILL)
    end = time.monotonic() + 30
    while Path(f"/proc/{pid}").exists() and Path(f"/proc/{pid}/stat").read_text().split(") ")[1][0] != "Z":
        assert time.monotonic() < end, "the host survived SIGKILL"
        time.sleep(0.1)


def initialize_offline(f, seats):
    """MCP initialize alone with each seat's current launch pin while the host
    is down, from the repository folder: it starts no host, and the seat's
    bound scope, not the folder, decides the Atlas guidance."""
    endpoint = f.home / "endpoint.json"
    before = endpoint.read_bytes() if endpoint.exists() else None
    frame = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "judge", "version": "1"}}}
    for session, chief in seats:
        reply = subprocess.run([str(f.se), "--home", str(f.home), "mcp"], cwd=f.repo,
                               input=(json.dumps(frame) + "\n").encode(),
                               env={**f.env, "SE_SESSION": session}, capture_output=True, timeout=30)
        assert reply.returncode == 0, (reply.stdout, reply.stderr)
        text = instructions(json.loads(reply.stdout))
        assert ("stateengine_atlas" in text) != chief, ("offline initialize", chief, text)
    after = endpoint.read_bytes() if endpoint.exists() else None
    assert after == before, "an initialize-only request started a host"


def run(f):
    f.ok("--project", f.project, "agent", "add", "Ext", "--external", "--provider", "claude",
         "--model", "claude-sonnet-5-5")
    chief = f.ok("--key", str(uuid.uuid4()), "chief", "init", "--provider", "claude")
    chief = chief["home"]["chief"]["id"]
    move_project(f)
    print("ok 1 - a moved project and a designated Chief of Staff", flush=True)
    external_chief(f, chief)
    print("ok 2 - the external Chief of Staff lists and is instructed without Atlas", flush=True)
    f.launch()
    f.pin(wait_json(f.repo / "provider-ready.json"))
    assert_seat_surfaces(wait_json(f.repo / "provider-tools.json", seconds=60), chief=False)
    assert_claims_refused(f, f.repo, "repository agent")
    print("ok 3 - a repository agent keeps Atlas; its tree cannot open any claim", flush=True)
    recipient = f.session
    launched = f.ok("chief", "launch", "--detach", "--task", "Chief judge")
    assert launched["state"] == "running", launched
    coordination = f.home / "coordination"
    f.pin(wait_json(coordination / "provider-ready.json"))
    assert_seat_surfaces(wait_json(coordination / "provider-tools.json", seconds=60), chief=True)
    assert_claims_refused(f, coordination, "Chief of Staff")
    print("ok 4 - stdio (any folder) and HTTP MCP give the managed Chief of Staff no Atlas; no claim", flush=True)
    crash_host(f)
    initialize_offline(f, [(recipient, False), (launched["session_id"], True)])
    print("ok 5 - with the host down, initialize starts none and scopes Atlas by seat", flush=True)
    f.ok("up")
    stopped = f.ok("--project", f.project, "stop", f.agent)
    (f.log_root / "moved-stop.json").write_text(json.dumps(stopped, indent=2))
    stopped = f.ok("chief", "stop")
    (f.log_root / "chief-stop.json").write_text(json.dumps(stopped, indent=2))
    print("ok 6 - after a host crash both recover and stop", flush=True)
    f.close()
    print("ok 7 - witnessed shutdown leaves no owned provider", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--se", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    f = Judge(args.se, args.output, Path(__file__).with_name("chief_provider.py"))
    try:
        run(f)
    finally:
        if (f.home / "endpoint.json").exists():
            f.call("down")


if __name__ == "__main__":
    main()
