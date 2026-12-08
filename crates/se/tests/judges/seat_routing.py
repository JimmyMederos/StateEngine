"""Seat routing judge through the real `se` CLI and a real host. In an
isolated owner home it proves: `se msg wait --as SEAT` outlives the 30 s
ordinary call budget; from inside the repository, `--as <Chief of Staff>`
waits and reports activity in its coordination home, and `se external list`
keeps the Chief of Staff's lease; and a watch resumed from saved cursors
continues after one of its agents retired.
Run: python3 seat_routing.py --se SE --output NEW_OWNED_DIRECTORY
"""
import argparse
import json
from pathlib import Path
import subprocess
import time
import uuid

from chief_external import Bridge
from judge_records import wait_json
from mail_cli import Fixture

PROVIDER = Path(__file__).with_name("delegate_provider.py")


def here(f, *args, timeout=90):
    """One CLI call from inside the registered repository, as the Owner."""
    return subprocess.run([str(f.se), "--json", "--home", str(f.home), *args], cwd=f.repo,
                          env=f.env, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout)


def ok_here(f, *args):
    result = here(f, *args)
    assert result.returncode == 0, (args, result.stdout.decode(), result.stderr.decode())
    return json.loads(result.stdout)


def spawn(f, name, *args):
    out = (f.log_root / f"{name}.stdout").open("wb")
    err = (f.log_root / f"{name}.stderr").open("wb")
    process = subprocess.Popen([str(f.se), "--json", "--home", str(f.home), *args], cwd=f.repo,
                               env=f.env, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
    return process, out, err, time.monotonic()


def finished(f, name, spawned, minimum):
    """The spawned call's stdout once it exits 0 no sooner than `minimum` s."""
    process, out, err, started = spawned
    code = process.wait(timeout=120)
    elapsed = time.monotonic() - started
    out.close()
    err.close()
    stdout = (f.log_root / f"{name}.stdout").read_text()
    stderr = (f.log_root / f"{name}.stderr").read_text()
    assert code == 0, (name, code, stdout, stderr)
    assert elapsed >= minimum, (name, "returned before its wait", elapsed)
    return stdout


def seat_wait(f):
    f.ok("--project", f.project, "agent", "add", "Ext", "--external", "--provider", "claude",
         "--model", "claude-sonnet-5-5")
    return spawn(f, "seat-wait", "--project", f.project, "msg", "wait", "--as", "Ext",
                 "--timeout", "31")


def chief_routing(f, chief):
    waited = ok_here(f, "msg", "wait", "--as", "chief", "--timeout", "1")
    assert waited["status"] in ("empty", "messages"), waited
    bridge = Bridge(f, "chief")
    bridge.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "judge", "version": "1"}})
    whoami = bridge.request("tools/call", {"name": "stateengine_whoami", "arguments": {}})
    assert whoami["result"]["structuredContent"]["agent"]["id"] == chief, whoami
    listed = ok_here(f, "external", "list")
    assert any(lease["agent_id"] == chief for lease in listed["active_leases"]), listed
    for state in ("busy", "idle"):
        reported = ok_here(f, "msg", "activity", "--as", "chief", state)
        assert reported["agent_id"] == chief and reported["state"] == state, reported
    bridge.close()


def resume_after_retirement(f):
    """Saved watch cursors name an agent that retired since: resuming drops
    that agent's cursor with it instead of refusing the whole set."""
    held = f.ok("--project", f.project, "--key", str(uuid.uuid4()), "delegate", "--task",
                "DELEGATE-CHILD:hold:w1 judge task", "--role", "judge")
    wait_json(f.repo / "child-w1-ready.json", seconds=60)
    agent = held["agent_id"]
    page = ok_here(f, "--project", f.project, "watch", "--once", "--wait-ms", "0")
    assert any(c["target"]["agent"] == agent for c in page["cursors"]), page["cursors"]
    cancelled = f.ok("--project", f.project, "--key", str(uuid.uuid4()), "delegate", "cancel",
                     agent)
    assert cancelled["retired"], cancelled
    resumed = here(f, "--project", f.project, "watch", "--once", "--wait-ms", "0",
                   "--cursors", json.dumps(page["cursors"]))
    # A changed target set may reset the page (and mark it incomplete), but
    # the answer is a watch page, never a refusal of the saved cursors.
    resumed = json.loads(resumed.stdout)
    assert resumed.get("schema") == "stateengine.remote-watch/v1", resumed
    assert all(c["target"]["agent"] != agent for c in resumed["cursors"]), resumed["cursors"]


def run(f, remote):
    f.ok("up")
    waiting = seat_wait(f)
    chief = f.ok("--key", str(uuid.uuid4()), "chief", "init", "--provider", "claude")
    chief_routing(f, chief["home"]["chief"]["id"])
    print("ok 1 - from the repository, --as the Chief of Staff waits, lists and reports", flush=True)
    if remote:
        resume_after_retirement(f)
        print("ok 2 - a watch resumes from saved cursors after one of its agents retired", flush=True)
    else:
        print("ok 2 # SKIP se watch needs the remote feature", flush=True)
    seat = json.loads(finished(f, "seat-wait", waiting, 30))
    assert seat["status"] == "empty", seat
    print("ok 3 - a 31 s seat wait outlives the ordinary call budget", flush=True)
    f.close()
    print("ok 4 - witnessed shutdown", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--se", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--remote", action="store_true", help="se was built with the remote feature")
    args = parser.parse_args()
    f = Fixture(args.se, args.output, provider_helper=PROVIDER)
    print("1..4", flush=True)
    try:
        run(f, args.remote)
    finally:
        if (f.home / "endpoint.json").exists():
            f.call("down")


if __name__ == "__main__":
    main()
