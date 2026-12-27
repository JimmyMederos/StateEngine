"""Acceptance judge for external agents that start temporary helpers.

Drives the public CLI, a real host and real `se mcp --stdio --as SEAT` bridges,
with a native Claude protocol double (delegate_provider.py) as every helper. No
paid provider account or database edits are needed.
Run: python3 external_agents.py --se SE --output NEW_OWNED_DIRECTORY --case CASE
"""
import argparse
import concurrent.futures
import json
import os
import signal
import subprocess
from pathlib import Path
import threading
import time
import uuid

from chief_external import Bridge, Judge, crash_host
from delegate_acceptance import PROVIDER, child_ready, history, refused, retirement, task, until


class Seat(Bridge):
    """One external seat of the agent `name`, over its own stdio bridge."""

    def __init__(self, f, name):
        super().__init__(f, name)
        opened = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                             "clientInfo": {"name": "judge", "version": "1"}})
        assert "result" in opened, opened
        self.session = until(lambda: self.whoami(), f"the seat of {name}", seconds=30)

    def tool(self, tool, **arguments):
        reply = self.request("tools/call", {"name": tool, "arguments": arguments})
        assert "result" in reply, reply
        return reply["result"]

    def whoami(self):
        reply = self.tool("stateengine_whoami")
        return None if reply.get("isError") else reply["structuredContent"]["session"]["id"]

    def delegate(self, tag, **extra):
        return self.tool("stateengine_delegate", task=task(tag, "hold"), role="judge",
                         idempotency_key=f"delegate-{tag}", **extra)

    def helper(self, f, tag):
        reply = self.delegate(tag)
        assert not reply.get("isError"), reply
        ready = child_ready(f, tag)
        return reply["structuredContent"]["agent_id"], ready["helper_pid"]

    def drop(self):
        """The bridge dies without a word, as in a crash of its client."""
        self.process.kill()
        self.process.wait(timeout=30)
        self.log.close()


def add(f, name, *extra, key=None):
    return f.call("--project", f.project, "--key", key or str(uuid.uuid4()), "agent", "add", name,
                  "--provider", "claude", "--model", "claude-sonnet-5-5", *extra)


def added(f, name, *extra, key=None):
    result = add(f, name, *extra, key=key)
    assert result.returncode == 0, (result.stdout.decode(), result.stderr.decode())
    return json.loads(result.stdout)


def cancel(f, agent, *extra):
    return f.call("--project", f.project, "--key", str(uuid.uuid4()), "delegate", "cancel", agent, *extra)


def row(f, agent, *extra):
    page = f.ok("--project", f.project, "agent", "list", *extra)
    found = [item for item in page["items"] if item["id"] == agent]
    assert len(found) <= 1, found
    return found[0] if found else None


def running(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0] != "Z"
    except FileNotFoundError:
        return False


def why_retired(f, agent, seconds=60):
    found = until(lambda: retirement(f, agent), f"retirement of {agent}", seconds=seconds)
    return found["payload"]["reason"]


def stays(probe, what, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        assert probe(), what
        time.sleep(0.2)


def allow(f, entry="claude"):
    assert f.ok("config", "set", "delegation.allow", entry)["changed"]


def run_lifecycle(f):
    code = "usage-invalid-value"
    refused(add(f, "Desk", "--temporary"), code)
    refused(add(f, "Desk", "--external", "--idle-ttl", "60"), code)
    refused(add(f, "Desk", "--external", "--temporary", "--idle-ttl", "0"), code)
    refused(add(f, "Desk", "--external", "--temporary", "--idle-ttl", str(31 * 86400)), code)
    first = added(f, "Desk", "--external", "--temporary", "--can-create", key="desk")
    again = added(f, "Desk", "--external", "--temporary", "--can-create", key="desk")
    desk = first["agent"]["id"]
    assert again["agent"]["id"] == desk and first["agent"]["idle_ttl_seconds"] == 86400, (first, again)
    listed = row(f, desk)
    assert listed["idle_ttl_seconds"] == 86400 and not listed.get("retired"), listed
    assert listed.get("creator_session_id") is None, listed
    refused(f.call("--project", f.project, "config", "set", "agent.Desk.external", "false"), code)
    print("ok - one call creates one temporary external agent with its grant", flush=True)

    allow(f)
    seat = Seat(f, "Desk")
    denied = seat.tool("stateengine_agent_create", name="Nested", external=True, temporary=True,
                       idempotency_key="nested")
    assert denied["isError"] and "owner-required" in json.dumps(denied), denied
    denied = seat.tool("stateengine_delegate_cancel", agent=desk, idempotency_key="self-cancel")
    assert denied["isError"] and row(f, desk), denied
    helper, pid = seat.helper(f, "l1")
    listed = row(f, helper, "--include-temp")
    assert listed["creator_session_id"] == seat.session, (listed, seat.session)
    made = [event for event in history(f, "principal.registered")
            if event["payload"]["principal"]["id"] == helper]
    assert [event["payload"]["creator_session_id"] for event in made] == [seat.session], made
    note = seat.tool("stateengine_msg_send", to=f.agent, body="from the seat", idempotency_key="note")
    assert not note.get("isError"), note
    sent = [event for event in history(f, "message.sent")
            if event["payload"]["body"]["text"] == "from the seat"]
    assert [event["payload"]["creator_session_id"] for event in sent] == [seat.session], sent
    print("ok - the helper and the message name the seat's session", flush=True)

    other = "ses_01000000-0000-7000-8000-000000000001"
    error = refused(cancel(f, helper, "--expected-creator-session", other), "state-conflict")
    assert seat.session in json.dumps(error), error
    refused(cancel(f, desk, "--expected-creator-session", seat.session), "state-conflict")
    assert running(pid) and row(f, desk), "a refused cancel stopped something"
    ended = cancel(f, helper, "--expected-creator-session", seat.session)
    assert ended.returncode == 0 and not running(pid), ended.stdout.decode()
    assert why_retired(f, helper) == "cancelled"
    print("ok - a cancel pinned to another session changes nothing", flush=True)

    helper, pid = seat.helper(f, "l2")
    f.ok("--project", f.project, "external", "revoke", "Desk")
    assert not running(pid), "the revoke returned before the helper stopped"
    assert why_retired(f, helper) == "parent_ended"
    assert row(f, desk), "a revoked seat retired its agent"
    late = seat.delegate("l3")
    assert late["isError"] and not (f.repo / "child-l3-ready.json").exists(), late
    seat.close()
    print("ok - an Owner revoke stops the helpers before it returns", flush=True)

    seat = Seat(f, "Desk")
    helper, pid = seat.helper(f, "l4")
    closed = cancel(f, desk)
    assert closed.returncode == 0, closed.stdout.decode()
    assert json.loads(closed.stdout)["stopped_lifecycle"], closed.stdout.decode()
    assert not running(pid) and why_retired(f, helper) == "parent_ended"
    assert why_retired(f, desk) == "cancelled"
    assert retirement(f, desk)["payload"]["final_session"] == seat.session, retirement(f, desk)
    assert row(f, desk) is None and row(f, desk, "--include-temp")["retired"]
    seat.close()
    refused(add(f, "Desk", "--external"), "agent-name-conflict")
    print("ok - cancelling the agent ends its seat and helpers and retires it", flush=True)


class Gate:
    """Counts provider starts and can park one of them until it is opened."""

    def __init__(self, f):
        self.root = f.root
        provider, real = f.root / "provider", f.root / "provider-real"
        provider.rename(real)
        provider.write_text(f"""#!/bin/sh
cd "{f.root}" && echo "$1" >> starts
if [ -e park ] && [ "$(wc -l < starts)" -ge "$(cat park)" ]; then
  touch parked
  while [ -e park ]; do sleep 0.05; done
fi
cd "$OLDPWD" && exec "{real}" "$@"
""")
        provider.chmod(0o700)

    def park(self, starts):
        """Park the provider start that comes after `starts` - 1 more of them."""
        log = self.root / "starts"
        already = len(log.read_text().splitlines()) if log.exists() else 0
        (self.root / "park").write_text(str(already + starts))

    def wait(self):
        until(lambda: (self.root / "parked").exists(), "a parked provider start", seconds=30)

    def open(self):
        (self.root / "park").unlink()
        (self.root / "parked").unlink()


def helpers_made(f):
    return [event["payload"]["principal"]["id"] for event in history(f, "principal.registered")
            if event["payload"]["name"].startswith("tmp-")]


def revoke_seat(f):
    f.ok("--project", f.project, "external", "revoke", "Desk")


def lose_seat_during_delegate(f, gate, tag, starts, made, end=revoke_seat, why="state-conflict"):
    """`end` the seat while its delegation waits for provider start `starts`."""
    seat, before = Seat(f, "Desk"), len(helpers_made(f))
    gate.park(starts)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        delegation = pool.submit(seat.delegate, tag)
        gate.wait()
        created = helpers_made(f)[before:]
        # Ending the seat waits for a helper that is starting, so let it start
        # only once the seat has ended.
        ending = pool.submit(end, f)
        until(lambda: seat.session not in json.dumps(f.ok("external", "list")), "the seat to end")
        gate.open()
        reply = delegation.result(timeout=60)
        ending.result(timeout=60)
    seat.close()
    assert len(created) == made, (tag, "the judge parked the wrong provider start", created)
    assert reply["isError"] and why in json.dumps(reply), reply
    assert "cleanup of temporary agent" not in json.dumps(reply), reply
    assert not (f.repo / f"child-{tag}-ready.json").exists(), "the helper started without its seat"
    assert helpers_made(f)[before:] == created, "a helper was created after the seat ended"
    return created


def run_race(f):
    added(f, "Desk", "--external", "--can-create")
    allow(f)
    gate = Gate(f)
    lose_seat_during_delegate(f, gate, "c1", starts=1, made=0)
    print("ok - a seat that ended before its helper was created creates none", flush=True)
    helper, = lose_seat_during_delegate(f, gate, "c2", starts=2, made=1)
    assert why_retired(f, helper) in ("cancelled", "parent_ended")
    print("ok - a helper created just before its seat ended is never started", flush=True)


def run_unstarted(f):
    """Its caller loses all authority, not only its seat, before a helper starts."""
    desk = added(f, "Desk", "--external", "--temporary", "--can-create")["agent"]["id"]
    allow(f)
    gate = Gate(f)

    def grant(value):
        f.ok("--project", f.project, "config", "set", "agent.Desk.can-create", value)

    def lose_grant_and_seat(f):
        grant("false")
        revoke_seat(f)

    def close(f):
        closed = cancel(f, desk)
        assert closed.returncode == 0, closed.stdout.decode()

    # The refusal comes after the cleanup, so the helper is retired by now.
    helper, = lose_seat_during_delegate(f, gate, "u1", starts=2, made=1, end=lose_grant_and_seat,
                                        why="can-create grant")
    assert retirement(f, helper), "the helper of a revoked creator was left until its lifetime ended"
    assert why_retired(f, helper) == "cancelled" and row(f, desk)
    print("ok - a helper whose creator lost its grant and seat is retired, not left behind", flush=True)
    grant("true")
    helper, = lose_seat_during_delegate(f, gate, "u2", starts=2, made=1, end=close)
    assert retirement(f, helper), "the helper of a cancelled creator was left until its lifetime ended"
    assert why_retired(f, helper) == "cancelled" and why_retired(f, desk) == "cancelled"
    print("ok - a helper whose creator was cancelled before it started is retired too", flush=True)


ACP_STUB = '''#!/usr/bin/env python3
import json, sys
for raw in sys.stdin:
    message = json.loads(raw)
    result = {"initialize": {"protocolVersion": 1, "agentCapabilities": {"loadSession": False},
                             "agentInfo": {"name": "stub", "version": "0.1.0"}},
              "session/new": {"sessionId": "stub-1"},
              "session/prompt": {"stopReason": "end_turn"}}.get(message.get("method"), {})
    if message.get("id") is not None:
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
'''


def run_harness(f):
    stub = f.root / "acp-stub"
    stub.write_text(ACP_STUB)
    stub.chmod(0o700)
    for name in ("one-acp", "two-acp"):
        f.ok("harness", "add", name, "--command", str(stub))
    added(f, "Desk", "--external", "--can-create")
    allow(f, "one-acp:default")
    seat = Seat(f, "Desk")

    def ask(tool, **arguments):
        return seat.tool(tool, idempotency_key=str(uuid.uuid4()), **arguments)

    def denied(reply):
        assert reply["isError"] and "delegation.allow" in json.dumps(reply), reply

    def done(reply):
        assert not reply.get("isError"), reply
        return reply["structuredContent"]

    work = {"task": "stub work", "profile": "default"}
    denied(ask("stateengine_delegate", harness="two-acp", **work))
    done(ask("stateengine_delegate", harness="one-acp", **work))
    denied(ask("stateengine_agent_create", name="Two", harness="two-acp", profile="default"))
    made = done(ask("stateengine_agent_create", name="One", harness="one-acp", profile="default"))
    made = made["agent"]["id"]
    print("ok - an entry for one harness starts and creates only that harness", flush=True)

    allow(f, "two-acp:default")
    denied(ask("stateengine_agent_launch", target_agent_id=made))
    allow(f, "acp:default")
    done(ask("stateengine_agent_launch", target_agent_id=made))
    done(ask("stateengine_delegate", harness="two-acp", **work))
    print("ok - launch follows the current list, and acp still allows every harness", flush=True)
    seat.close()


def run_reconnect(f):
    desk = added(f, "Desk", "--external", "--can-create")["agent"]["id"]
    allow(f)
    grace = int(f.env["SE_EXTERNAL_PARENT_GRACE_MS"]) / 1000
    seat = Seat(f, "Desk")
    helper, pid = seat.helper(f, "r1")
    seat.drop()
    dropped = time.monotonic()
    seat = Seat(f, "Desk")
    assert time.monotonic() - dropped < grace, "the judge reconnected too late to prove anything"
    stays(lambda: running(pid), "a reconnected seat lost its helper", 2 * grace)
    print("ok - a seat that reconnects within the grace keeps its helper", flush=True)

    seat.drop()
    dropped = time.monotonic()
    until(lambda: not running(pid), "the helper to stop after the grace")
    assert time.monotonic() - dropped >= grace * 0.9, "the helper stopped before the grace ended"
    assert why_retired(f, helper) == "parent_ended"
    assert row(f, desk) and retirement(f, desk) is None, "a permanent agent was retired"
    print("ok - a seat that stays away loses its helper once the grace ends", flush=True)


def run_idle(f):
    never = added(f, "Never", "--external", "--temporary", "--idle-ttl", "2")["agent"]["id"]
    desk = added(f, "Desk", "--external", "--temporary", "--idle-ttl", "3", "--can-create")["agent"]["id"]
    allow(f)
    seat = Seat(f, "Desk")
    helper, pid = seat.helper(f, "i1")
    assert why_retired(f, never, seconds=20) == "expired"
    print("ok - an agent nobody ever joined is retired once idle", flush=True)
    stays(lambda: row(f, desk) and running(pid), "a live seat expired", 6)
    seat.drop()
    dropped = time.monotonic()
    assert why_retired(f, desk, seconds=30) == "expired"
    assert time.monotonic() - dropped >= 2.5, "the idle time did not start at the seat's end"
    assert not running(pid) and why_retired(f, helper) == "parent_ended"
    assert row(f, desk) is None and row(f, desk, "--include-temp")["retired"]
    assert [event for event in history(f, "principal.registered")
            if event["payload"]["principal"]["id"] == desk], "retirement lost the agent's history"
    print("ok - a live seat never expires; after it the agent and its helpers go", flush=True)


def run_restart(f):
    desk = added(f, "Desk", "--external", "--temporary", "--idle-ttl", "8", "--can-create")["agent"]["id"]
    allow(f)
    seat = Seat(f, "Desk")
    helper, pid = seat.helper(f, "h1")
    seat.drop()
    crash_host(f)
    assert running(pid), "the helper died with the host, so the restart proves nothing"
    f.ok("up")
    restarted = time.monotonic()
    until(lambda: not running(pid), "the helper of a seat the old host lost")
    assert why_retired(f, helper) == "parent_ended"
    assert row(f, desk), "the agent was retired before its idle time passed"
    assert why_retired(f, desk, seconds=40) == "expired"
    assert time.monotonic() - restarted >= 7, "idle time was not counted from a recorded end"
    print("ok - a new host stops the lost seat's helpers and then retires the agent", flush=True)


def run_reclaim(f):
    desk = added(f, "Desk", "--external")["agent"]["id"]

    def view():
        return row(f, desk)["external_seat"]

    seat = Seat(f, "Desk")
    crash_host(f)
    f.ok("up")
    # Nothing has been sent over the bridge since the crash.
    def rebound():
        current = view()
        if current["state"] == "active" and current["session_id"] != seat.session:
            return current["session_id"]

    current = until(rebound, "automatic claim after host loss", seconds=20)
    assert seat.whoami() == current
    revoke_seat(f)
    assert view()["revocation_reason"] == "taken_back"
    status = f.ok("--project", f.project, "status")
    [stopped] = [agent for agent in status["agents"]["items"] if agent["id"] == desk]
    assert stopped["external_seat"]["revocation_reason"] == "taken_back"
    f.ok("down")
    f.ok("up")
    stays(lambda: view().get("revocation_reason") == "taken_back", "a revoked seat returned", 2)
    assert not f.ok("external", "list")["pending_claims"]
    refused = seat.request("tools/call", {"name": "stateengine_whoami", "arguments": {}})
    assert refused["error"]["code"] == -32001 and "Owner approval" in refused["error"]["message"], refused
    assert view()["revocation_reason"] == "taken_back"
    seat.close()
    until(lambda: not f.ok("external", "list")["pending_claims"], "revoked bridge EOF")

    manual = Bridge(f, "Desk", "--require-approval")
    until(lambda: f.ok("external", "list")["pending_claims"], "initial manual claim")
    f.ok("--project", f.project, "external", "approve", "Desk")
    approved = manual.request("tools/call", {"name": "stateengine_whoami", "arguments": {}})
    assert approved["result"]["structuredContent"]["session"]["id"] == view()["session_id"]
    crash_host(f)
    f.ok("up")
    until(lambda: f.ok("external", "list")["pending_claims"], "replacement manual claim")
    assert view()["revocation_reason"] == "host_replaced"
    manual.close()

    until(lambda: not f.ok("external", "list")["pending_claims"], "pending bridge EOF")
    abrupt = Seat(f, "Desk")
    abrupt.drop()
    until(lambda: view().get("revocation_reason") == "bridge_ended", "abrupt bridge close")


def watch_ends(seat):
    # The approved bridge has one blocking witness alongside its stdio thread.
    # A reconnect loop would leave that witness thread alive for minutes.
    tasks = Path(f"/proc/{seat.process.pid}/task")
    until(lambda: len(list(tasks.iterdir())) == 1, "the closed witness to retire", seconds=5)
    assert seat.process.poll() is None


def run_restart_call(f):
    desk = added(f, "Desk", "--external")["agent"]["id"]
    seat = Seat(f, "Desk")
    try:
        crash_host(f)
        # A call during rediscovery may fail or reach the replacement host.
        # It must not make this Owner bridge permanently wait for approval.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            request = pool.submit(seat.request, "tools/call",
                                  {"name": "stateengine_whoami", "arguments": {}})
            time.sleep(0.2)
            f.ok("up")
            reply = request.result(timeout=30)
            assert "error" in reply or "result" in reply, reply
        until(lambda: row(f, desk)["external_seat"]["state"] == "active",
              "recovery after a mid-restart call", seconds=20)
        current = seat.whoami()
        assert current and current != seat.session
        revoke_seat(f)
        watch_ends(seat)
        denied = seat.tool("stateengine_whoami", project=f.project, agent_id=desk)
        assert denied["isError"], denied
        [claim] = f.ok("external", "list")["pending_claims"]
        assert claim["agent_id"] == desk
        assert "external approve " + claim["claim_id"] in json.dumps(denied), denied
        assert row(f, desk)["external_seat"]["revocation_reason"] == "taken_back"
        f.ok("external", "approve", claim["claim_id"])
        assert seat.whoami() not in (None, current)
    finally:
        seat.close()


def run_double_restart(f):
    desk = added(f, "Desk", "--external")["agent"]["id"]
    library = f.root / "claim-wait.so"
    marker = f.root / "pause-approval"
    waiting = f.root / "approving"
    subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("claim_wait.c")),
                    "-o", str(library)], check=True, timeout=30)
    # Only this bridge pauses. Its real Owner approval still goes through IPC.
    f.env.update(LD_PRELOAD=str(library), CLAIM_PAUSE=str(marker), CLAIM_WAITING=str(waiting))
    try:
        seat = Seat(f, "Desk")
    finally:
        for name in ("LD_PRELOAD", "CLAIM_PAUSE", "CLAIM_WAITING"):
            del f.env[name]
    try:
        f.ok("down")
        marker.touch()
        f.ok("up")
        until(waiting.exists, "the second host's pending approval", seconds=20)
        [claim] = f.ok("external", "list")["pending_claims"]
        assert claim["agent_id"] == desk
        crash_host(f)
        marker.unlink()
        f.ok("up")
        until(lambda: row(f, desk)["external_seat"]["state"] == "active",
              "reclaim on a third host without a tool call", seconds=30)
        assert seat.whoami() not in (None, seat.session)
    finally:
        marker.unlink(missing_ok=True)
        seat.close()


def run_expiry(f, timer=False):
    desk = added(f, "Desk", "--external")["agent"]["id"]
    f.ok("down")
    # A wall-clock jump exercises reconciliation. A monotonic jump fires
    # the parked witness's own timer without expiring the registry by time.
    library = f.root / "lease-clock.so"
    marker = f.root / "advance-clock"
    subprocess.run(["cc", "-shared", "-fPIC", str(Path(__file__).with_name("lease_clock.c")),
                    "-o", str(library)], check=True, timeout=30)
    environment = {**f.env, "LD_PRELOAD": str(library), "LEASE_CLOCK_MARKER": str(marker)}
    if timer:
        environment["LEASE_CLOCK_TIMER"] = "1"
    command = [str(f.se), "--home", str(f.home), "up", "--foreground", "--json"]
    with (f.root / "host.log").open("wb") as log:
        host = subprocess.Popen(command, env=environment,
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    try:
        until(lambda: (f.home / "endpoint.json").exists(), "foreground host", seconds=30)
        seat = Seat(f, "Desk")
        try:
            marker.touch()
            if timer:
                f.ok("external", "list")  # Wake the reactor with a wall-clock-valid lease.
            else:
                until(lambda: row(f, desk)["external_seat"].get("revocation_reason") == "lease_expired",
                      "the host to reconcile its expired lease", seconds=20)
            watch_ends(seat)
            ended = row(f, desk)["external_seat"]
            assert ended["state"] == "expired" and ended["revocation_reason"] == "lease_expired", ended
            assert not f.ok("external", "list")["pending_claims"]
        finally:
            # Never wind a running reactor's monotonic clock backwards.
            if not timer:
                marker.unlink(missing_ok=True)
            seat.close()
    finally:
        if timer:
            # The synthetic monotonic jump does not advance kernel wait
            # deadlines. Prove durability across a crash, then drain a host
            # using the real clock. The unreaped child pins this exact PID.
            assert host.poll() is None
            actual = Path(f"/proc/{host.pid}/cmdline").read_bytes().split(b"\0")[:-1]
            assert actual == [os.fsencode(word) for word in command]
            host.kill()
            assert host.wait(timeout=30) == -signal.SIGKILL
            marker.unlink(missing_ok=True)
        else:
            f.close()
            assert host.wait(timeout=30) == 0
    if timer:
        f.ok("up")
        try:
            recovered = row(f, desk)["external_seat"]
            assert recovered["session_id"] == seat.session
            assert recovered["revocation_reason"] == "lease_expired", recovered
        finally:
            f.close()


def run_mail(f):
    added(f, "Desk", "--external")
    seat = Seat(f, "Desk")
    began = time.monotonic()
    empty = seat.tool("stateengine_msg_wait", timeout_seconds=1)
    assert not empty.get("isError"), empty
    assert empty["structuredContent"]["timed_out"] and time.monotonic() - began >= 0.9, empty
    sender = threading.Timer(1.5, lambda: f.mail("send", "Desk", "wake up"))
    sender.start()
    began = time.monotonic()
    woken = seat.tool("stateengine_msg_wait", timeout_seconds=20,
                      after=empty["structuredContent"]["cursor"])
    waited = time.monotonic() - began
    sender.join()
    assert not woken.get("isError") and woken["structuredContent"]["status"] == "messages", woken
    assert 1 <= waited < 15, waited
    read = seat.tool("stateengine_msg_read", msg_id=woken["structuredContent"]["ids"][0])
    assert read["structuredContent"]["message"]["body"]["text"] == "wake up", read
    stale = seat.tool("stateengine_msg_wait", timeout_seconds=1, after="evcur_v1_forged")
    assert stale["isError"] and "cursor" in json.dumps(stale), stale
    seat.close()
    print("ok - a stdio seat waits for mail, wakes on it and reads it", flush=True)


CASES = {
    "lifecycle": (run_lifecycle, None),
    "race": (run_race, None),
    "unstarted": (run_unstarted, None),
    "harness": (run_harness, None),
    "reconnect": (run_reconnect, "4000"),
    "idle": (run_idle, "60000"),
    "restart": (run_restart, "2000"),
    "mail": (run_mail, None),
    "reclaim": (run_reclaim, None),
    "expiry": (run_expiry, None),
    "timer": (run_expiry, None),
    "restart-call": (run_restart_call, None),
    "double-restart": (run_double_restart, None),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--se", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", choices=CASES, required=True)
    args = parser.parse_args()
    run, grace = CASES[args.case]
    f = Judge(args.se, args.output, provider_helper=PROVIDER)
    if grace:
        f.env["SE_EXTERNAL_PARENT_GRACE_MS"] = grace
    f.ok("down")
    f.ok("up")
    if run is run_expiry:
        # The clock fixture owns its foreground host and waits for its exit.
        return run_expiry(f, timer=args.case == "timer")
    try:
        run(f)
    finally:
        f.close()


if __name__ == "__main__":
    main()
