"""An owner releases an ACP agent whose stop cannot be proved, mid-prompt.

The protocol agent answers part of its prompt, then keeps its output open. One
exact owned group's signal is refused by a process-local interposer, so the
ordinary stop is honestly unproved and only `stop --release` can end it.
Run: python3 acp_release.py --se RELEASE_SE --output NEW_OWNED_DIRECTORY
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time

sys.dont_write_bytecode = True
from directory_owner import DirectoryOwner
from judge_records import wait_json
from mail_cli import Fixture
from recovery_capture import gone, native, wait

PARTIAL = "partial answer before release"
AGENT = '''import json,os,signal,sys
signal.signal(signal.SIGTERM,signal.SIG_IGN)
def say(value): print(json.dumps({"jsonrpc":"2.0",**value}),flush=True)
for line in sys.stdin:
    call=json.loads(line); method=call.get("method")
    if method=="initialize":
        say({"id":call["id"],"result":{"protocolVersion":1,
            "agentCapabilities":{"loadSession":True,"mcpCapabilities":{"http":True}}}})
    elif method=="session/new":
        say({"id":call["id"],"result":{"sessionId":"conversation","modes":{"currentModeId":"safe",
            "availableModes":[{"id":"safe","name":"Safe"}]}}})
    elif method=="session/prompt":
        say({"method":"session/update","params":{"sessionId":"conversation","update":{
            "sessionUpdate":"agent_message_chunk","content":{"type":"text","text":PARTIAL}}}})
        with open("agent-ready.tmp","w") as out: json.dump({"pid":os.getpid()},out)
        os.replace("agent-ready.tmp","agent-ready.json")
while True: signal.pause()
'''.replace("PARTIAL", repr(PARTIAL))


def owner_call(f, *args):
    """Run se on the owner's own controlling terminal, as a release requires."""
    master, slave = pty.openpty()

    def terminal():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    process = subprocess.Popen([str(f.se), "--json", "--home", str(f.home), *args], cwd=f.repo,
                               env=f.env, stdin=slave, stdout=slave, stderr=slave,
                               preexec_fn=terminal)
    os.close(slave)
    output = bytearray()
    until = time.monotonic() + 90
    try:
        while time.monotonic() < until:
            if select.select([master], [], [], .1)[0]:
                try:
                    block = os.read(master, 65536)
                except OSError:
                    break
                if not block:
                    break
                output.extend(block)
            elif process.poll() is not None:
                break
        return process.wait(timeout=5), output.decode()
    finally:
        os.close(master)


def configure(f):
    agent = f.root / "agent.py"
    agent.write_text(AGENT)
    config = f.home / "config.toml"
    config.write_text(config.read_text() + "\n[harnesses.double]\ndriver = \"acp-stdio\"\n"
                      f"command = {json.dumps(sys.executable)}\n"
                      f"arguments = [{json.dumps(str(agent))}]\n"
                      "[harnesses.double.permissions.default]\n"
                      "[harnesses.double.permissions.full]\n")
    return agent


def check(f, agent, arm, hit, pins):
    scope = ("--project", f.project)
    added = f.ok(*scope, "agent", "add", "Far", "--harness", "double")
    f.agent = added["agent"]["id"]
    f.ok(*scope, "launch", f.agent, "--detach", "--task", "Release judge")
    pid = wait_json(f.repo / "agent-ready.json")["pid"]
    pin = native(pid)
    assert pin and str(agent) in pin["command"], pin
    pins.append(pin)
    arm.write_text(str(os.getpgid(pid)))
    first = f.call(*scope, "stop", f.agent)
    assert hit.exists(), "the native refusal did not fire"
    assert first.returncode and not gone(pin), first.stdout.decode()
    assert "unproved" in first.stdout.decode(), first.stdout.decode()
    for attempt in ["release", "repeated release"]:
        code, output = owner_call(f, *scope, "stop", f.agent, "--release")
        # Exit 2: the release is recorded while the exit stays unproved.
        assert code == 2 and '"result":"ownership-released"' in output, (attempt, code, output)
    assert not gone(pin), "a release never signals"
    history = f.ok(*scope, "history", "--agent", f.agent, "--all", "--limit", "100")
    kept = [item["payload"] for item in history["items"]
            if item["payload"].get("metadata", {}).get("kind") == "acp-interrupted-prefix"]
    saved = json.dumps(kept)
    assert len(kept) == 1 and PARTIAL in saved, kept
    assert "owner released this session" in saved and "may still be running" in saved, kept
    # The agent is still alive, so nothing durable may say it ended.
    everything = json.dumps(history) + json.dumps(f.ok(*scope, "status"))
    for claim in ["provider exited", "native exit", "witnessed scope"]:
        assert claim not in everything, (claim, everything)


def rescue(f, arm, pins):
    arm.unlink(missing_ok=True)
    for pin in pins:
        # Only this fixture's own recorded birth, whose command names its script.
        current = native(pin["pid"])
        if current and not gone(pin) and current["command"] == pin["command"]:
            os.kill(pin["pid"], signal.SIGKILL)
    wait(lambda: all(gone(pin) for pin in pins), "the fixture agent survived its rescue")
    if (f.home / "endpoint.json").exists():
        down = f.call("down")
        wait(lambda: not (f.home / "endpoint.json").exists(), down.stdout.decode(), 40)


def run(args):
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False)
    library = args.output / "stop-refusal.so"
    subprocess.run(["cc", "-std=c11", "-shared", "-fPIC",
                    str(Path(__file__).with_name("stop_retry_fault.c")), "-ldl", "-o", str(library)],
                   check=True, capture_output=True, timeout=30)
    f = Fixture(args.se, args.output / "fixture", log_directory="calls")
    runtime = tempfile.mkdtemp(prefix="se-acprel-", dir="/tmp")
    print("fixture root (retained on failed or interrupted closure):", runtime, flush=True)
    owner = DirectoryOwner(runtime)
    agent = configure(f)
    arm, hit, pins = f.root / "deny-signal", f.root / "signal-refused", []
    f.env.update(XDG_RUNTIME_DIR=runtime, TMPDIR=runtime, SE_STOP_REVIEW_ARM=str(arm),
                 SE_STOP_REVIEW_HIT=str(hit), SE_PROVIDER_STOP_GRACE_MS="500")
    with (f.root / "host.log").open("wb") as log:
        # A detached start would drop the interposer from its environment.
        host = subprocess.Popen([str(f.se), "--home", str(f.home), "up", "--foreground"],
                                env={**f.env, "LD_PRELOAD": str(library)},
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    try:
        wait(lambda: (f.home / "endpoint.json").exists(), "the fixture host did not answer", 30)
        check(f, agent, arm, hit, pins)
    finally:
        rescue(f, arm, pins)
        host.wait(timeout=40)
    owner.remove()
    print("ok - an unproved ACP stop releases once and repeats", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--se", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args())
