"""Claude protocol double for chief_external.py. Once ready, from inside its own
managed agent tree it (1) lists its tools over the real `se mcp` stdio bridge
after activation and (2) tries to open external seat claims, which the host
must refuse before resolving any project or seat.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
import urllib.request
from judge_records import write_json
from mail_provider import main

SE, HOME = sys.argv[1], sys.argv[2]


def rpc(frame, cwd=None):
    reply = subprocess.run([SE, "--home", HOME, "mcp"], input=json.dumps(frame).encode() + b"\n",
                           cwd=cwd, capture_output=True, timeout=30)
    return json.loads(reply.stdout)


INITIALIZE = {"jsonrpc": "2.0", "id": 3, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "judge", "version": "1"}}}


def http(frame):
    """The launch's own loopback HTTP MCP server and bearer."""
    arguments = sys.argv[3:]
    config = json.loads(Path(arguments[arguments.index("--mcp-config") + 1]).read_text())
    server = config["mcpServers"]["stateengine"]
    call = urllib.request.Request(server["url"], data=json.dumps(frame).encode(),
                                  headers={**server["headers"], "Content-Type": "application/json"})
    with urllib.request.urlopen(call, timeout=15) as response:
        return json.load(response)


def active_tools():
    """tools/list once the session answers as itself. Before activation the
    bridge lists from configuration, which proves nothing about the host."""
    end = time.monotonic() + 30
    whoami = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
              "params": {"name": "stateengine_whoami", "arguments": {}}}
    while True:
        reply = rpc(whoami)
        if not reply.get("result", {"isError": True})["isError"] or time.monotonic() >= end:
            break
        time.sleep(0.2)
    listing = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
    # The seat's bound scope decides, not the folder its stdio bridge runs in:
    # initialize again from the registered repository the judge names.
    repository = (Path(HOME) / "judge-repository").read_text()
    return {"whoami": reply, "tools": rpc(listing), "initialize": rpc(INITIALIZE),
            "repository_tools": rpc(listing, cwd=repository),
            "repository_initialize": rpc(INITIALIZE, cwd=repository),
            "http_tools": http(listing), "http_initialize": http(INITIALIZE)}


def claim(seat):
    """A bridge started inside this agent tree, with no session or provider
    marker in its environment, so only native ancestry can identify it."""
    environment = {k: v for k, v in os.environ.items()
                   if not k.startswith(("SE_", "CLAUDE", "CODEX_"))}
    frames = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "judge", "version": "1"}}},
              {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    started = time.monotonic()
    try:
        bridge = subprocess.run([SE, "--home", HOME, "mcp", "--stdio", "--as", seat],
                                input="".join(json.dumps(f) + "\n" for f in frames).encode(),
                                env=environment, capture_output=True, timeout=20)
        outcome = {"exit": bridge.returncode, "stdout": bridge.stdout.decode(errors="replace"),
                   "stderr": bridge.stderr.decode(errors="replace")}
    except subprocess.TimeoutExpired as expired:
        # A pending claim waits for Owner approval: the refusal never came.
        outcome = {"exit": None, "stderr": (expired.stderr or b"").decode(errors="replace")}
    outcome["seconds"] = round(time.monotonic() - started, 2)
    return outcome


def on_ready():
    cwd = Path.cwd()
    write_json(cwd / "provider-tools.json", active_tools())
    write_json(cwd / "provider-claims.json", {seat: claim(seat) for seat in ["Ext", "chief"]})


if __name__ == "__main__":
    try:
        main(on_ready)
    except Exception:
        with (Path.cwd() / "provider-error.txt").open("w") as log:
            traceback.print_exc(file=log)
        raise
