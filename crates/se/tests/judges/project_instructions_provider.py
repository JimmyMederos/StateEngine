"""Claude protocol double for project_instructions.py. Once ready it records
MCP `initialize` over the real `se mcp` stdio bridge and the launch's own
loopback HTTP server.
"""
import json
from pathlib import Path
import sys
import traceback
from chief_provider import INITIALIZE, http, rpc
from judge_records import write_json
from mail_provider import main


def on_ready():
    write_json(Path.cwd() / "provider-initialize.json",
               {"stdio": rpc(INITIALIZE), "http": http(INITIALIZE)})


if __name__ == "__main__":
    try:
        main(on_ready)
    except Exception:
        with (Path.cwd() / "provider-error.txt").open("w") as log:
            traceback.print_exc(file=log)
        raise
