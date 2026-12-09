"""Private per-project instructions judge through the real `se` CLI, a real
host and a native Claude protocol double, in an isolated owner home. It proves
that a configured `[projects.<name>].instructions_file` that cannot be read
refuses the launch before any provider starts; that a readable one reaches a
launched seat's stdio and HTTP MCP `initialize` and an external seat's bridge;
and that the Chief of Staff's coordination home never receives it.
Run: python3 project_instructions.py --se SE --output NEW_OWNED_DIRECTORY
"""
import argparse
import json
from pathlib import Path
import uuid
from chief_external import Bridge, instructions
from judge_records import wait_json
from mail_cli import Fixture

RULES = "Run the full gate before review.\nNever push to main."
SECTION = "## Project operator instructions\n\n" + RULES


def configure(f, file):
    """Key the project by its registered name, outside the repository."""
    config = f.home / "config.toml"
    text = config.read_text().split("\n[projects.", 1)[0]
    config.write_text(text + f'\n[projects."Mail Judge"]\ninstructions_file = {json.dumps(str(file))}\n')


def restart(f):
    if (f.home / "endpoint.json").exists():
        f.ok("down")
    f.ok("up")


def refused_launch(f, file, cause):
    configure(f, file)
    restart(f)
    result = f.call("--project", f.project, "--key", str(uuid.uuid4()), "launch", f.agent,
                    "--detach", "--task", "Instructions judge")
    output = (result.stdout + result.stderr).decode(errors="replace")
    assert result.returncode != 0, output
    assert str(file) in output and cause in output, output
    assert not (f.repo / "provider-argv.txt").exists(), "a provider started before the refusal"


def assert_section(reply, how, present):
    text = instructions(reply)
    assert "You are running inside StateEngine" in text, (how, text)
    assert text.endswith(SECTION) == present, (how, present, text)
    assert text.count("## Project operator instructions") == int(present), (how, text)


def run(f):
    private = f.root / "private"
    private.mkdir()
    file = private / "instructions.md"
    refused_launch(f, file, "does not exist")
    file.write_bytes(b"x" * (64 * 1024 + 1))
    refused_launch(f, file, "larger than")
    print("ok 1 - a missing or oversized instructions file refuses launch before any provider", flush=True)
    file.write_text("\n" + RULES + "\n")
    restart(f)
    f.launch()
    replies = wait_json(f.repo / "provider-initialize.json", seconds=60)
    for how in ("stdio", "http"):
        assert_section(replies[how], f"launched {how}", True)
    print("ok 2 - a launched seat's stdio and HTTP initialize carry the section once", flush=True)
    f.ok("--project", f.project, "agent", "add", "Ext", "--external", "--provider", "claude",
         "--model", "claude-sonnet-5-5")
    pending = Bridge(f, "Ext", "--require-approval")
    assert_section(pending.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                  "clientInfo": {"name": "judge", "version": "1"}}),
                   "unapproved external seat", False)
    pending.close()
    bridge = Bridge(f, "Ext")
    assert_section(bridge.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                 "clientInfo": {"name": "judge", "version": "1"}}),
                   "external seat", True)
    bridge.close()
    print("ok 3 - an external seat receives instructions only after approval", flush=True)
    f.ok("--key", str(uuid.uuid4()), "chief", "init", "--provider", "claude")
    launched = f.ok("chief", "launch", "--detach", "--task", "Chief judge")
    assert launched["state"] == "running", launched
    coordination = f.home / "coordination"
    replies = wait_json(coordination / "provider-initialize.json", seconds=60)
    for how in ("stdio", "http"):
        assert_section(replies[how], f"Chief of Staff {how}", False)
    print("ok 4 - the Chief of Staff's stdio and HTTP initialize carry none", flush=True)
    f.ok("chief", "stop")
    f.close()
    print("ok 5 - witnessed shutdown leaves no owned provider", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--se", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    f = Fixture(args.se, args.output, Path(__file__).with_name("project_instructions_provider.py"))
    print("1..5", flush=True)
    try:
        run(f)
    finally:
        if (f.home / "endpoint.json").exists():
            f.call("down")


if __name__ == "__main__":
    main()
