"""An ACP agent that acts out one role and logs what it saw as JSON lines.

`asks` requests a permission each turn and a form on its second, `helps`
finishes its one task, and `runs` runs the `se` commands it is given and reads
the mail it is woken for.
"""
import json
import re
import subprocess
import sys

role, log, se = sys.argv[1:4]


def send(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def record(kind, value):
    with open(f"{log}.{kind}", "a", encoding="utf-8") as lines:
        lines.write(json.dumps(value) + "\n")


def say(text):
    chunk = {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}
    send({"method": "session/update", "params": {"sessionId": role, "update": chunk}})


def run(kind, command):
    done = subprocess.run([se, *command, "--json"], capture_output=True, text=True, check=False)
    record(kind, json.loads(done.stdout or done.stderr))


FORM = {
    "mode": "form",
    "sessionId": role,
    "message": "Which branch?",
    "requestedSchema": {
        "type": "object",
        "properties": {"branch": {"type": "string"}},
        "required": ["branch"],
    },
}
PERMISSION = {
    "sessionId": role,
    "toolCall": {
        "toolCallId": "call",
        "title": "git push",
        "kind": "execute",
        "rawInput": {"command": "git push origin main"},
    },
    "options": [
        {"optionId": "yes", "name": "Yes", "kind": "allow_once"},
        {"optionId": "no", "name": "No", "kind": "reject_once"},
    ],
}

turn, prompt = 0, None
for raw in sys.stdin:
    message = json.loads(raw)
    mid, method = message.get("id"), message.get("method")
    if method == "initialize":
        send({"id": mid, "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"id": mid, "result": {"sessionId": role}})
    elif method == "session/prompt" and role == "asks":
        turn, prompt = turn + 1, mid
        if turn == 2:
            send({"id": "ask", "method": "elicitation/create", "params": FORM})
        else:
            send({"id": "ask", "method": "session/request_permission", "params": PERMISSION})
    elif method == "session/prompt":
        text = "".join(part.get("text", "") for part in message["params"]["prompt"])
        if role == "helps":
            say("All 12 tests pass \x1b[31mred")
        else:
            for line in text.splitlines():
                if line.startswith("[["):
                    for command in json.loads(line):
                        run("runs", command)
            for mail in re.findall(r"msg_[0-9a-f-]+", text):
                run("mail", ["msg", "read", mail])
            say("ok")
        send({"id": mid, "result": {"stopReason": "end_turn"}})
    elif method is None and mid == "ask":
        record("log", message.get("result"))
        send({"id": prompt, "result": {"stopReason": "end_turn"}})
    elif mid is not None:
        send({"id": mid, "result": {}})
