#!/usr/bin/env python3
"""Stands in for OpenSSH: the far machine is a second home of this account."""
import os
import socket
import sys
import threading

FAR_HOME = "@FAR_HOME@"


def pump(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    for end in (source, sink):
        try:
            end.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def serve(forward):
    host, port, _, far_port = forward.rsplit(":", 3)
    server = socket.create_server((host, int(port)))
    while True:
        near, _ = server.accept()
        try:
            far = socket.create_connection(("127.0.0.1", int(far_port)))
        except OSError:
            near.close()
            continue
        for ends in ((near, far), (far, near)):
            threading.Thread(target=pump, args=ends, daemon=True).start()


args, forward, at = sys.argv[1:], None, 0
while at < len(args) and args[at].startswith("-"):
    if args[at] == "-L":
        forward = args[at + 1]
    at += 2 if args[at] in ("-o", "-L") else 1
if forward:
    serve(forward)
marked = ("SE_", "STATEENGINE", "CLAUDE", "CODEX")
env = {name: value for name, value in os.environ.items() if not name.startswith(marked)}
env["HOME"] = FAR_HOME
os.chdir(FAR_HOME)
os.execvpe("/bin/sh", ["sh", "-c", " ".join(args[at + 1 :])], env)
