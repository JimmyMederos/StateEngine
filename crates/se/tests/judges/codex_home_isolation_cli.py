"""Public-CLI verification that StateEngine's managed Codex app-server is isolated
from both an external Codex app-server on CODEX_HOME and another StateEngine home."""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time
import uuid
from judge_records import wait_json
from provider_home import isolate, run_provider_command


def observe(pid):
    try:
        proc = Path(f"/proc/{pid}")
        argv = [v.decode(errors="replace") for v in (proc / "cmdline").read_bytes().split(b"\0") if v]
        stat = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
        return {"pid": pid, "birth": stat[19], "state": stat[0], "argv": argv}
    except (FileNotFoundError, ProcessLookupError):
        return None


def live(identity):
    row = observe(identity["pid"])
    return bool(row and row["birth"] == identity["birth"] and row["state"] != "Z")


def wait_exit(identity, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not live(identity):
            return
        time.sleep(0.05)
    raise AssertionError(f"process did not exit within {timeout}s: {identity}")


def wait_socket(path: Path, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_socket():
            try:
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.connect(str(path))
                return
            except OSError:
                pass
        time.sleep(0.05)
    raise AssertionError(f"socket did not accept connections within {timeout}s: {path}")


def write_auth(codex_home: Path, account_id: str, token: str):
    codex_home.mkdir(parents=True, exist_ok=True)
    payload = {
        "auth_mode": "chatgpt",
        "tokens": {"account_id": account_id, "access_token": token},
    }
    tmp = codex_home / ".auth.json.tmp"
    tmp.write_text(json.dumps(payload))
    os.chmod(tmp, 0o600)
    tmp.replace(codex_home / "auth.json")


class Judge:
    def __init__(self, args):
        self.args = args
        self.root = args.output.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        for name in ("owner", "repo_a", "repo_b", "tmp", "runtime", "codex"):
            (self.root / name).mkdir(mode=0o700, exist_ok=True)
        self.home_a = self.root / "home_a"
        self.home_b = self.root / "home_b"
        self.codex_home = self.root / "codex"
        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("SE_", "STATEENGINE_", "CODEX_", "CLAUDE", "OPENAI"))
        }
        isolate(self.env, self.root, self.root / "owner", codex=self.codex_home)
        self.env.update(
            XDG_RUNTIME_DIR=str(self.root / "runtime"),
            TMPDIR=str(self.root / "tmp"),
            SE_PROVIDER_STOP_GRACE_MS="500",
        )
        helper_source = Path(__file__).with_name("codex_recovery_provider.py").resolve(strict=True)
        self.helper = self.root / "provider.py"
        shutil.copyfile(helper_source, self.helper)
        source = self.root / "provider.rs"
        source.write_text(
            'fn main(){let a:Vec<String>=std::env::args().collect();'
            'if a.iter().any(|v|v=="--version"){println!("codex-cli 0.152.0");return;}'
            'let s=std::process::Command::new(PYTHON).arg(HELPER).args(&a[1..])'
            '.status().unwrap();'
            'std::process::exit(s.code().unwrap_or(1));}'
            .replace("PYTHON", json.dumps(os.sys.executable))
            .replace("HELPER", json.dumps(str(self.helper)))
        )
        self.provider_bin = self.root / "provider"
        compiled = subprocess.run(
            ["rustc", "--edition=2024", str(source), "-o", str(self.provider_bin)],
            capture_output=True,
            timeout=40,
        )
        if compiled.returncode:
            raise AssertionError(compiled.stderr.decode())
        self.external_proc = None

    def call(self, home: Path, repo: Path, *args, timeout=100):
        return run_provider_command(
            subprocess.run,
            [str(self.args.se.resolve()), "--home", str(home), "--json", *args],
            environment=self.env,
            fixture=self.root,
            cwd=repo,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
        )

    def ok(self, home: Path, repo: Path, *args):
        r = self.call(home, repo, *args)
        if r.returncode:
            raise AssertionError((home.name, args, r.returncode, r.stdout.decode(), r.stderr.decode()))
        return json.loads(r.stdout)

    def init_home(self, home: Path, repo: Path, name: str, setup_codex_mcp: bool):
        provider = "codex" if setup_codex_mcp else "claude"
        model = "gpt-5.3-codex" if setup_codex_mcp else "claude-sonnet-4-5"
        init_data = self.ok(
            home, repo,
            "--key", str(uuid.uuid4()), "init",
            "--repo", str(repo), "--name", name,
            "--agent", "Alpha", "--provider", provider, "--model", model,
        )
        config = home / "config.toml"
        text = config.read_text()
        text = text.replace(f'listen_port = {init_data["profile"]["native_server_port"]}', "", 1)
        text = text.replace(
            "[providers.codex]",
            "[providers.codex]\ncommand = " + json.dumps(str(self.provider_bin.resolve())),
            1,
        )
        config.write_text(text)
        proj = init_data["project"]["id"]
        if setup_codex_mcp:
            return proj, init_data["agent"]["id"]
        added = self.ok(
            home, repo,
            "--project", proj, "--key", str(uuid.uuid4()),
            "agent", "add", "CodexB", "--provider", "codex", "--model", "gpt-5.3-codex",
        )
        return proj, added["agent"]["id"]

    def run(self):
        write_auth(self.codex_home, "acct-iso-test", "synthetic-not-a-real-token")

        # 1. Start an external Codex app-server on CODEX_HOME's stock default socket
        # (simulating the Codex desktop app or a standalone app-server).
        self.external_proc = subprocess.Popen(
            [str(self.provider_bin), "app-server", "--listen", "unix://"],
            env=self.env,
            cwd=self.codex_home,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        default_sock = self.codex_home / "app-server-control" / "app-server-control.sock"
        wait_socket(default_sock)
        external_id = observe(self.external_proc.pid)
        assert external_id is not None and live(external_id)

        # 2. Launch agents in TWO separate StateEngine homes sharing the exact same CODEX_HOME.
        proj_a, agent_a = self.init_home(self.home_a, self.root / "repo_a", "IsoA", True)
        proj_b, agent_b = self.init_home(self.home_b, self.root / "repo_b", "IsoB", False)

        launch_a = self.ok(self.home_a, self.root / "repo_a", "--project", proj_a, "launch", agent_a, "--detach", "--force")
        launch_b = self.ok(self.home_b, self.root / "repo_b", "--project", proj_b, "launch", agent_b, "--detach", "--force")
        assert launch_a["state"] == "running" and launch_b["state"] == "running"

        ready_a = wait_json(self.codex_home / f'ready-{launch_a["session_id"]}.json', 20)
        ready_b = wait_json(self.codex_home / f'ready-{launch_b["session_id"]}.json', 20)
        server_a = observe(ready_a["native_pid"])
        server_b = observe(ready_b["native_pid"])
        assert server_a is not None and live(server_a)
        assert server_b is not None and live(server_b)

        # All three Codex app-servers must be distinct processes.
        pids = {external_id["pid"], server_a["pid"], server_b["pid"]}
        assert len(pids) == 3, (
            f"expected 3 isolated app-servers (external, home_a, home_b), got {pids}: "
            f"ext={external_id} a={server_a} b={server_b}"
        )

        # Each home's custody record must record a control_socket outside CODEX_HOME.
        for home_dir in (self.home_a, self.home_b):
            records = list((home_dir / "codex-servers").glob("*.json"))
            assert len(records) == 1, records
            rec = json.loads(records[0].read_text())
            ctrl = rec.get("control_socket")
            assert ctrl, f"missing control_socket in {rec}"
            assert not str(ctrl).startswith(str(self.codex_home)), (
                f"control_socket must be outside CODEX_HOME: {ctrl}"
            )

        # 3. Stop home_a: home_a's server retires; home_b and external stay alive.
        self.ok(self.home_a, self.root / "repo_a", "--project", proj_a, "stop", agent_a)
        wait_exit(server_a, timeout=20.0)
        assert live(server_b), "home_b's server stopped when home_a stopped"
        assert live(external_id), "external Codex app-server was affected by home_a stop"

        # 4. Relaunch in home_a, hard-kill home_a's server (leaving a stale socket),
        # then stop and relaunch again to verify stale-socket cleanup works cleanly.
        launch_a2 = self.ok(self.home_a, self.root / "repo_a", "--project", proj_a, "launch", agent_a, "--detach", "--force")
        ready_a2 = wait_json(self.codex_home / f'ready-{launch_a2["session_id"]}.json', 20)
        server_a2 = observe(ready_a2["native_pid"])
        helper_a2 = observe(ready_a2["helper_pid"])
        assert server_a2 is not None and live(server_a2)
        assert helper_a2 is not None and live(helper_a2)
        os.kill(helper_a2["pid"], signal.SIGKILL)
        os.kill(server_a2["pid"], signal.SIGKILL)
        wait_exit(helper_a2, timeout=10.0)
        wait_exit(server_a2, timeout=10.0)
        self.call(self.home_a, self.root / "repo_a", "--project", proj_a, "stop", agent_a, "--force")
        launch_a3 = self.ok(self.home_a, self.root / "repo_a", "--project", proj_a, "launch", agent_a, "--detach", "--force")
        assert launch_a3["state"] == "running"
        ready_a3 = wait_json(self.codex_home / f'ready-{launch_a3["session_id"]}.json', 20)
        server_a3 = observe(ready_a3["native_pid"])
        assert server_a3 is not None and live(server_a3)
        assert server_a3["pid"] not in (external_id["pid"], server_b["pid"])

        # 5. Retire both homes cleanly and verify external app-server is still alive.
        self.ok(self.home_a, self.root / "repo_a", "--project", proj_a, "stop", agent_a)
        wait_exit(server_a3, timeout=20.0)
        self.ok(self.home_b, self.root / "repo_b", "--project", proj_b, "stop", agent_b)
        wait_exit(server_b, timeout=20.0)
        self.ok(self.home_a, self.root / "repo_a", "down")
        self.ok(self.home_b, self.root / "repo_b", "down")
        assert live(external_id), "external Codex app-server died during StateEngine shutdown"

    def cleanup(self):
        for home_dir, repo_dir in ((self.home_a, self.root / "repo_a"), (self.home_b, self.root / "repo_b")):
            try:
                self.call(home_dir, repo_dir, "down", timeout=15)
            except Exception:
                pass
        if self.external_proc is not None and self.external_proc.poll() is None:
            self.external_proc.terminate()
            try:
                self.external_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.external_proc.kill()
                self.external_proc.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--se", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    judge = Judge(parser.parse_args())
    try:
        judge.run()
    finally:
        judge.cleanup()


if __name__ == "__main__":
    main()
