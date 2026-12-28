"""Independent public-CLI crash recovery, slow-live-provider and refused-reconnect controls on Linux."""
import argparse
import json
import os
from pathlib import Path
import signal
import shutil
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
        return {"pid": pid, "birth": stat[19], "state": stat[0], "ppid": int(stat[1]),
                "argv": argv, "image": str((proc / "exe").resolve())}
    except (FileNotFoundError, ProcessLookupError):
        return None


def live(identity):
    row = observe(identity["pid"])
    return bool(row and row["birth"] == identity["birth"] and row["state"] != "Z")


def owned_rows(root):
    rows = []
    marker = str(root).encode()
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit() or int(proc.name) == os.getpid():
            continue
        try:
            argv = (proc / "cmdline").read_bytes()
            environ = (proc / "environ").read_bytes()
            if marker not in argv and marker not in environ:
                continue
            row = observe(int(proc.name))
            if row and row["argv"]:
                rows.append(row)
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return rows


REASONS = {
    "refused": "provider_refused",
    "slow": "provider_silent",
    "reviewer": "reviewer_not_person",
    "gone": "provider_gone",
    "ownership": "ownership_unproved",
    "unexpected": "unknown",
}


class Judge:
    def __init__(self, args):
        self.args = args
        self.root = args.output.resolve()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=False)
        for name in ("owner", "repo", "runtime", "tmp", "codex"):
            (self.root / name).mkdir(mode=0o700)
        self.home = self.root / "state"
        self.env = {k:v for k,v in os.environ.items()
                    if not k.startswith(("SE_", "STATEENGINE_", "CODEX_", "CLAUDE", "OPENAI"))}
        isolate(self.env, self.root, self.root / "owner", codex=self.root / "codex")
        self.env.update(XDG_RUNTIME_DIR=str(self.root / "runtime"),
                        TMPDIR=str(self.root / "tmp"))
        # Shorten the real provider-control windows at spawn; the engine
        # still runs the same recovery and stop paths against the injected
        # thresholds, and the production defaults are unchanged.
        self.env["SE_PROVIDER_STOP_GRACE_MS"] = "500"
        if self.args.scenario == "slow":
            self.env["SE_PROVIDER_RESTORE_DEADLINE_MS"] = "1000"
        self.calls = 0
        self.stopped = []
        self.identities = []
        self.displaced = None
        source = self.root / "provider.rs"
        helper_source = Path(__file__).with_name("codex_recovery_provider.py").resolve(strict=True)
        # Keep the helper for the whole native lifecycle, independently of the
        # caller's checkout or temporary driver extraction directory.
        helper = self.root / "provider.py"
        shutil.copyfile(helper_source, helper)
        source.write_text('fn main(){let a:Vec<String>=std::env::args().collect();'
                          'if a.iter().any(|v|v=="--version"){println!("codex-cli 0.152.0");return;}'
                          'let root=std::path::Path::new(HELPER).parent().unwrap();'
                          'let log=std::fs::File::create(root.join("provider-stderr.txt")).unwrap();'
                          'let s=std::process::Command::new(PYTHON).arg(HELPER).args(&a[1..])'
                          '.stderr(log).status().unwrap();'
                          'std::fs::write(root.join("provider-exit.txt"),format!("{s}\n")).unwrap();'
                          'std::process::exit(s.code().unwrap_or(1));}'
                          .replace("PYTHON",json.dumps(os.sys.executable)).replace("HELPER",json.dumps(str(helper))))
        args.codex = self.root / "provider"
        compiled = subprocess.run(["rustc", "--edition=2024", str(source), "-o", str(args.codex)],
                                  capture_output=True, timeout=40)
        if compiled.returncode:
            raise AssertionError(compiled.stderr.decode())
        self.result = {"scenario": args.scenario, "se": str(args.se.resolve()),
                       "provider": str(args.codex.resolve()), "root": str(self.root)}

    def call(self, *args, timeout=100):
        self.calls += 1
        home = [] if args[:1] == ("schema",) else ["--home", str(self.home)]
        r = run_provider_command(subprocess.run, [str(self.args.se.resolve()), *home, "--json", *args],
                           environment=self.env, fixture=self.root, cwd=self.root / "repo", stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout)
        prefix = self.root / f"call-{self.calls:02}"
        prefix.with_suffix(".stdout").write_bytes(r.stdout)
        prefix.with_suffix(".stderr").write_bytes(r.stderr)
        prefix.with_suffix(".json").write_text(json.dumps({"args":args,"exit_code":r.returncode}) + "\n")
        print(json.dumps({"call": self.calls, "args": args, "exit_code": r.returncode}), flush=True)
        return r

    def ok(self, *args):
        r = self.call(*args)
        if r.returncode:
            raise AssertionError((args, r.returncode, r.stdout.decode(), r.stderr.decode()))
        return json.loads(r.stdout)

    def signal(self, identity, sig):
        current = observe(identity["pid"])
        if not current or current["birth"] != identity["birth"] or current["argv"] != identity["argv"]:
            raise AssertionError("exact owned process changed before signal")
        # Both the full current command and private-home membership were read before dispatch.
        if not any(v["pid"] == identity["pid"] for v in owned_rows(self.root)):
            raise AssertionError("process no longer belongs to this private fixture")
        self.result.setdefault("signals", []).append({"identity": current, "signal": int(sig)})
        os.kill(identity["pid"], sig)

    def verify_recovery(self, launched):
        project = ("--project", self.project)
        status = self.ok(*project, "status")
        listed = self.ok(*project, "agent", "list")["items"][0]
        shown = self.ok(*project, "agent", "show", self.agent)["agent"]["value"]
        expected = REASONS[self.args.scenario]
        actions = ["stop", "forced_launch"]
        for row in (status["agents"]["items"][0], listed, shown):
            assert row["session"]["session_id"] == launched["session_id"], row
            assert row["session"]["state"] == "recovery-pending", row
            assert row["resume"]["mode"] == "reconcile" and row["resume"]["reason"], row
            for view in (row["session"], row["resume"]):
                assert view["recovery_reason"] == expected, view
                assert view["allowed_next_actions"] == actions, view
        pending, = [item for item in status["pending"]
                    if item.get("session_id") == launched["session_id"]]
        assert pending["recovery_reason"] == expected and pending["detail"], pending
        assert pending["allowed_next_actions"] == actions, pending

    def restore_record(self):
        if self.displaced:
            original, held = self.displaced
            assert not original.exists()
            held.rename(original)
            self.displaced = None

    def run(self):
        # Record supported public flags before using them.
        for args in (("--help",), ("init", "--help"), ("launch", "--help"), ("up", "--help")):
            r = self.call(*args)
            if r.returncode:
                raise AssertionError("public command help unavailable")
        initialized = self.ok("--key", str(uuid.uuid4()), "init", "--repo", str(self.root / "repo"),
                              "--name", "Recovery Judge", "--agent", "Worker", "--provider", "codex",
                              "--model", "gpt-5.3-codex")
        self.project, self.agent = initialized["project"]["id"], initialized["agent"]["id"]
        config = self.home / "config.toml"
        text = config.read_text()
        text = text.replace(f'listen_port = {initialized["profile"]["native_server_port"]}', "", 1)
        text = text.replace("[providers.codex]", "[providers.codex]\ncommand = " + json.dumps(str(self.args.codex.resolve())), 1)
        config.write_text(text)
        launched = self.ok("--project", self.project, "launch", self.agent, "--detach", "--force")
        self.result["initial_launch"] = launched
        if launched["state"] != "running":
            raise AssertionError("initial provider did not reach running")
        current = self.ok("--project", self.project, "agent", "show", self.agent)["agent"]["value"]
        for view in (current["session"], current["resume"]):
            assert "recovery_reason" not in view and "allowed_next_actions" not in view, view
        if self.args.scenario == "crash":
            for op in ("agent.list", "agent.show", "project.status"):
                schema = self.ok("schema", op)["ops"][0]["output"]
                encoded = json.dumps(schema)
                for token in (*REASONS.values(), "recovery_reason", "allowed_next_actions",
                              "stop", "forced_launch"):
                    assert json.dumps(token) in encoded, (op, token)
        rows = owned_rows(self.root)
        runtimes = [r for r in rows if "--stateengine-private-runtime-bootstrap" in r["argv"]]
        providers = [r for r in rows if r["image"] == str(self.args.codex.resolve())]
        if len(runtimes) != 1 or len(providers) != 1:
            raise AssertionError(("fixture identities ambiguous", rows))
        runtime, provider = runtimes[0], providers[0]
        agent_process = observe(launched["process"]["pid"])
        if not agent_process or not any(row["pid"] == agent_process["pid"] for row in rows):
            raise AssertionError("native agent identity absent")
        shared = agent_process["pid"] != provider["pid"]
        if shared and "--stateengine-private-codex-forward" not in agent_process["argv"]:
            raise AssertionError("the distinct agent process is not the provider forwarder")
        ready = wait_json(self.root / "repo/provider-ready.json")
        helper_pid = ready["helper_pid"]
        helper = observe(helper_pid)
        if not helper or not any(row["pid"] == helper_pid for row in rows):
            raise AssertionError("native provider helper identity absent")
        self.identities += [runtime, provider, helper]
        if shared:
            self.identities.append(agent_process)
        self.result["before_crash"] = rows
        self.signal(runtime, signal.SIGKILL)
        end = time.monotonic() + 5
        while live(runtime) and time.monotonic() < end:
            time.sleep(0.05)
        if live(runtime) or not all(live(row) for row in (provider, agent_process)):
            raise AssertionError("the agent and its provider did not survive the runtime exit")
        if self.args.scenario in ("reviewer", "unexpected"):
            (self.root / "codex" / f"{self.args.scenario}-reconnect").touch()
        if self.args.scenario in ("gone", "ownership"):
            # Withhold a single original record until the host has committed
            # its observation. Cleanup puts back the same inode.
            name = "codex-runtime.json" if self.args.scenario == "gone" else "codex-endpoint.json"
            record, = self.home.rglob(name)
            held = self.root / "held-record"
            record.rename(held)
            self.displaced = record, held
        if self.args.scenario == "refused":
            # The original provider stays live and answers, but refuses to reopen.
            (self.root / "codex" / "refuse-reconnect").write_text("")
        if self.args.scenario == "slow":
            # Stall the one agent's transport when it has its own forwarding
            # process. A private provider continues to own its original pair.
            for process in (agent_process,) if shared else (helper, provider):
                self.signal(process, signal.SIGSTOP)
                self.stopped.append(process)
        self.result["after_crash"] = owned_rows(self.root)
        started = time.monotonic()
        up = self.call("up")
        self.result["up_exit"] = up.returncode
        self.result["up_seconds"] = time.monotonic() - started
        if up.returncode:
            raise AssertionError(("se up failed", up.stdout.decode(), up.stderr.decode()))
        # Recovery supervision is asynchronous after endpoint readiness.
        # The slow control waits for the engine's committed conclusion under
        # a failure ceiling; the crash control keeps waiting on its reconnect
        # event.
        slow = self.args.scenario == "slow"
        end = time.monotonic() + (30 if slow else 55)
        self.result["slow_conclusion"] = None
        while time.monotonic() < end:
            if not all(live(row) for row in (provider, agent_process)):
                break
            if slow:
                session = (self.ok("--project", self.project, "status")
                           ["agents"]["items"][0]["session"])
                # A status read can outlast the ceiling on a loaded box;
                # recheck it before acting on the read.
                if time.monotonic() >= end:
                    break
                if (session["state"] == "recovery-pending"
                        and session["process_state"]["value"] == "stop-unproved"):
                    self.result["slow_conclusion"] = {
                        "state": session["state"],
                        "process_state": session["process_state"]["value"],
                        "liveness": session["liveness"]["value"],
                        "waited_seconds": round(time.monotonic() - started, 2),
                    }
                    break
            elif self.args.scenario == "refused":
                if (self.root / "repo/provider-refused.json").exists():
                    session = (self.ok("--project", self.project, "status")
                               ["agents"]["items"][0]["session"])
                    if session["state"] == "recovery-pending":
                        self.result["refused_conclusion"] = {
                            "state": session["state"],
                            "process_state": session["process_state"]["value"],
                            "liveness": session["liveness"]["value"],
                        }
                        break
            elif self.args.scenario in REASONS:
                session = self.ok("--project", self.project, "status")["agents"]["items"][0]["session"]
                if session["state"] == "recovery-pending":
                    break
            elif (self.root / "repo/provider-reconnect.json").exists():
                break
            time.sleep(0.25)
        self.result["original_provider_alive_after_recovery"] = live(provider)
        self.result["after_recovery"] = owned_rows(self.root)
        self.restore_record()
        if self.args.scenario in REASONS:
            self.verify_recovery(launched)
        if self.args.scenario == "reviewer":
            # A second host sees an already unproved stop. Its custody read
            # must preserve the original reason without another provider echo.
            original = self.ok("--project", self.project, "agent", "show", self.agent)["agent"]["value"]
            original_detail = original["resume"]["reason"]
            (self.root / "codex" / "reviewer-reconnect").unlink()
            restarted, = [r for r in owned_rows(self.root)
                          if "--stateengine-private-runtime-bootstrap" in r["argv"]]
            self.signal(restarted, signal.SIGKILL)
            end = time.monotonic() + 5
            while live(restarted) and time.monotonic() < end:
                time.sleep(0.05)
            assert not live(restarted)
            self.ok("up")
            self.verify_recovery(launched)
            restarted_row = self.ok("--project", self.project, "agent", "show", self.agent)["agent"]["value"]
            assert restarted_row["resume"]["reason"] == original_detail
        if self.args.scenario == "slow":
            if not all(live(row) for row in (provider, agent_process)):
                raise AssertionError("recovery ended a slow but still-live agent or provider")
            if self.result["slow_conclusion"] is None:
                raise AssertionError(
                    "the engine did not commit the provider-recovery conclusion "
                    "while the slow provider stayed live")
            for process in self.stopped:
                self.signal(process, signal.SIGCONT)
            self.stopped = []
            self.result["passed"] = True
        elif self.args.scenario == "refused":
            if not all(live(row) for row in (provider, helper, agent_process)):
                raise AssertionError("a refused reconnect stopped the original provider")
            if self.result.get("refused_conclusion") is None:
                raise AssertionError("the engine did not conclude recovery after the provider refused")
            if (self.root / "repo/provider-reconnect.json").exists():
                raise AssertionError("the refused control reported a successful reconnect")
            self.result["provider_refused"] = json.loads(
                (self.root / "repo/provider-refused.json").read_text())
            self.force_takeover(launched, provider, helper, agent_process, shared)
        elif self.args.scenario in REASONS:
            stopped = self.ok("--project", self.project, "stop", self.agent)
            assert stopped["complete"] and not live(agent_process), stopped
            self.result["passed"] = True
        else:
            if not all(live(row) for row in (provider, helper, agent_process)):
                raise AssertionError("recovery stopped the original provider without explicit consent")
            recovered = json.loads((self.root / "repo/provider-reconnect.json").read_text())
            if (recovered["connection"] < 2 or recovered["native_pid"] != provider["pid"]
                    or recovered["helper_pid"] != helper["pid"]
                    or recovered["thread_id"] != ready["thread_id"]
                    or recovered["policy"] != ready["policy"]):
                raise AssertionError("the original provider did not echo its saved policy on reconnect")
            self.result["provider_reconnect"] = recovered
            self.force_takeover(launched, provider, helper, agent_process, shared)

    def force_takeover(self, launched, provider, helper, agent_process, shared):
        """Only the explicit force route may stop the preserved original scope."""
        refused = self.call("--project", self.project, "launch", self.agent, "--detach")
        refusal = refused.stdout + refused.stderr
        self.result["plain_launch_exit"] = refused.returncode
        if (not refused.returncode or b"launch-confirmation-required" not in refusal
                or b"--force" not in refusal or b"Worker" not in refusal
                or b"No process was stopped" not in refusal):
            raise AssertionError(("plain launch did not name the exact force route", refusal.decode()))
        if not all(live(row) for row in (provider, helper, agent_process)):
            raise AssertionError("plain launch disturbed the original provider")
        retry = self.call("--project", self.project, "--key", "crash-force",
                          "launch", self.agent, "--detach", "--force")
        self.result["relaunch_exit"] = retry.returncode
        if retry.returncode:
            raise AssertionError(("forced relaunch required a hand-run stop", retry.stdout.decode(), retry.stderr.decode()))
        relaunched = json.loads(retry.stdout)
        self.result["relaunch"] = relaunched
        if relaunched["state"] != "running" or live(agent_process):
            raise AssertionError("relaunch did not replace and retire the old agent")
        if not shared and (live(provider) or live(helper)):
            raise AssertionError("relaunch left the old private provider scope active")
        takeover = relaunched["takeover"]
        if (takeover["previous_session"] != launched["session_id"]
                or relaunched["session_id"] == launched["session_id"]
                or takeover.get("inventory_failure")
                or takeover.get("jobs_remaining") or takeover.get("jobs_unproved")):
            raise AssertionError(("forced takeover was not completely witnessed", relaunched))
        successor = observe(relaunched["process"]["pid"])
        expected_image = self.args.se if shared else self.args.codex
        if not successor or not live(successor) or successor["image"] != str(expected_image.resolve()):
            raise AssertionError("replacement native agent birth absent")
        self.identities.append(successor)
        replay = self.ok("--project", self.project, "--key", "crash-force",
                         "launch", self.agent, "--detach", "--force")
        if replay["session_id"] != relaunched["session_id"] or not live(successor):
            raise AssertionError("same-key forced replay replaced its own successor")
        self.result["force_replay"] = replay
        self.result["passed"] = True

    def cleanup(self):
        self.restore_record()
        for process in self.stopped:
            if live(process):
                self.signal(process, signal.SIGCONT)
        try:
            down = self.call("down", timeout=40)
            self.result["cleanup_down_exit"] = down.returncode
            receipt = json.loads(down.stdout) if down.returncode == 0 else {}
            if (down.returncode or not receipt.get("complete")
                    or receipt.get("witness", {}).get("state") != "witnessed"):
                raise AssertionError("public down did not witness complete shutdown")
        except Exception as error:
            self.result["cleanup_down_error"] = str(error)
            self.result["passed"] = False
        remaining = owned_rows(self.root)
        self.result["cleanup_remaining"] = remaining
        if any(live(row) for row in remaining):
            self.result["passed"] = False
        # Cleanup never broad-kills: only fixture-owned identities just read in full.
        for row in remaining:
            if live(row):
                self.signal(row, signal.SIGKILL)
        end = time.monotonic() + 5
        while any(live(row) for row in remaining) and time.monotonic() < end:
            time.sleep(.05)
        self.result["cleanup_after_signals"] = owned_rows(self.root)
        for name in ("provider-stderr.txt", "provider-error.txt", "provider-exit.txt"):
            path = self.root / name if name != "provider-error.txt" else self.root / "repo" / name
            if path.exists():
                self.result[name] = path.read_text()
        (self.root / "result.json").write_text(json.dumps(self.result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--se", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--scenario", choices=("crash", *REASONS), required=True)
    args = parser.parse_args()
    judge = Judge(args)
    try:
        judge.run()
    except Exception as error:
        judge.result["passed"] = False
        judge.result["failure"] = str(error)
        print(str(error), flush=True)
    finally:
        judge.cleanup()
    return 0 if judge.result.get("passed") else 1

if __name__ == "__main__":
    raise SystemExit(main())
