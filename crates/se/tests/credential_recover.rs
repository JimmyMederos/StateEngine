//! `se credential recover` through the real binary: a deleted machine
//! credential is replaced without losing saved work, and every other state of
//! the home, its host or its caller refuses before anything is written.
#[path = "../../test-support/directory.rs"]
mod directory;
#[path = "../../test-support/executable.rs"]
mod executable;
#[path = "support/foreground_host.rs"]
mod foreground_host;
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use executable::ExecutableCommand;
use foreground_host::ForegroundHost;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
const RECOVER: [&str; 2] = ["credential", "recover"];

struct Fixture {
    root: directory::PrivateDirectory,
    state: PathBuf,
    repo: PathBuf,
    image: PathBuf,
}
impl Fixture {
    /// A private root holding a repository, a private copy of `se` and no home.
    fn empty() -> Check<Self> {
        se_proc::initialize_file_creation_owner()?;
        let root = directory::private_case_directory()?;
        let (state, repo) = (root.join("state"), root.join("repo"));
        fs::create_dir(&repo)?;
        fs::create_dir(root.join("tmp"))?;
        drop(se_proc::NativeStateFiles::create(&root.join("runtime"))?);
        // A Windows host refuses a multi-link image, and build outputs can be
        // hard links.
        let image = root.join(format!("se{}", std::env::consts::EXE_SUFFIX));
        fs::copy(env!("CARGO_BIN_EXE_se"), &image)?;
        Ok(Self {
            root,
            state,
            repo,
            image,
        })
    }

    /// An initialized, stopped home with one saved agent and its saved note.
    fn initialized() -> Check<Self> {
        let f = Self::empty()?;
        f.ok(&[
            "init",
            "--name",
            "Recovery",
            "--agent",
            "Keeper",
            "--provider",
            "codex",
            "--no-provider-mcp",
        ])?;
        f.ok(&[
            "working-state",
            "set",
            "note kept across recovery",
            "--expect",
            "absent",
            "--agent",
            "Keeper",
        ])?;
        // Parallel fixtures must not share the port that init saved.
        let config = f.state.join("config.toml");
        let mut table: toml::Table = toml::from_str(&fs::read_to_string(&config)?)?;
        if let Some(runtime) = table.get_mut("runtime").and_then(toml::Value::as_table_mut) {
            runtime.remove("listen_port");
        }
        fs::write(config, toml::to_string_pretty(&table)?)?;
        assert!(!f.state.join("endpoint.json").try_exists()?);
        Ok(f)
    }

    fn command_at(&self, home: &Path, json: bool) -> Command {
        let mut command = Command::new(&self.image);
        command.arg("--home").arg(home).current_dir(&self.repo);
        if json {
            command.arg("--json");
        }
        for (name, _) in std::env::vars_os() {
            let upper = name.to_string_lossy().to_ascii_uppercase();
            if ["SE_", "CODEX_", "CLAUDE"]
                .iter()
                .any(|prefix| upper.starts_with(prefix))
            {
                command.env_remove(&name);
            }
        }
        #[cfg(unix)]
        command.env("XDG_RUNTIME_DIR", self.root.join("runtime"));
        for name in ["TMPDIR", "TEMP", "TMP"] {
            command.env(name, self.root.join("tmp"));
        }
        provider_home::isolate(&mut command, &self.root);
        command
    }

    fn command(&self) -> Command {
        self.command_at(&self.state, true)
    }

    fn ok(&self, args: &[&str]) -> Check<Value> {
        let output = self.command().args(args).output_executable()?;
        assert!(output.status.success(), "{args:?}: {}", printed(&output));
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    fn start(&self) -> Check<ForegroundHost> {
        ForegroundHost::start(self.command(), &self.state)
    }

    /// The exact host this test started answers for the saved project.
    fn serves(&self, host: &ForegroundHost) -> Check {
        let status = self.ok(&["status"])?;
        assert_eq!(status["project"]["value"]["name"], "Recovery", "{status}");
        assert_eq!(
            status["runtime"]["process"]["pid"],
            host.ready()["process"]["pid"]
        );
        Ok(())
    }

    fn stop(&self, host: &ForegroundHost) -> Check {
        assert_eq!(self.ok(&["down"])?["complete"], true);
        host.wait()
    }

    fn credential(&self) -> PathBuf {
        self.state.join("credential")
    }

    fn names(&self) -> Check<BTreeSet<OsString>> {
        Ok(fs::read_dir(&self.state)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()?)
    }

    fn has_staging(&self) -> Check<bool> {
        Ok(self
            .names()?
            .iter()
            .any(|name| name.to_string_lossy().starts_with(".se-stage-")))
    }

    /// The saved identity and note, without the clocks an answer carries.
    fn saved_work(&self) -> Check<(Value, Value)> {
        let list = self.ok(&["agent", "list"])?;
        let agents = list["items"].as_array().ok_or("agent list has no items")?;
        assert_eq!(agents.len(), 1, "{list}");
        assert_eq!(agents[0]["name"], "Keeper");
        let note = self.ok(&["working-state", "get", "Keeper"])?;
        assert!(
            note.to_string().contains("note kept across recovery"),
            "{note}"
        );
        Ok((agents[0]["id"].clone(), note["value"].clone()))
    }

    fn finish(self) -> Check {
        self.root.finish(Ok(()))
    }
}

fn printed(output: &Output) -> String {
    format!(
        "{}: stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A refusal made before any credential was published.
fn refusal(output: &Output, code: &str) -> Check<Value> {
    assert!(!output.status.success(), "{}", printed(output));
    let value: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("{error}: {}", printed(output)))?;
    assert_eq!(value["code"], code, "{value}");
    assert_eq!(value["committed"], "no", "{value}");
    Ok(value)
}

/// Neither the secret, a digest of it nor a prefix of either is printed.
fn assert_no_secret(output: &Output, secret: &[u8]) {
    let bytes = [output.stdout.as_slice(), &output.stderr].concat();
    let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
    let digest: [u8; 32] = Sha256::digest(secret).into();
    for hidden in [secret, digest.as_slice()] {
        assert!(!bytes.windows(8).any(|window| window == &hidden[..8]));
        assert!(!text.contains(&se_types::hex_lower(&hidden[..8])));
        let decimal = hidden[..8].iter().map(u8::to_string).collect::<Vec<_>>();
        assert!(!text.contains(&decimal.join(",")));
    }
}

fn recovered(f: &Fixture, outcome: &str) -> Check<Vec<u8>> {
    let output = f.command().args(RECOVER).output_executable()?;
    assert!(output.status.success(), "{}", printed(&output));
    let value: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(value["schema"], "se.credential-recover/v1");
    assert_eq!(value["outcome"], outcome, "{value}");
    assert_eq!(value["recovered"], outcome == "recovered", "{value}");
    assert_eq!(value["home"], f.state.display().to_string());
    assert!(value["next"].as_str().is_some_and(|v| v.contains(" up`")));
    let keys: BTreeSet<_> = value
        .as_object()
        .ok_or("recovery output is not an object")?
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from(["schema", "home", "outcome", "recovered", "detail", "next"])
    );
    let secret = fs::read(f.credential())?;
    assert_eq!(secret.len(), 32);
    assert_no_secret(&output, &secret);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(f.credential())?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(!f.has_staging()?, "recovery left a staging file");
    Ok(secret)
}

/// Protects: a home that lost only its credential starts again with the same
/// project, agent and note; a present credential is never rotated, whether the
/// home is stopped or its host is running.
#[test]
fn a_recovered_home_starts_with_its_saved_work_and_keeps_its_new_credential() -> Check {
    let f = Fixture::initialized()?;
    // A completed host run leaves the runtime record that recovery must check.
    let host = f.start()?;
    f.stop(&host)?;
    let saved = f.saved_work()?;
    let original = fs::read(f.credential())?;
    fs::remove_file(f.credential())?;

    for start in [&["up"][..], &["up", "--foreground"]] {
        let output = f.command().args(start).output_executable()?;
        let refused = refusal(&output, "source-unreadable")?;
        assert!(
            refused["remedy"]["text"]
                .as_str()
                .is_some_and(|text| text.contains("se credential recover")),
            "a start without the credential must name its recovery: {refused}"
        );
        // A host left running here could not be stopped without the
        // credential, and recovery would refuse for as long as it ran.
        assert!(!f.state.join("endpoint.json").try_exists()?);
        assert!(!f.credential().try_exists()?, "a start made a credential");
    }

    let created = recovered(&f, "recovered")?;
    assert_ne!(created, original);
    let host = f.start()?;
    f.serves(&host)?;
    assert_eq!(f.saved_work()?, saved);

    let live = f.command().args(RECOVER).output_executable()?;
    let live = refusal(&live, "state-conflict")?;
    assert!(
        live["remedy"]["text"]
            .as_str()
            .is_some_and(|v| v.contains(" down`")),
        "{live}"
    );
    assert_eq!(fs::read(f.credential())?, created);
    f.serves(&host)?;
    f.stop(&host)?;

    assert_eq!(recovered(&f, "already_present")?, created);
    let human = f
        .command_at(&f.state, false)
        .args(RECOVER)
        .output_executable()?;
    assert!(human.status.success(), "{}", printed(&human));
    assert!(String::from_utf8_lossy(&human.stdout).contains("nothing was changed"));
    assert_no_secret(&human, &created);
    assert_eq!(fs::read(f.credential())?, created);
    f.finish()
}

/// Protects: a crashed host leaves its record and endpoint behind, and its
/// proved exit is enough to recover.
#[test]
fn a_crashed_hosts_home_recovers() -> Check {
    let f = Fixture::initialized()?;
    let host = f.start()?;
    host.kill()?;
    fs::remove_file(f.credential())?;
    recovered(&f, "recovered")?;
    let host = f.start()?;
    f.saved_work()?;
    f.stop(&host)?;
    f.finish()
}

/// Protects: another process holding the home's lock refuses at once, whether
/// it is a host (exclusive) or a direct writer (shared).
#[test]
fn a_held_runtime_lock_refuses_without_creating_a_credential() -> Check {
    let f = Fixture::initialized()?;
    fs::remove_file(f.credential())?;
    for exclusive in [true, false] {
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(f.state.join("runtime.lock"))?;
        if exclusive {
            lock.try_lock()?;
        } else {
            lock.try_lock_shared()?;
        }
        let since = Instant::now();
        let output = f.command().args(RECOVER).output_executable()?;
        refusal(&output, "state-conflict")?;
        assert!(since.elapsed() < Duration::from_secs(10));
        assert!(!f.credential().try_exists()?);
        drop(lock);
    }
    recovered(&f, "recovered")?;
    f.finish()
}

/// Protects: a free lock alone is not proof. While the recorded host process
/// still runs, recovery refuses promptly instead of waiting for it.
#[cfg(unix)]
#[test]
fn a_recorded_host_that_still_runs_refuses_even_when_the_lock_is_free() -> Check {
    let f = Fixture::initialized()?;
    let host = f.start()?;
    let (lock, held) = (f.state.join("runtime.lock"), f.root.join("held.lock"));
    fs::rename(&lock, &held)?;
    fs::copy(&held, &lock)?;
    let before = fs::read(f.credential())?;
    let since = Instant::now();
    let output = f.command().args(RECOVER).output_executable()?;
    let value = refusal(&output, "state-conflict")?;
    assert!(
        value["message"]
            .as_str()
            .is_some_and(|v| v.contains("not been seen to exit")),
        "{value}"
    );
    assert!(since.elapsed() < Duration::from_secs(10));
    assert_eq!(fs::read(f.credential())?, before);
    fs::rename(&held, &lock)?;
    f.stop(&host)?;
    f.finish()
}

/// Protects: only a witnessed absence is recovered. Whatever else is at the
/// credential's name is refused and left exactly as it was.
#[test]
fn an_unusable_credential_entry_refuses_and_is_preserved() -> Check {
    let f = Fixture::initialized()?;
    let path = f.credential();
    for size in [0_usize, 10, 31, 33] {
        // Rewriting in place keeps the file's own protection.
        fs::write(&path, vec![b'x'; size])?;
        let output = f.command().args(RECOVER).output_executable()?;
        refusal(&output, "source-unreadable")?;
        assert_eq!(fs::read(&path)?, vec![b'x'; size]);
        assert!(!f.has_staging()?, "a refusal left a staging file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let secret = [7_u8; 32];
        fs::write(&path, secret)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let output = f.command().args(RECOVER).output_executable()?;
        refusal(&output, "source-unreadable")?;
        assert_no_secret(&output, &secret);
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o644);

        let target = f.root.join("elsewhere");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&path, &target)?;
        for destination in [target.as_path(), &f.root.join("missing")] {
            std::os::unix::fs::symlink(destination, &path)?;
            let output = f.command().args(RECOVER).output_executable()?;
            refusal(&output, "source-unreadable")?;
            assert_eq!(fs::read_link(&path)?, destination);
            fs::remove_file(&path)?;
        }
        assert_eq!(fs::read(&target)?, secret);
        assert!(!f.root.join("missing").try_exists()?);
    }
    #[cfg(windows)]
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    let output = f.command().args(RECOVER).output_executable()?;
    refusal(&output, "source-unreadable")?;
    assert!(path.is_dir() && fs::read_dir(&path)?.next().is_none());
    f.finish()
}

/// Protects: recovery needs the initialized home it is recovering. It never
/// initializes one, and never invents a missing database or lock.
#[test]
fn an_uninitialized_or_incomplete_home_refuses_and_gains_no_files() -> Check {
    let f = Fixture::empty()?;
    let output = f.command().args(RECOVER).output_executable()?;
    refusal(&output, "setup-required")?;
    assert!(!f.state.try_exists()?, "recovery created a home");

    drop(se_proc::NativeStateFiles::create(&f.state)?);
    let output = f.command().args(RECOVER).output_executable()?;
    refusal(&output, "setup-required")?;
    assert!(f.names()?.is_empty(), "recovery wrote into an empty home");
    f.finish()?;

    for missing in ["runtime.lock", "state.db"] {
        let f = Fixture::initialized()?;
        fs::remove_file(f.credential())?;
        fs::remove_file(f.state.join(missing))?;
        let output = f.command().args(RECOVER).output_executable()?;
        assert!(!output.status.success(), "{}", printed(&output));
        let value: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(value["committed"], "no", "{value}");
        for name in [missing, "credential"] {
            assert!(!f.state.join(name).try_exists()?, "recovery made {name}");
        }
        f.finish()?;
    }
    Ok(())
}

/// Protects: no read-only, seat or session caller recovers a credential.
#[test]
fn read_only_seat_and_session_callers_refuse() -> Check {
    let f = Fixture::initialized()?;
    fs::remove_file(f.credential())?;
    for flags in [&["--read-only"][..], &["--as", "Keeper"]] {
        let output = f.command().args(RECOVER).args(flags).output_executable()?;
        assert!(!output.status.success(), "{}", printed(&output));
        let value: Value = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("{flags:?}: {error}: {}", printed(&output)))?;
        assert_eq!(value["committed"], "no", "{flags:?}: {value}");
        assert!(!f.credential().try_exists()?, "{flags:?}");
    }
    for session in ["ses_not-a-handle", ""] {
        let output = f
            .command()
            .env("SE_SESSION", session)
            .args(RECOVER)
            .output_executable()?;
        refusal(&output, "owner-required")?;
        assert!(!f.credential().try_exists()?);
    }
    f.finish()
}

/// Protects: a managed agent that drops its session marker is still inside its
/// recorded process tree, so it refuses as an agent before the host is even
/// considered. The owner's own call at that moment meets the host instead.
#[cfg(target_os = "linux")]
#[test]
fn a_managed_agent_without_its_session_marker_refuses() -> Check {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::initialized()?;
    let (script, result) = (f.root.join("agent.py"), f.root.join("probe.json"));
    let body = r#"#!/usr/bin/env python3
import json, os, subprocess, sys
SE, HOME, RESULT = (json.loads(v) for v in (@SE@, @HOME@, @RESULT@))
def reply(mid, result):
    print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}), flush=True)
for line in sys.stdin:
    message = json.loads(line)
    mid, method = message.get("id"), message.get("method", "")
    if method == "initialize":
        reply(mid, {"protocolVersion": 1, "agentCapabilities": {}})
    elif method == "session/new":
        reply(mid, {"sessionId": "probe-1"})
    elif method == "session/prompt":
        env = {k: v for k, v in os.environ.items() if not k.startswith("SE_")}
        run = subprocess.run([SE, "--home", HOME, "--json", "credential", "recover"], env=env, capture_output=True, text=True)
        with open(RESULT + ".part", "w") as out:
            json.dump({"code": run.returncode, "stdout": run.stdout, "marked": "SE_SESSION" in os.environ}, out)
        os.rename(RESULT + ".part", RESULT)
        reply(mid, {"stopReason": "end_turn"})
    elif mid is not None:
        reply(mid, {})
"#;
    let quoted = |path: &Path| -> Check<String> {
        Ok(serde_json::to_string(&serde_json::to_string(path)?)?)
    };
    fs::write(
        &script,
        body.replace("@SE@", &quoted(&f.image)?)
            .replace("@HOME@", &quoted(&f.state)?)
            .replace("@RESULT@", &quoted(&result)?),
    )?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    let program = script.display().to_string();
    f.ok(&["harness", "add", "probe", "--command", &program])?;
    f.ok(&["agent", "add", "Prober", "--harness", "probe"])?;
    let host = f.start()?;
    let before = fs::read(f.credential())?;
    f.ok(&["launch", "Prober", "--detach", "--task", "probe"])?;
    let until = Instant::now() + Duration::from_secs(30);
    while !result.try_exists()? {
        assert!(Instant::now() < until, "the agent never ran its probe");
        std::thread::sleep(Duration::from_millis(20));
    }
    let probe: Value = serde_json::from_slice(&fs::read(&result)?)?;
    assert_eq!(probe["marked"], true, "the agent had no marker to drop");
    let refused: Value = serde_json::from_str(probe["stdout"].as_str().ok_or("probe stdout")?)?;
    assert_ne!(probe["code"], 0);
    assert_eq!(refused["code"], "owner-required", "{refused}");
    assert_eq!(refused["committed"], "no", "{refused}");
    let owner = f.command().args(RECOVER).output_executable()?;
    refusal(&owner, "state-conflict")?;
    assert_eq!(fs::read(f.credential())?, before);
    f.ok(&["stop", "Prober"])?;
    f.stop(&host)?;
    f.finish()
}
