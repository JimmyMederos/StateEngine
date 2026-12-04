//! Protects: two Codex agents on one login keep running, with a turn in flight,
//! when their host is killed; the next host reconnects to the same processes,
//! the in-flight turns complete and each agent accepts a new turn.
//! Public CLI only, against a persistent app-server protocol double served on
//! the production local socket. This binary is also that double: started with
//! `app-server` it serves the protocol instead of judging. No provider account,
//! model or network is used. Runs on Linux, macOS and native Windows.
#[path = "../../se-proc/tests/support/detachment_venue.rs"]
mod detachment_venue;
#[path = "../../test-support/directory.rs"]
mod directory;
#[path = "support/codex_app_server_double.rs"]
mod double;
#[path = "support/exact_process.rs"]
mod exact_process;
#[path = "../../test-support/executable.rs"]
mod executable;
#[path = "support/foreground_host.rs"]
mod foreground_host;
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/host_guard.rs"]
mod host_guard;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
use executable::ExecutableCommand;
use se_proc::{MachineId, ProcessId, ProcessIdentity, ProcessRead, StartIdentity};
use serde_json::Value;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};
type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
const NAME: &str = "codex_host_kill_survival";

fn main() -> Check {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.iter().any(|arg| arg == "app-server") {
        return Ok(double::serve(&args)?);
    }
    if args.iter().any(|arg| arg == "--version") {
        println!("{}", double::VERSION);
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--list") {
        if !args.iter().any(|arg| arg == "--ignored") {
            println!("{NAME}: test");
        }
        return Ok(());
    }
    double::self_check()?;
    if detachment_venue::hosted_runner_without_breakaway() {
        // A skipped case is not a pass: name it and its reason.
        println!("NOT RUN {NAME}: {}", detachment_venue::HOSTED_REASON);
        return Ok(());
    }
    se_proc::initialize_file_creation_owner()?;
    let directory = directory::private_case_directory()?;
    let outcome = Judge::new(&directory)?.run();
    if let Err(error) = &outcome {
        eprintln!(
            "{NAME} failed; fixture kept at {}: {error}",
            directory.display()
        );
    }
    directory.finish(outcome)?;
    println!("{NAME}: 1 passed; 0 failed");
    Ok(())
}

struct Agent {
    id: String,
    session: String,
    process: ProcessIdentity,
    thread: String,
}

struct Judge {
    root: PathBuf,
    state: PathBuf,
    repo: PathBuf,
    login: PathBuf,
    se: PathBuf,
    image: PathBuf,
    machine: MachineId,
    calls: usize,
}

impl Judge {
    fn new(directory: &Path) -> Check<Self> {
        // An absolute root without the Windows verbatim prefix, which would
        // lengthen the login's socket path past its native limit.
        let root = directory.to_path_buf();
        // The login's control socket must fit the native local-socket path
        // limit; a long temporary root cannot hold it.
        let socket = root.join("c/app-server-control/app-server-control.sock");
        let limit = if cfg!(target_os = "macos") { 103 } else { 107 };
        if socket.as_os_str().len() > limit {
            return Err(format!(
                "the fixture's Codex control socket path is {} bytes, over the {limit}-byte local-socket limit: {}. Point TEMP (or TMPDIR) at a short directory, such as C:\\Temp, and rerun.",
                socket.as_os_str().len(),
                socket.display()
            )
            .into());
        }
        let (state, repo, bin) = (root.join("state"), root.join("repo"), root.join("bin"));
        for path in [&repo, &bin, &root.join("tmp"), &root.join("runtime")] {
            std::fs::create_dir_all(path)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.join("runtime"), std::fs::Permissions::from_mode(0o700))?;
        }
        // Private single-link copies: a Windows host refuses a multi-link
        // image, and build outputs can be hard links.
        let (se, image) = (
            bin.join(format!("se{}", std::env::consts::EXE_SUFFIX)),
            bin.join(format!("codex{}", std::env::consts::EXE_SUFFIX)),
        );
        std::fs::copy(env!("CARGO_BIN_EXE_se"), &se)?;
        std::fs::copy(std::env::current_exe()?, &image)?;
        Ok(Self {
            login: root.join("c"),
            se,
            image,
            machine: MachineId::new("codex-restart-judge")?,
            calls: 0,
            root,
            state,
            repo,
        })
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.se);
        command
            .arg("--home")
            .arg(&self.state)
            .arg("--json")
            .args(args)
            .current_dir(&self.repo);
        for (name, _) in std::env::vars_os() {
            let upper = name.to_string_lossy().to_ascii_uppercase();
            if [
                "SE_",
                "STATEENGINE_",
                "CODEX_",
                "CLAUDE",
                "OPENAI_",
                "ANTHROPIC_",
            ]
            .iter()
            .any(|prefix| upper.starts_with(prefix))
            {
                command.env_remove(&name);
            }
        }
        #[cfg(unix)]
        command.envs([
            ("XDG_RUNTIME_DIR", self.root.join("runtime")),
            ("XDG_CONFIG_HOME", self.root.join("u/.config")),
            ("XDG_DATA_HOME", self.root.join("u/.local/share")),
            ("XDG_STATE_HOME", self.root.join("u/.local/state")),
            ("XDG_CACHE_HOME", self.root.join("u/.cache")),
            ("TMPDIR", self.root.join("tmp")),
        ]);
        command.env("SE_PROVIDER_STOP_GRACE_MS", "500");
        #[cfg(windows)]
        command.envs([
            ("TEMP", self.root.join("tmp")),
            ("TMP", self.root.join("tmp")),
        ]);
        // Short names keep the login's socket path within its native limit.
        let home = self.root.join("u");
        provider_home::isolate_at(
            &mut command,
            &self.root,
            &home,
            &self.login,
            &home.join(".claude"),
        );
        command
    }

    fn call(&mut self, args: &[&str]) -> Check<Output> {
        self.calls += 1;
        let output = self.command(args).output_executable()?;
        let prefix = self.root.join(format!("call-{:02}", self.calls));
        std::fs::write(prefix.with_extension("args"), args.join("\n"))?;
        std::fs::write(prefix.with_extension("stdout"), &output.stdout)?;
        std::fs::write(prefix.with_extension("stderr"), &output.stderr)?;
        Ok(output)
    }

    fn ok(&mut self, args: &[&str]) -> Check<Value> {
        let output = self.call(args)?;
        if !output.status.success() {
            return Err(format!(
                "`se {}` failed ({}): {}{}",
                args.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    fn run(mut self) -> Check {
        let host = host_guard::HostGuard::arm(self.command(&["down"]), &self.state, false)?;
        let (project, ids) = self.two_agents()?;
        // The host is this judge's own child, so its crash goes through the
        // owned child handle: the exact process, never a bare PID.
        self.ok(&["down"])?;
        let owned = foreground_host::ForegroundHost::start(self.command(&[]), &self.state)?;
        let mut agents = Vec::new();
        for id in ids {
            agents.push(self.launch(&project, id)?);
        }
        let server = self.server()?;
        let first: Vec<String> = agents
            .iter()
            .map(|agent| self.turn(&agent.thread, 1))
            .collect::<Check<_>>()?;
        self.kill_host(&owned)?;
        self.require_live(&agents, &server, "after the host was killed")?;
        self.ok(&["up"])?;
        self.require_reconnected(&agents, &server)?;
        self.complete_and_continue(&project, &agents, &first)?;
        self.require_live(&agents, &server, "after recovery")?;
        self.require_original_sessions(&project, &agents)?;
        drop(host);
        let until = Instant::now() + Duration::from_secs(30);
        let fixture: Vec<&ProcessIdentity> = agents
            .iter()
            .map(|agent| &agent.process)
            .chain([&server])
            .collect();
        // Each recorded birth must be proved gone; an unreadable one fails.
        loop {
            let mut running = false;
            for process in &fixture {
                running |= self.live(process)?;
            }
            if !running {
                break;
            }
            if Instant::now() >= until {
                return Err("`se down` left a fixture agent or server running".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// One project with two saved Codex agents on one login.
    fn two_agents(&mut self) -> Check<(String, [String; 2])> {
        let repo = self.repo.to_string_lossy().into_owned();
        let initialized = self.ok(&[
            "--key",
            "restart-init",
            "init",
            "--repo",
            &repo,
            "--name",
            "Restart Judge",
            "--agent",
            "Worker",
            "--provider",
            "codex",
            "--model",
            "gpt-5.3-codex",
        ])?;
        let project = text(&initialized["project"]["id"], "project id")?;
        let worker = text(&initialized["agent"]["id"], "first agent id")?;
        self.use_double(&initialized)?;
        let added = self.ok(&[
            "--project",
            &project,
            "--key",
            "restart-add",
            "agent",
            "add",
            "Helper",
            "--provider",
            "codex",
            "--model",
            "gpt-5.3-codex",
        ])?;
        let helper = text(
            added
                .pointer("/agent/id")
                .or_else(|| added.get("id"))
                .unwrap_or(&Value::Null),
            "second agent id",
        )?;
        Ok((project, [worker, helper]))
    }

    /// The next host reached each agent's original server with its turn in flight.
    fn require_reconnected(&self, agents: &[Agent], server: &ProcessIdentity) -> Check {
        for agent in agents {
            let reconnect = self.witness(&format!("reconnect-{}", agent.thread), 60)?;
            if reconnect["pid"].as_u64() != Some(u64::from(server.pid.0))
                || reconnect["status"]["type"] != "active"
            {
                return Err(format!(
                    "agent {} did not reconnect to its original server with its turn in flight: {reconnect}",
                    agent.id
                )
                .into());
            }
        }
        Ok(())
    }

    /// Release the in-flight turns, then give each agent a new turn.
    fn complete_and_continue(
        &mut self,
        project: &str,
        agents: &[Agent],
        first: &[String],
    ) -> Check {
        for agent in agents {
            let activity = self.activity(project, &agent.id)?;
            if activity == "turn-completed" {
                return Err(format!("agent {} read as completed before release", agent.id).into());
            }
        }
        for turn in first {
            self.release(turn)?;
        }
        for (agent, turn) in agents.iter().zip(first) {
            self.witness(&format!("completed-{turn}"), 30)?;
            // The host itself, not only the double, recorded the completion.
            let until = Instant::now() + Duration::from_secs(30);
            while self.activity(project, &agent.id)? != "turn-completed" {
                if Instant::now() >= until {
                    return Err(
                        format!("agent {} never recorded its turn as completed", agent.id).into(),
                    );
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            self.ok(&[
                "--project",
                project,
                "msg",
                "send",
                &agent.id,
                "Second turn after restart.",
            ])?;
            let second = self.turn(&agent.thread, 2)?;
            self.release(&second)?;
            self.witness(&format!("completed-{second}"), 30)?;
        }
        Ok(())
    }

    /// The provider activity StateEngine reports for one agent.
    fn activity(&mut self, project: &str, agent: &str) -> Check<String> {
        let status = self.ok(&["--project", project, "status"])?;
        let row = status["agents"]["items"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == agent))
            .ok_or("an agent is missing from status")?;
        Ok(row
            .pointer("/provider_activity/value/activity")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned())
    }

    fn require_original_sessions(&mut self, project: &str, agents: &[Agent]) -> Check {
        let status = self.ok(&["--project", project, "status"])?;
        for agent in agents {
            let row = status["agents"]["items"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["id"] == agent.id.as_str()))
                .ok_or("an agent is missing from status")?;
            let session = &row["session"];
            if session["session_id"] != agent.session.as_str()
                || session["state"] != "running"
                || session["liveness"]["value"] != "live"
                || session["process"]["pid"] != u64::from(agent.process.pid.0)
                || row.pointer("/provider_activity/value/activity")
                    != Some(&Value::from("turn-completed"))
            {
                return Err(format!(
                    "agent {} is not its original live session with its turn completed: {row}",
                    agent.id
                )
                .into());
            }
        }
        Ok(())
    }

    /// Point the login's provider at this binary, serving the double.
    fn use_double(&self, initialized: &Value) -> Check {
        let config = self.state.join("config.toml");
        let mut text = std::fs::read_to_string(&config)?;
        if let Some(port) = initialized.pointer("/profile/native_server_port") {
            let line = format!("listen_port = {port}");
            if !text.contains(&line) {
                return Err(format!("the configuration does not hold `{line}`").into());
            }
            text = text.replacen(&line, "", 1);
        }
        let image = serde_json::to_string(&self.image.to_string_lossy())?;
        if !text.contains("[providers.codex]") {
            return Err("the initialized configuration has no Codex provider table".into());
        }
        text = text.replacen(
            "[providers.codex]",
            &format!("[providers.codex]\ncommand = {image}"),
            1,
        );
        Ok(std::fs::write(config, text)?)
    }

    fn launch(&mut self, project: &str, agent: String) -> Check<Agent> {
        let launched = self.ok(&[
            "--project",
            project,
            "launch",
            &agent,
            "--detach",
            "--force",
            "--task",
            "First turn, kept in flight across a host kill.",
        ])?;
        if launched["state"] != "running" {
            return Err(format!("agent {agent} did not reach running: {launched}").into());
        }
        let session = text(&launched["session_id"], "launched session")?;
        let pid = launched["process"]["pid"]
            .as_u64()
            .ok_or("launched process pid")?;
        let process = self.identity(u32::try_from(pid)?)?;
        let ready = self.witness(&format!("ready-{session}"), 30)?;
        Ok(Agent {
            thread: text(&ready["thread"], "thread id")?,
            id: agent,
            session,
            process,
        })
    }

    fn server(&self) -> Check<ProcessIdentity> {
        let pid = self.witness("server", 5)?["pid"]
            .as_u64()
            .ok_or("server pid")?;
        self.identity(u32::try_from(pid)?)
    }

    fn turn(&self, thread: &str, number: usize) -> Check<String> {
        text(
            &self.witness(&format!("turn-{thread}-{number}"), 30)?["turn"],
            "turn id",
        )
    }

    fn release(&self, turn: &str) -> Check {
        Ok(std::fs::write(
            self.login.join(format!("release-{turn}")),
            b"",
        )?)
    }

    /// Kill exactly the recorded host after reading its full identity.
    fn kill_host(&self, owned: &foreground_host::ForegroundHost) -> Check {
        // Only a reconnect after this kill may satisfy the recovery checks.
        for entry in std::fs::read_dir(self.login.join("witness"))? {
            let path = entry?.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("reconnect-"))
            {
                std::fs::remove_file(path)?;
            }
        }
        let host = self.recorded_host()?;
        if owned.ready()["process"]["pid"].as_u64() != Some(u64::from(host.pid.0)) {
            return Err("the recorded host is not this judge's owned host".into());
        }
        owned.kill()?;
        if self.live(&host)? {
            return Err("the killed host's birth is still alive".into());
        }
        Ok(())
    }

    /// The live host whose birth matches the one the endpoint recorded.
    fn recorded_host(&self) -> Check<ProcessIdentity> {
        let endpoint: Value =
            serde_json::from_slice(&std::fs::read(self.state.join("endpoint.json"))?)?;
        let epoch: se_types::HostEpoch = serde_json::from_value(endpoint["epoch"].clone())?;
        let recorded = epoch.owner.fields();
        let host = self.identity(recorded.pid.get())?;
        let same_start = match (&recorded.started, &host.start) {
            (
                se_types::StartIdentity::Windows { creation_filetime },
                StartIdentity::Windows {
                    creation_filetime: live,
                },
            ) => creation_filetime.get() == *live,
            (
                se_types::StartIdentity::Linux { start_ticks },
                StartIdentity::Linux { start_ticks: live },
            ) => start_ticks == live,
            (
                se_types::StartIdentity::Macos {
                    start_seconds,
                    start_micros,
                },
                StartIdentity::MacOs {
                    seconds,
                    microseconds,
                },
            ) => start_seconds == seconds && start_micros == microseconds,
            _ => false,
        };
        if !same_start || host.image.canonicalize()? != self.se.canonicalize()? {
            return Err(format!(
                "pid {} is not the recorded host birth of this fixture: {}",
                host.pid.0,
                host.image.display()
            )
            .into());
        }
        Ok(host)
    }

    fn require_live(&self, agents: &[Agent], server: &ProcessIdentity, when: &str) -> Check {
        for agent in agents {
            if !self.live(&agent.process)? {
                return Err(format!("agent {} process ended {when}", agent.id).into());
            }
        }
        if !self.live(server)? {
            return Err(format!("the login's shared server ended {when}").into());
        }
        Ok(())
    }

    fn identity(&self, pid: u32) -> Check<ProcessIdentity> {
        let read = se_proc::read_process(self.machine.clone(), ProcessId(pid))
            .map_err(|error| format!("process {pid} read failed: {error:?}"))?;
        match read {
            ProcessRead::Present(live) => Ok(live.identity),
            other => Err(format!("process {pid} is not readable: {other:?}").into()),
        }
    }

    /// Alive or proved gone; a failed read is an error, never either answer.
    fn live(&self, expected: &ProcessIdentity) -> Check<bool> {
        match exact_process::liveness(&self.machine, expected) {
            exact_process::Liveness::Alive => Ok(true),
            exact_process::Liveness::Gone => Ok(false),
            exact_process::Liveness::Unreadable(error) => {
                Err(format!("process {} could not be read: {error}", expected.pid.0).into())
            }
        }
    }

    fn witness(&self, name: &str, seconds: u64) -> Check<Value> {
        let path = self.login.join("witness").join(format!("{name}.json"));
        let until = Instant::now() + Duration::from_secs(seconds);
        loop {
            if let Ok(bytes) = std::fs::read(&path) {
                return Ok(serde_json::from_slice(&bytes)?);
            }
            if Instant::now() >= until {
                return Err(format!("no {name} witness within {seconds}s").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn text(value: &Value, what: &str) -> Check<String> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{what} absent").into())
}
