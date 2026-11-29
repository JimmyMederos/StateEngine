//! Public CLI success and honest refusal from actual strict Windows jobs.
#![cfg(windows)]
#[path = "../../test-support/directory.rs"]
mod cleanup_directory;
#[path = "../../se-proc/tests/support/detachment_venue.rs"]
mod detachment_venue;
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;
use std::{
    error::Error,
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::{Duration, Instant},
};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
fn clear(command: &mut Command) {
    for key in [
        "SE_HOME",
        "SE_CONFIG",
        "SE_PROJECT",
        "SE_SESSION",
        "CLAUDECODE",
        "CODEX_THREAD_ID",
        "CODEX_CI",
    ] {
        command.env_remove(key);
    }
}
struct Fixture {
    root: PathBuf,
    executable: PathBuf,
    home: PathBuf,
    host: Option<se_proc::ProcessIdentity>,
    root_owner: Option<cleanup_directory::PrivateDirectory>,
    // Declared last: it disarms only after Drop has stopped the host.
    _reaper: Option<home_reaper::HomeReaper>,
}
impl Fixture {
    fn new(_case: &str) -> Result<Self> {
        se_proc::initialize_file_creation_owner()?;
        let root_owner = cleanup_directory::private_case_directory()?;
        let root = root_owner.to_path_buf();
        drop(se_proc::NativeStateFiles::create(&root)?);
        // Cargo hard-links its binary; the installed runtime requires a single-link image.
        let executable = root.join("se.exe");
        fs::copy(env!("CARGO_BIN_EXE_se"), &executable)?;
        let mut fixture = Self {
            home: root.join("state"),
            root,
            executable,
            host: None,
            root_owner: Some(root_owner),
            _reaper: None,
        };
        fs::create_dir(fixture.root.join("repo"))?;
        fixture.ok(&[
            "init",
            "--repo",
            fixture
                .root
                .join("repo")
                .to_str()
                .ok_or("non-UTF8 fixture")?,
        ])?;
        fs::write(
            fixture.root.join("strict-job.ps1"),
            include_str!("support/strict_job.ps1"),
        )?;
        // Keep the guard active even if a later assertion or native read fails.
        fixture.host = fixture.read_host()?;
        Ok(fixture)
    }
    fn command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        clear(&mut command);
        command
            .arg("--home")
            .arg(&self.home)
            .arg("--json")
            .current_dir(&self.root);
        provider_home::isolate(&mut command, &self.root);
        command
    }
    fn ok(&self, args: &[&str]) -> Result<serde_json::Value> {
        let output = self.command().args(args).output_executable()?;
        assert!(
            output.status.success(),
            "public CLI failed; retained {}: {output:?}",
            self.root.display()
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    }
    /// An absent endpoint file is a different fact from a published endpoint
    /// whose recorded process is gone, reaped or exited.
    ///
    /// This observer reads the protected record directly instead of going
    /// through the authenticated handshake `se up` uses, so it names what it
    /// actually observed instead of one collapsed message. It never waits: a
    /// sample that has to wait is not a runtime that outlived its caller.
    fn read_host(&self) -> Result<Option<se_proc::ProcessIdentity>> {
        let path = self.home.join("endpoint.json");
        if !path.try_exists()? {
            return Ok(None);
        }
        let endpoint = se_host::client::endpoint::decode_endpoint(&fs::read(path)?)?;
        let fields = endpoint.epoch.owner.fields();
        let pid = se_proc::ProcessId(fields.pid.get());
        let observed = se_proc::NativeProcessRuntime::read_process(fields.machine.clone(), pid)
            .map_err(|e| format!("outside exact runtime read: {e:?}"))?;
        let live = match observed {
            se_proc::ProcessRead::Present(live)
                if live.state != se_proc::NativeState::ExitedAwaitingReap =>
            {
                live
            }
            se_proc::ProcessRead::Present(live) => {
                return Err(format!(
                    "published host pid {} was still awaiting reap in state {:?}",
                    pid.0, live.state
                )
                .into());
            }
            se_proc::ProcessRead::Absent { .. } => {
                return Err(format!(
                    "published host pid {} was absent, not merely unobserved",
                    pid.0
                )
                .into());
            }
            se_proc::ProcessRead::ExitedRecord { state, .. } => {
                return Err(format!(
                    "published host pid {} had already exited in state {:?}",
                    pid.0, state
                )
                .into());
            }
        };
        assert_eq!(
            fs::canonicalize(&live.identity.image)?,
            fs::canonicalize(&self.executable)?
        );
        let se_types::StartIdentity::Windows { creation_filetime } = &fields.started else {
            return Err("endpoint does not carry a Windows process birth".into());
        };
        assert_eq!(
            live.identity.start,
            se_proc::StartIdentity::Windows {
                creation_filetime: creation_filetime.get()
            }
        );
        Ok(Some(live.identity))
    }
    fn run_strict(&mut self, refuse: bool) -> Result {
        // A killed test process runs no Drop; the reaper then stops this
        // home's runtime with the fixture's own public down.
        let mut down = self.command();
        down.arg("down");
        self._reaper = Some(home_reaper::HomeReaper::arm(&down, &self.home, false)?);
        let powershell = se_proc::windows_directory()
            .map_err(|e| format!("native Windows directory: {e:?}"))?
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let mut command = Command::new(powershell);
        clear(&mut command);
        command
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(self.root.join("strict-job.ps1"))
            .arg("-Se")
            .arg(&self.executable)
            .arg("-HomePath")
            .arg(&self.home)
            .arg("-Out")
            .arg(&self.root);
        if refuse {
            command.arg("-NoEligibleBroker");
        }
        let output = command.output_executable()?;
        // This outside reader runs only after the strict-job shell has exited.
        if !refuse {
            self.host = self.read_host()?;
        }
        assert!(
            output.status.success(),
            "strict-job fixture failed; retained {}: {output:?}",
            self.root.display()
        );
        let witness: serde_json::Value =
            serde_json::from_slice(&fs::read(self.root.join("job.json"))?)?;
        assert_eq!(witness["caller_in_job_before"], true);
        assert_eq!(witness["caller_in_job_after"], true);
        assert_eq!(witness["privilege_removed"], refuse);
        assert_eq!(witness["restricting_sids"], false);
        assert_eq!(witness["home_readable_after_restriction"], true);
        if refuse {
            assert!(matches!(
                witness["removed_privilege"].as_str(),
                Some(
                    "SeShutdownPrivilege"
                        | "SeTimeZonePrivilege"
                        | "SeIncreaseWorkingSetPrivilege"
                        | "SeUndockPrivilege"
                )
            ));
        } else {
            assert!(witness["removed_privilege"].is_null());
        }
        Ok(())
    }
    fn result(&self, mode: &str) -> Result<(String, Vec<u8>, String)> {
        Ok((
            fs::read_to_string(self.root.join(format!("{mode}.exit")))?
                .trim()
                .into(),
            fs::read(self.root.join(format!("{mode}.stdout")))?,
            fs::read_to_string(self.root.join(format!("{mode}.stderr")))?,
        ))
    }
    fn exited(&self, identity: &se_proc::ProcessIdentity, until: Instant) -> Result<bool> {
        match se_proc::NativeProcessRuntime::read_process_until(
            identity.machine.clone(),
            identity.pid,
            until,
        )
        .map_err(|e| format!("outside runtime closure: {e:?}"))?
        {
            se_proc::ProcessRead::Absent { .. } => Ok(true),
            se_proc::ProcessRead::ExitedRecord {
                pid, boot, start, ..
            } if pid == identity.pid && boot == identity.boot && start == identity.start => {
                Ok(true)
            }
            se_proc::ProcessRead::Present(live) if live.identity == *identity => {
                Ok(live.state == se_proc::NativeState::ExitedAwaitingReap)
            }
            _ => Err("runtime identity changed; refusing another process".into()),
        }
    }
    fn assert_killed_on_job_close(&self, expected_pid: u32, expected_birth: u64) -> Result {
        let path = self.home.join("endpoint.json");
        let endpoint = se_host::client::endpoint::decode_endpoint(&fs::read(&path)?)?;
        let fields = endpoint.epoch.owner.fields();
        assert_eq!(fields.pid.get(), expected_pid);
        let se_types::StartIdentity::Windows { creation_filetime } = &fields.started else {
            return Err("endpoint does not carry a Windows process birth".into());
        };
        assert_eq!(creation_filetime.get(), expected_birth);
        let expected_start = se_proc::StartIdentity::Windows {
            creation_filetime: expected_birth,
        };
        let pid = se_proc::ProcessId(fields.pid.get());
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match se_proc::NativeProcessRuntime::read_process_until(
                fields.machine.clone(),
                pid,
                until,
            )
            .map_err(|e| format!("outside KILL_ON_JOB_CLOSE read: {e:?}"))?
            {
                se_proc::ProcessRead::Absent { .. } | se_proc::ProcessRead::ExitedRecord { .. } => {
                    return Ok(());
                }
                se_proc::ProcessRead::Present(live)
                    if live.state == se_proc::NativeState::ExitedAwaitingReap
                        || live.identity.start != expected_start =>
                {
                    return Ok(());
                }
                se_proc::ProcessRead::Present(_) => {
                    if Instant::now() >= until {
                        return Err(format!(
                            "KILL_ON_JOB_CLOSE host pid {} survived job closure",
                            pid.0
                        )
                        .into());
                    }
                    std::thread::park_timeout(Duration::from_millis(10));
                }
            }
        }
    }
    fn stop(&mut self) -> Result {
        // Public down resolves only this fresh protected home's owned endpoint.
        // It also cleans a host when a preceding assertion failed before identity capture.
        if self.home.join("endpoint.json").try_exists()? {
            let output: Output = self.command().arg("down").output_executable()?;
            if !matches!(output.status.code(), Some(0) | Some(2)) {
                return Err(format!(
                    "public down failed; retained {}: {output:?}",
                    self.root.display()
                )
                .into());
            }
        }
        if let Some(identity) = &self.host {
            let until = Instant::now() + Duration::from_secs(15);
            while !self.exited(identity, until)? {
                if Instant::now() >= until {
                    return Err("exact broker runtime did not exit".into());
                }
                std::thread::park_timeout(Duration::from_millis(10));
            }
        }
        if self.home.join("endpoint.json").try_exists()? {
            return Err("endpoint survived public shutdown".into());
        }
        let path = self.home.join("runtime.lock");
        if path.try_exists()? {
            let lease = fs::OpenOptions::new().read(true).write(true).open(path)?;
            lease.try_lock()?;
        }
        self.host = None;
        Ok(())
    }
    fn finish(mut self) -> Result {
        self.stop()?;
        self.root_owner
            .as_ref()
            .ok_or("strict-job fixture owner absent")?
            .finish(Ok(()))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self.root.exists()
            && let Err(error) = self.stop()
            && let Some(root) = self.root_owner.take()
        {
            root.retain(&format!("strict-job shutdown failed: {error}"));
        }
    }
}

#[test]
fn eligible_broker_runtime_outlives_strict_job_and_public_down_closes_it() -> Result {
    if crate::detachment_venue::hosted_runner_without_breakaway() {
        // No same-user broker can exist here, so the premise cannot hold. Report
        // the check as not run on this venue; keep it compiled and unignored.
        println!(
            "NOT RUN eligible_broker_runtime_outlives_strict_job_and_public_down_closes_it: {}",
            crate::detachment_venue::HOSTED_REASON
        );
        return Ok(());
    }
    let mut f = Fixture::new("broker")?;
    f.run_strict(false)?;
    let identity = f
        .host
        .as_ref()
        .ok_or("eligible broker did not retain a live host after job exit")?;
    for mode in ["json", "plain"] {
        let (exit, stdout, stderr) = f.result(mode)?;
        assert_eq!(exit, "0", "broker launch refused: {stderr}");
        assert!(!stderr.contains("KILL_ON_JOB_CLOSE"), "{stderr}");
        if mode == "json" {
            let value: serde_json::Value = serde_json::from_slice(&stdout)?;
            assert_eq!(value["state"], "running");
            assert_eq!(value["process"]["pid"], identity.pid.0);
        } else {
            let text = String::from_utf8(stdout)?;
            assert!(
                text.contains("Runtime running")
                    && text.contains(&format!("PID {}", identity.pid.0)),
                "wrong human startup output: {text}"
            );
        }
    }
    let witness: serde_json::Value = serde_json::from_slice(&fs::read(f.root.join("job.json"))?)?;
    assert_eq!(witness["runtime_in_job"], true);
    assert_eq!(witness["runtime_pid"], identity.pid.0);
    let birth = witness["runtime_creation_filetime"]
        .as_str()
        .ok_or("missing outside native process birth")?
        .parse::<u64>()?;
    assert_eq!(
        identity.start,
        se_proc::StartIdentity::Windows {
            creation_filetime: birth
        }
    );
    let status = f.ok(&["status"])?;
    assert_eq!(status["runtime"]["state"], "running");
    assert_eq!(status["runtime"]["detachment"], "session-only");
    assert!(
        status["runtime"]["detachment_notice"]
            .as_str()
            .is_some_and(|text| text.contains("Outer nested jobs were not inspected")),
        "missing session-only enclosing-job detachment notice: {status}"
    );
    assert_eq!(status["runtime"]["process"]["pid"], identity.pid.0);
    f.stop()?;
    println!(
        "PASS enclosing-job: JSON/plain CLI success; caller stayed in strict job; exact runtime in enclosing job reported session-only and survived job exit; public down closed it"
    );
    f.finish()
}

#[test]
fn enclosing_job_with_kill_on_close_warns_and_retains_runtime() -> Result {
    let mut f = Fixture::new("enclosing-job")?;
    f.run_strict(true)?;
    let witness: serde_json::Value = serde_json::from_slice(&fs::read(f.root.join("job.json"))?)?;
    let cases = witness["enclosing_job_cases"]
        .as_array()
        .ok_or("missing enclosing-job cases")?;
    assert_eq!(cases.len(), 2);
    for mode in ["json", "plain"] {
        let (exit, stdout, stderr) = f.result(mode)?;
        assert_eq!(exit, "0", "enclosing-job startup/down failed: {stderr}");
        assert!(
            stderr.contains("Warning:")
                && stderr.contains("KILL_ON_JOB_CLOSE")
                && stderr.contains("launcher's immediate enclosing job")
                && stderr.contains("Closing the last handle to a containing job")
                && !stderr.contains("up --foreground"),
            "KILL_ON_JOB_CLOSE lifetime notice was hidden: {stderr}"
        );
        let observed = cases
            .iter()
            .find(|row| row["mode"] == mode)
            .ok_or("missing mode witness")?;
        assert_eq!(observed["in_job"], true);
        assert_ne!(observed["pid"], observed["cli_pid"]);
        assert_eq!(observed["detachment"], "session-only");
        assert!(
            observed["detachment_notice"].as_str().is_some_and(|text| {
                text.contains("KILL_ON_JOB_CLOSE")
                    && text.contains("launcher's immediate enclosing job")
                    && text.contains("Closing the last handle to a containing job")
            }),
            "missing KILL_ON_JOB_CLOSE status notice: {observed}"
        );
        if mode == "json" {
            assert_eq!(observed["down_exit"], 0);
            assert_eq!(observed["left_for_job_close"], false);
            let value: serde_json::Value = serde_json::from_slice(&stdout)?;
            assert_eq!(value["state"], "running");
            assert_eq!(value["process"]["pid"], observed["pid"]);
        } else {
            assert!(observed["down_exit"].is_null());
            assert_eq!(observed["left_for_job_close"], true);
            let pid = u32::try_from(
                observed["pid"]
                    .as_u64()
                    .ok_or("missing plain enclosing-job pid")?,
            )?;
            let birth = observed["creation_filetime"]
                .as_str()
                .ok_or("missing plain enclosing-job birth")?
                .parse::<u64>()?;
            f.assert_killed_on_job_close(pid, birth)?;
            let text = String::from_utf8(stdout)?;
            assert!(
                text.contains("Runtime running")
                    && text.contains(&format!("PID {}", observed["pid"])),
                "wrong enclosing-job output: {text}"
            );
        }
    }
    f.finish()
}

#[path = "../../test-support/executable.rs"]
mod executable;
use executable::ExecutableCommand;
