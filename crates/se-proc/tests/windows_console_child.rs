//! Protects: a process the host starts in any headless mode gives its own
//! children a usable hidden console, so a provider's tool command can start
//! Windows PowerShell instead of failing with STATUS_DLL_INIT_FAILED.
//! Native Windows execution is required; a cross-check supplies no runtime grade.
#![cfg(windows)]
#[path = "../../test-support/directory.rs"]
mod cleanup_directory;
use se_proc::*;
use std::{
    ffi::OsString,
    fs::{self, File},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
const ROOT_ENV: &str = "CONSOLE_CHILD_JUDGE_ROOT";
const MACHINE: &str = "windows-console-child-judge";
const STATUS_DLL_INIT_FAILED: u32 = 0xC000_0142;

fn proc_error(error: ProcError) -> String {
    format!("{error:?}")
}
struct Notices;
impl ExitSink for Notices {
    fn notify(&self, _: ExitNotice) {}
}
fn runtime() -> Check<(NativeProcessRuntime, HostInstanceId)> {
    let instance = HostInstanceId(random_secret()?.expose()[..16].try_into()?);
    let runtime = NativeProcessRuntime::open(HostConfig {
        machine: MachineId::new(MACHINE)?,
        instance,
        helper_executable: std::env::current_exe()?,
        linux_delegation: LinuxDelegation::CurrentScope,
        limits: ResourceLimits {
            max_lifecycles: 1,
            max_diagnostic_members: 4,
            max_observation_bytes: 65536,
            max_stdio_buffer_bytes: 4096,
        },
    })
    .map_err(proc_error)?;
    Ok((runtime, instance))
}

/// The names the host keeps for a Windows provider, read from this process.
/// The Windows directory comes from the OS, as the host's own does.
fn provider_environment(root: &Path) -> Check<Vec<(OsString, OsString)>> {
    let windows = windows_directory().map_err(proc_error)?;
    let mut entries: Vec<(OsString, OsString)> = [
        "PATH",
        "PATHEXT",
        "ComSpec",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramData",
        "ProgramFiles",
    ]
    .into_iter()
    .filter_map(|name| std::env::var_os(name).map(|value| (name.into(), value)))
    .collect();
    entries.extend([
        ("SystemRoot".into(), windows.clone().into_os_string()),
        ("windir".into(), windows.into_os_string()),
        ("TEMP".into(), root.as_os_str().to_owned()),
        ("TMP".into(), root.as_os_str().to_owned()),
        (ROOT_ENV.into(), root.as_os_str().to_owned()),
    ]);
    Ok(entries)
}

fn powershell() -> Check<PathBuf> {
    Ok(windows_directory()
        .map_err(proc_error)?
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
}

/// Runs one tool command the way a provider does: default creation flags,
/// piped streams, and the console this process inherited.
fn tool_status(command: &mut Command) -> String {
    match command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(output) => match output.status.code() {
            Some(code) => format!("{:#010x}", code as u32),
            None => "no exit code".into(),
        },
        Err(error) => format!("not started: {error}"),
    }
}

/// The launched root: start PowerShell directly and through the command
/// interpreter, then record both exit codes for the judge.
#[test]
#[ignore = "Explicitly launched in a headless scope by the console-child judge"]
fn console_child_starts_powershell() -> Check {
    let root = PathBuf::from(std::env::var_os(ROOT_ENV).ok_or("judge root absent")?);
    let powershell = powershell()?;
    let script = "exit 7";
    let direct = tool_status(Command::new(&powershell).args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]));
    // The interpreter parses its own line, so it is passed verbatim.
    let interpreter = PathBuf::from(std::env::var_os("ComSpec").ok_or("ComSpec absent")?);
    let line = format!(
        "/d /c \"\"{}\" -NoProfile -NonInteractive -Command {script}\"",
        powershell.display()
    );
    let nested = tool_status(Command::new(interpreter).raw_arg(line));
    fs::write(
        root.join("result"),
        format!("direct={direct}\nnested={nested}\n"),
    )?;
    Ok(())
}

fn launch_spec(
    root: &Path,
    mode: LaunchMode,
    lifecycle: LifecycleId,
    generation: GenerationId,
) -> Check<LaunchSpec> {
    Ok(LaunchSpec {
        executable_custody: None,
        lifecycle,
        generation,
        executable: std::env::current_exe()?,
        arguments: [
            "--exact",
            "console_child_starts_powershell",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]
        .into_iter()
        .map(Into::into)
        .collect(),
        cwd: root.to_owned(),
        environment: Environment {
            entries: provider_environment(root)?,
        },
        stdio: StandardIo {
            stdin: None,
            stdout: Some(File::create(root.join("root-stdout"))?),
            stderr: Some(File::create(root.join("root-stderr"))?),
        },
        mode,
        window: None,
        policy: LaunchPolicy {
            containment: ContainmentRequirement::KernelScope,
            writes: WritePolicy::Workspace {
                roots: vec![root.to_owned()],
                scratch: root.to_owned(),
            },
            network: NetworkPolicy::Allow,
            hardening: OptionalHardening::Off,
        },
        deadline: Instant::now() + Duration::from_secs(15),
        notifications: Arc::new(Notices),
    })
}

/// Launches the root in `mode`, waits for its exit and releases its scope.
fn run_root(root: &Path, mode: LaunchMode) -> Check<StopWitness> {
    let (runtime, host) = runtime()?;
    let owner = current_process_identity(MachineId::new(MACHINE)?).map_err(proc_error)?;
    let nonce: [u8; 16] = random_secret()?.expose()[..16].try_into()?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, nonce[..10].try_into()?)?;
    let generation = GenerationId::new(1)?;
    let spec = launch_spec(root, mode, lifecycle.clone(), generation)?;
    let prepared = runtime
        .prepare_launch(
            LaunchReservation {
                format_version: 1,
                lifecycle,
                host,
                owner,
                generation,
                scope_nonce: nonce,
                parent: ReservationParent::Windows,
                created_at_unix_ns: 1,
            },
            spec,
        )
        .map_err(proc_error)?;
    let process = prepared.process;
    let ticket = match runtime.begin_launch(prepared.prepared) {
        LaunchStart::Pending { ticket, .. } => ticket,
        LaunchStart::Failed(failure) => {
            return Err(format!("native creation failed: {:?}", failure.error).into());
        }
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match runtime.poll_launch(&ticket).map_err(proc_error)? {
            LaunchProgress::Started(_) => break,
            LaunchProgress::AwaitingExecCommit(_) => {
                runtime.authorize_exec(&ticket).map_err(proc_error)?
            }
            LaunchProgress::Pending if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5))
            }
            LaunchProgress::Failed(failure) => {
                return Err(format!("native launch failed: {:?}", failure.error).into());
            }
            _ => return Err(format!("{mode:?} launch did not start").into()),
        }
    }
    loop {
        match runtime.witness_exit(&process).map_err(proc_error)? {
            StopObservation::Complete(witness) => {
                runtime.release(&process, &witness).map_err(proc_error)?;
                return Ok(*witness);
            }
            _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let stop = runtime
                    .prepare_stop(
                        &process,
                        generation,
                        Instant::now() + Duration::from_secs(5),
                    )
                    .map_err(proc_error)?;
                runtime
                    .request_stop(stop)
                    .map_err(proc_error)?
                    .dispatch
                    .map_err(proc_error)?;
                return Err(format!("{mode:?} root did not exit; stop requested").into());
            }
        }
    }
}

/// Every headless shape the host uses: agent processes, attended-capable
/// consoles, and the shared persistent provider server.
#[test]
fn headless_roots_let_their_children_start_powershell() -> Check {
    for mode in [
        LaunchMode::Headless,
        LaunchMode::HeadlessConsole,
        LaunchMode::HeadlessPersistent,
    ] {
        se_proc::initialize_file_creation_owner()?;
        let home = cleanup_directory::private_case_directory()?;
        drop(NativeStateFiles::create(&home)?);
        let home = home.cleanup_on_drop();
        let root = fs::canonicalize(&*home)?;
        let witness = run_root(&root, mode)?;
        let stderr = fs::read_to_string(root.join("root-stderr")).unwrap_or_default();
        assert!(
            matches!(
                witness.root,
                RootWitness::Identified {
                    status: ExitStatus::Code(0),
                    ..
                }
            ),
            "{mode:?} root failed: {:?}\n{stderr}",
            witness.root
        );
        let result = fs::read_to_string(root.join("result"))
            .map_err(|error| format!("{mode:?} root wrote no result ({error}):\n{stderr}"))?;
        let expected = format!("{:#010x}", 7u32);
        for line in result.lines() {
            let (name, status) = line.split_once('=').ok_or("malformed result line")?;
            assert_eq!(
                status, expected,
                "{mode:?}: {name} PowerShell exited {status}; {:#010x} is STATUS_DLL_INIT_FAILED",
                STATUS_DLL_INIT_FAILED
            );
        }
        assert_eq!(
            result.lines().count(),
            2,
            "{mode:?} result incomplete: {result}"
        );
    }
    Ok(())
}
