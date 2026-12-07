//! A process inside a StateEngine managed job cannot leave it, and a
//! persistent job that vanished never certifies its survivors as outside.
//!
//! The root is launched through the public runtime into a real managed job,
//! kill-on-close and persistent alike. Inside it, it asks the kernel for
//! `CREATE_BREAKAWAY_FROM_JOB`, the step a member would use to leave a live
//! grandchild outside every recorded job, and keeps an ordinary descendant
//! that the owner probe must still place inside the agent tree.
//! Native Windows execution is required; a cross-check supplies no runtime grade.
#![cfg(windows)]
#[path = "../../test-support/directory.rs"]
mod cleanup_directory;
use se_proc::*;
use std::{
    ffi::OsStr,
    fs::{self, File},
    mem::zeroed,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{JobObjects::IsProcessInJob, Threading::*},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
const ROOT_ENV: &str = "SE_JOB_ESCAPE_ROOT";
const CHILD: &str = "job_escape_child";
const SLEEPER: &str = "job_escape_sleeper";

fn proc_error(error: ProcError) -> String {
    format!("{error:?}")
}
fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}
fn owned(raw: HANDLE) -> Check<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the successful native creation transferred this unique handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
/// Whether `process` is in any job at all.
fn in_any_job(process: HANDLE) -> Check<bool> {
    let mut member = 0;
    // SAFETY: a live process handle, a null job (any job) and a writable output.
    if unsafe { IsProcessInJob(process, ptr::null_mut(), &mut member) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(member != 0)
}
fn wait_for(path: &Path, until: Instant) -> Check {
    while !path.try_exists()? {
        if Instant::now() >= until {
            return Err(format!("{} never appeared", path.display()).into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

struct Home(cleanup_directory::PrivateDirectory);
impl Home {
    fn new() -> Check<Self> {
        se_proc::initialize_file_creation_owner()?;
        let path = cleanup_directory::private_case_directory()?;
        drop(NativeStateFiles::create(&path)?);
        Ok(Self(path.cleanup_on_drop()))
    }
}

struct Notices;
impl ExitSink for Notices {
    fn notify(&self, _: ExitNotice) {}
}

/// The launched root, stopped and released however the case ends.
struct Launched<'a> {
    runtime: &'a NativeProcessRuntime,
    process: OwnedProcess,
    generation: GenerationId,
    released: bool,
}
impl Launched<'_> {
    fn wait_exit(&mut self) -> Check<StopWitness> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match self
                .runtime
                .witness_exit(&self.process)
                .map_err(proc_error)?
            {
                StopObservation::Complete(witness) => {
                    self.runtime
                        .release(&self.process, &witness)
                        .map_err(proc_error)?;
                    self.released = true;
                    return Ok(*witness);
                }
                _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                _ => return Err("managed job root did not exit".into()),
            }
        }
    }
}
impl Drop for Launched<'_> {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let cleanup = (|| -> Check {
            let stop = self
                .runtime
                .prepare_stop(
                    &self.process,
                    self.generation,
                    Instant::now() + Duration::from_secs(5),
                )
                .map_err(proc_error)?;
            self.runtime
                .request_stop(stop)
                .map_err(proc_error)?
                .dispatch
                .map_err(proc_error)?;
            self.wait_exit()?;
            Ok(())
        })();
        if let Err(error) = cleanup {
            eprintln!("managed job escape case cleanup failed: {error}");
        }
    }
}

fn launch_spec(
    home: &Home,
    lifecycle: LifecycleId,
    generation: GenerationId,
    mode: LaunchMode,
) -> Check<LaunchSpec> {
    Ok(LaunchSpec {
        executable_custody: None,
        lifecycle,
        generation,
        executable: std::env::current_exe()?,
        arguments: [
            "--exact",
            CHILD,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]
        .map(Into::into)
        .into(),
        cwd: home.0.to_path_buf(),
        environment: Environment {
            entries: vec![(ROOT_ENV.into(), home.0.as_os_str().to_owned())],
        },
        stdio: StandardIo {
            stdin: None,
            stdout: Some(File::create(home.0.join("stdout"))?),
            stderr: Some(File::create(home.0.join("stderr"))?),
        },
        mode,
        window: None,
        policy: LaunchPolicy {
            containment: ContainmentRequirement::KernelScope,
            writes: WritePolicy::Workspace {
                roots: vec![home.0.to_path_buf()],
                scratch: home.0.to_path_buf(),
            },
            network: NetworkPolicy::Allow,
            hardening: OptionalHardening::Off,
        },
        deadline: Instant::now() + Duration::from_secs(20),
        notifications: Arc::new(Notices),
    })
}

fn await_record(runtime: &NativeProcessRuntime, prepared: PreparedLaunch) -> Check<ProcessRecord> {
    let ticket = match runtime.begin_launch(prepared) {
        LaunchStart::Pending { ticket, .. } => ticket,
        LaunchStart::Failed(failure) => {
            return Err(format!("native creation failed: {:?}", failure.error).into());
        }
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match runtime.poll_launch(&ticket).map_err(proc_error)? {
            LaunchProgress::Started(success) => return Ok(success.record),
            LaunchProgress::Pending if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5))
            }
            LaunchProgress::Failed(failure) => {
                return Err(format!("native launch failed: {:?}", failure.error).into());
            }
            _ => return Err("Windows launch did not publish its process record".into()),
        }
    }
}

/// The agent-tree bases the owner probe reports for one live process.
fn bases(
    machine: &MachineId,
    pid: ProcessId,
    records: &[ProcessRecord],
) -> Check<Vec<AgentTreeBasis>> {
    let ProcessRead::Present(process) = read_process(machine.clone(), pid).map_err(proc_error)?
    else {
        return Err(format!("process {} is not readable", pid.0).into());
    };
    let observed = observe_owner(
        OwnerTarget::Process {
            pid,
            start: &process.identity.start,
        },
        records,
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(observed.agent_trees().iter().map(|m| m.basis).collect())
}

/// The launched record as if its job name had vanished, with a root that is
/// neither the target nor any of its ancestors, so only the job decides.
fn vanished(record: &ProcessRecord, persistent: bool) -> Check<ProcessRecord> {
    let mut record = record.clone();
    let ScopeIdentity::WindowsJob {
        name,
        persistent: flag,
        ..
    } = &mut record.scope
    else {
        return Err("Windows job scope absent".into());
    };
    name.push_str("-vanished");
    *flag = persistent;
    record.root.pid = ProcessId(0x3fff_fff0);
    Ok(record)
}

/// What one managed job case observed, gathered before teardown so the
/// assertions run only after every fixture process is gone.
struct Observed {
    breakaway: String,
    inside: Vec<AgentTreeBasis>,
    vanished_persistent: Vec<AgentTreeBasis>,
    exited_kill_on_close: Vec<AgentTreeBasis>,
}

fn observe_case(mode: LaunchMode) -> Check<Observed> {
    let home = Home::new()?;
    let machine = MachineId::new("windows-job-escape")?;
    let owner = current_process_identity(machine.clone()).map_err(proc_error)?;
    let nonce: [u8; 16] = random_secret()?.expose()[..16].try_into()?;
    let host = HostInstanceId(nonce);
    let generation = GenerationId::new(1)?;
    let lifecycle = LifecycleId::from_parts(1_700_000_000_000, nonce[..10].try_into()?)?;
    let runtime = NativeProcessRuntime::open(HostConfig {
        machine: machine.clone(),
        instance: host,
        helper_executable: std::env::current_exe()?,
        linux_delegation: LinuxDelegation::CurrentScope,
        limits: ResourceLimits {
            max_lifecycles: 1,
            max_diagnostic_members: 8,
            max_observation_bytes: 65536,
            max_stdio_buffer_bytes: 4096,
        },
    })
    .map_err(proc_error)?;
    let prepared = runtime
        .prepare_launch(
            LaunchReservation {
                format_version: 1,
                lifecycle: lifecycle.clone(),
                host,
                owner,
                generation,
                scope_nonce: nonce,
                parent: ReservationParent::Windows,
                created_at_unix_ns: 1,
            },
            launch_spec(&home, lifecycle, generation, mode)?,
        )
        .map_err(proc_error)?;
    let mut launched = Launched {
        runtime: &runtime,
        process: prepared.process,
        generation,
        released: false,
    };
    let record = await_record(&runtime, prepared.prepared)?;
    let gathered = (|| -> Check<Observed> {
        let until = Instant::now() + Duration::from_secs(20);
        wait_for(&home.0.join("inside-pid"), until)?;
        let inside = ProcessId(
            fs::read_to_string(home.0.join("inside-pid"))?
                .trim()
                .parse()?,
        );
        Ok(Observed {
            breakaway: fs::read_to_string(home.0.join("breakaway"))?,
            inside: bases(&machine, inside, std::slice::from_ref(&record))?,
            vanished_persistent: bases(&machine, inside, &[vanished(&record, true)?])?,
            exited_kill_on_close: bases(&machine, inside, &[vanished(&record, false)?])?,
        })
    })();
    fs::write(home.0.join("done"), b"done")?;
    let witness = launched.wait_exit()?;
    let observed = gathered?;
    assert!(
        matches!(
            witness.root,
            RootWitness::Identified {
                status: ExitStatus::Code(0),
                ..
            }
        ),
        "{mode:?} root failed: {} / {}",
        fs::read_to_string(home.0.join("stdout"))?,
        fs::read_to_string(home.0.join("stderr"))?
    );
    Ok(observed)
}

/// Fails on a job that grants `JOB_OBJECT_LIMIT_BREAKAWAY_OK`: the kernel
/// then lets the member create a child outside the job.
#[test]
fn managed_jobs_refuse_breakaway_and_keep_descendants_inside() -> Check {
    for mode in [LaunchMode::Headless, LaunchMode::HeadlessPersistent] {
        let observed = observe_case(mode)?;
        assert_eq!(
            observed.breakaway, "denied",
            "{mode:?}: a managed job member broke away from its job"
        );
        assert!(
            !observed.inside.is_empty(),
            "{mode:?}: a descendant inside the managed job was certified outside"
        );
        println!(
            "{mode:?}: breakaway denied; descendant inside via {:?}",
            observed.inside
        );
    }
    Ok(())
}

/// Fails on a probe that reads a vanished persistent job as an empty one: a
/// survivor in the unnamed job would then be certified outside.
#[test]
fn a_vanished_persistent_job_never_certifies_a_job_member_outside() -> Check {
    let observed = observe_case(LaunchMode::HeadlessPersistent)?;
    assert_eq!(
        observed.vanished_persistent,
        vec![AgentTreeBasis::VanishedPersistentJob],
        "a member of some job was certified outside a vanished persistent job"
    );
    assert!(
        observed.exited_kill_on_close.is_empty(),
        "a vanished kill-on-close job must stay a clean exit: {:?}",
        observed.exited_kill_on_close
    );
    // A process in no job at all cannot be a survivor. This branch runs only
    // where the test process itself is outside every job.
    // SAFETY: current-process pseudo handle.
    if in_any_job(unsafe { GetCurrentProcess() })? {
        println!("test process runs inside a job; the no-job branch is not exercised here");
    } else {
        let machine = MachineId::new("windows-job-escape")?;
        let mut record = fabricated(&machine)?;
        let me = record.root.pid;
        record.root.pid = ProcessId(0x3fff_fff0);
        assert!(bases(&machine, me, &[record])?.is_empty());
    }
    Ok(())
}

/// A persistent record naming a job that never existed, for the no-job branch.
fn fabricated(machine: &MachineId) -> Check<ProcessRecord> {
    let me = current_process_identity(machine.clone()).map_err(proc_error)?;
    let host = HostInstanceId([0x5a; 16]);
    Ok(ProcessRecord {
        format_version: 1,
        lifecycle: LifecycleId::from_parts(1_700_000_000_000, [0x5a; 10])?,
        host,
        owner: me.clone(),
        generation: GenerationId::new(1)?,
        root: me,
        macos_boot_session: None,
        scope: ScopeIdentity::WindowsJob {
            host,
            name: format!("se-job-escape-never-created-{}", std::process::id()),
            persistent: true,
        },
        tracked_obligations: None,
        guarantee: ContainmentGuarantee::KernelScope {
            explicit_breakaway: false,
        },
        entry: EntryMethod::WindowsJobList,
        state: LifecycleState::Running,
        ownership_release: None,
        exit_status: None,
        observed_at_unix_ns: 1,
        argv_sha256: [0; 32],
    })
}

#[test]
#[ignore = "spawned inside a managed job by the escape cases above"]
fn job_escape_child() -> Check {
    let root = PathBuf::from(std::env::var_os(ROOT_ENV).ok_or("root absent")?);
    let exe = std::env::current_exe()?;
    let mut line = wide(OsStr::new(&format!(
        "\"{}\" --exact {SLEEPER} --ignored",
        exe.display()
    )));
    // SAFETY: STARTUPINFOW and PROCESS_INFORMATION are native POD; zero is valid.
    let mut startup: STARTUPINFOW = unsafe { zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    // SAFETY: as above.
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    // SAFETY: a writable terminated command line, initialized startup data
    // and a writable output; the child starts suspended and runs nothing.
    let created = unsafe {
        CreateProcessW(
            ptr::null(),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_BREAKAWAY_FROM_JOB | CREATE_SUSPENDED | CREATE_NO_WINDOW,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut info,
        )
    };
    let verdict = if created == 0 {
        let cause = std::io::Error::last_os_error();
        if cause.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            "denied".to_owned()
        } else {
            format!("refused for another reason: {cause}")
        }
    } else {
        let process = owned(info.hProcess)?;
        let _thread = owned(info.hThread)?;
        let escaped_job = !in_any_job(process.as_raw_handle())?;
        // SAFETY: the suspended child created above; it never ran.
        if unsafe { TerminateProcess(process.as_raw_handle(), 1) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        format!("escaped (outside every job: {escaped_job})")
    };
    fs::write(root.join("breakaway"), verdict)?;
    // An ordinary descendant inherits the job; the parent probes it.
    let mut sleeper = Command::new(&exe)
        .args(["--exact", SLEEPER, "--ignored"])
        .env(ROOT_ENV, &root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    fs::write(root.join("inside-pid"), sleeper.id().to_string())?;
    let waited = wait_for(&root.join("done"), Instant::now() + Duration::from_secs(60));
    sleeper.kill()?;
    sleeper.wait()?;
    waited
}

#[test]
#[ignore = "descendant of the managed job root; ends when the case is done"]
fn job_escape_sleeper() -> Check {
    let root = PathBuf::from(std::env::var_os(ROOT_ENV).ok_or("root absent")?);
    wait_for(&root.join("done"), Instant::now() + Duration::from_secs(60))
}
