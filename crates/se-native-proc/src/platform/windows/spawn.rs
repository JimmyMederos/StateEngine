use super::identity::*;
use crate::contained_child::{environment_block, refuse_batch_script, refuse_embedded_nul};
use crate::support::*;
use crate::{windows_native::attributes::Attributes, *};
use std::{
    ffi::OsStr,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::{READ_CONTROL, SYNCHRONIZE},
    System::{SystemServices::JOB_OBJECT_QUERY, Threading::*},
};

fn quoted(arg: &OsStr) -> Vec<u16> {
    let mut out = vec![b'"' as u16];
    let mut slashes = 0;
    for unit in arg.encode_wide() {
        if unit == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        let count = if unit == b'"' as u16 {
            slashes * 2 + 1
        } else {
            slashes
        };
        out.extend(std::iter::repeat_n(b'\\' as u16, count));
        slashes = 0;
        out.push(unit);
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    out.push(b'"' as u16);
    out
}

pub(super) struct Child {
    pub pin: Handle,
    pub identity: Option<ProcessIdentity>,
    pub pid: ProcessId,
}
pub(super) fn create(spec: LaunchSpec, job: &Handle, persistent: bool) -> ProcResult<Child> {
    // Keep exclusion through CreateProcess, then permit ordinary package updates.
    let custody = spec.executable_custody;
    let creation = custody
        .as_ref()
        .map(|image| image.creation_guard())
        .transpose()
        .map_err(|e| input("qualified image", &e.to_string()))?;
    if std::time::Instant::now() >= spec.deadline {
        return Err(error(
            ProcErrorCode::LaunchTimedOut,
            ProcErrorDetail::Input {
                field: "deadline".into(),
                reason: "image custody exceeded the original launch deadline".into(),
            },
        ));
    }
    let capabilities = if persistent {
        // One minimal handle in the child keeps the job's name after host exit.
        vec![capability(
            job,
            SYNCHRONIZE,
            ProcErrorCode::LaunchFailed,
            "duplicate persistent job anchor",
        )?]
    } else {
        Vec::new()
    };
    let result = create_command(
        Command {
            executable: custody
                .as_ref()
                .map_or(spec.executable, |image| image.path().to_owned()),
            arguments: spec.arguments,
            environment: spec.environment,
            stdio: spec.stdio,
            mode: spec.mode,
            cwd: spec.cwd,
            capabilities,
        },
        job,
    );
    drop(creation);
    drop(custody);
    result
}
struct Command {
    executable: std::path::PathBuf,
    arguments: Vec<std::ffi::OsString>,
    environment: Environment,
    stdio: StandardIo,
    mode: LaunchMode,
    cwd: std::path::PathBuf,
    capabilities: Vec<Handle>,
}
pub(super) fn interrupt_helper(
    helper: &std::path::Path,
    root: &ProcessIdentity,
    root_pin: &Handle,
    job: &Handle,
) -> ProcResult<Child> {
    let helper = launch_path(helper)?;
    let cwd = helper
        .parent()
        .ok_or_else(|| input("console helper", "an absolute installed image"))?;
    let code = ProcErrorCode::StopDispatchFailed;
    let operation = "duplicate console capability";
    let inherit = |pin, access| capability(pin, access, code, operation);
    let root_access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let root_pin = inherit(root_pin, root_access)?;
    let job_pin = inherit(job, JOB_OBJECT_QUERY | READ_CONTROL)?;
    let request = serde_json::to_string(&super::interrupt::Request {
        root: root.clone(),
        root_handle: root_pin.0 as usize as u64,
        job_handle: job_pin.0 as usize as u64,
    })
    .map_err(|_| input("console helper", "a serializable original identity"))?;
    if request.len() > 8192 {
        return Err(capacity("console helper identity bytes", 8192));
    }
    create_command(
        Command {
            executable: helper.clone(),
            arguments: vec![super::CONSOLE_INTERRUPT_ENTRY.into(), request.into()],
            environment: Environment {
                entries: Vec::new(),
            },
            stdio: StandardIo {
                stdin: None,
                stdout: None,
                stderr: None,
            },
            mode: LaunchMode::Headless,
            cwd: cwd.to_owned(),
            capabilities: vec![root_pin, job_pin],
        },
        job,
    )
}
fn capability(source: &Handle, rights: u32, code: ProcErrorCode, api: &str) -> ProcResult<Handle> {
    // SAFETY: `source` is a live owned handle for the whole call.
    unsafe { inheritable(source.0, rights, 0, code, api) }
}
/// # Safety
/// `source` must stay a live kernel handle of this process for the call.
unsafe fn inheritable(
    source: HANDLE,
    rights: u32,
    options: DUPLICATE_HANDLE_OPTIONS,
    code: ProcErrorCode,
    api: &str,
) -> ProcResult<Handle> {
    let mut copy = ptr::null_mut();
    // SAFETY: the caller keeps `source` live; the unique inheritable duplicate
    // is retained until atomic handle-list creation has completed.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source,
            GetCurrentProcess(),
            &mut copy,
            rights,
            1,
            options,
        )
    } == 0
    {
        return Err(last(code, api));
    }
    // SAFETY: the successful duplication above transferred a new owned reference to `copy`.
    unsafe { Handle::new(copy, api) }
}
fn command_line(executable: &OsStr, arguments: &[std::ffi::OsString]) -> ProcResult<Vec<u16>> {
    let mut line = quoted(executable);
    for arg in arguments {
        line.push(b' ' as u16);
        line.extend(quoted(arg));
    }
    line.push(0);
    if line.len() > 32767 {
        return Err(capacity("Windows command line UTF-16 units", 32767));
    }
    Ok(line)
}
fn prepare_stdio_handles(mode: LaunchMode, stdio: StandardIo) -> ProcResult<Vec<Handle>> {
    let streams = [stdio.stdin, stdio.stdout, stdio.stderr];
    if mode == LaunchMode::Window && streams.iter().any(Option::is_some) {
        return Err(unsupported(
            "partial/new-console redirection requires the terminal adapter; launch a window without redirections or use headless streams",
        ));
    }
    if !mode.is_headless() {
        return Ok(Vec::new());
    }
    let mut inherited = Vec::with_capacity(3);
    for stream in streams {
        let file = match stream {
            Some(file) => file,
            None => std::fs::File::options()
                .read(true)
                .write(true)
                .open("NUL")
                .map_err(|e| native(ProcErrorCode::LaunchFailed, "open child null stream", e))?,
        };
        // SAFETY: the owned File keeps its handle live through duplication.
        let handle = unsafe {
            inheritable(
                file.as_raw_handle(),
                0,
                DUPLICATE_SAME_ACCESS,
                ProcErrorCode::LaunchFailed,
                "duplicate child stdio",
            )
        }?;
        inherited.push(handle);
    }
    Ok(inherited)
}
fn set_attr<'a>(attrs: &mut Attributes<'a>, key: u32, value: &'a [HANDLE]) -> ProcResult<()> {
    attrs
        .set(key as usize, value, "UpdateProcThreadAttribute")
        .map_err(|e| native(ProcErrorCode::LaunchFailed, e.operation, e.source))
}
fn launch_path(path: &Path) -> ProcResult<PathBuf> {
    let absolute = std::path::absolute(path)
        .map_err(|error| input("native launch path", &error.to_string()))?;
    let units: Vec<_> = absolute.as_os_str().encode_wide().collect();
    if units.len() < 248 {
        return Ok(absolute);
    }
    // Only prefix paths that Windows has normalized from plain syntax.
    let invalid = || input("native launch path", "a bounded drive or UNC path");
    let Some(Component::Prefix(prefix)) = absolute.components().next() else {
        return Err(invalid());
    };
    let (prefix, skip) = match prefix.kind() {
        Prefix::Disk(_) => (r"\\?\", 0),
        Prefix::UNC(..) => (r"\\?\UNC\", 2),
        Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(..) => ("", 0),
        Prefix::DeviceNS(_) | Prefix::Verbatim(_) => return Err(invalid()),
    };
    if prefix.len() + units.len() - skip >= 32767 {
        return Err(invalid());
    }
    let mut extended: Vec<_> = prefix.encode_utf16().collect();
    extended.extend(&units[skip..]);
    Ok(std::ffi::OsString::from_wide(&extended).into())
}

fn create_command(spec: Command, job: &Handle) -> ProcResult<Child> {
    let (image, env) = (spec.executable.as_os_str(), &spec.environment.entries);
    refuse_embedded_nul(image, &spec.cwd, &spec.arguments, env)
        .and_then(|()| refuse_batch_script(image))
        .map_err(|refused| input("native launch command", &refused.to_string()))?;
    let line = command_line(spec.executable.as_os_str(), &spec.arguments)?;
    let env = environment_block(&spec.environment.entries);
    // SAFETY: native startup POD starts zeroed; size and used fields are set below.
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    let mut inherited = prepare_stdio_handles(spec.mode, spec.stdio)?;
    if spec.mode.is_headless() {
        startup.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inherited[0].0;
        startup.StartupInfo.hStdOutput = inherited[1].0;
        startup.StartupInfo.hStdError = inherited[2].0;
    }
    inherited.extend(spec.capabilities);
    let jobs = [job.0];
    let handles: Vec<_> = inherited.iter().map(|h| h.0).collect();
    let mut attributes = Attributes::new(
        if inherited.is_empty() { 1 } else { 2 },
        "size process attributes",
        "initialize process attributes",
    )
    .map_err(|e| native(ProcErrorCode::LaunchFailed, e.operation, e.source))?;
    set_attr(&mut attributes, PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    if !handles.is_empty() {
        set_attr(&mut attributes, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    }
    startup.lpAttributeList = attributes.pointer();
    // SAFETY: native process output is POD; ownership is taken only on success.
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    let flags = CREATE_UNICODE_ENVIRONMENT
        | EXTENDED_STARTUPINFO_PRESENT
        | if spec.mode.is_headless() {
            CREATE_NO_WINDOW
        } else {
            CREATE_NEW_CONSOLE
        };
    let application = wide(launch_path(&spec.executable)?.as_os_str());
    let cwd = wide(launch_path(&spec.cwd)?.as_os_str());
    let create = |flags, info: &mut PROCESS_INFORMATION| {
        // CreateProcessW may modify its command line, including on failure.
        let mut command_line = line.clone();
        // SAFETY: application/cwd/environment/argv and aligned attribute backing
        // storage live for the call. JOB_LIST is atomic creation membership. Only
        // the closed explicit stream/capability handle list is inherited.
        if unsafe {
            CreateProcessW(
                application.as_ptr(),
                command_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                i32::from(!handles.is_empty()),
                flags,
                env.as_ptr().cast(),
                cwd.as_ptr(),
                &startup.StartupInfo,
                info,
            )
        } == 0
        {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    };
    let creation = match create(flags | CREATE_BREAKAWAY_FROM_JOB, &mut info) {
        Err(cause) if cause.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            // A compatible enclosing job can deny breakaway while permitting
            // nesting. Keep our atomic JOB_LIST and exact handle inheritance;
            // never create an uncontained child or modify the enclosing job.
            create(flags, &mut info)
        }
        outcome => outcome,
    };
    creation.map_err(|cause| {
        native(
            ProcErrorCode::LaunchFailed,
            "CreateProcessW atomic job assignment",
            cause,
        )
    })?;
    // Ownership immediately leaves raw PROCESS_INFORMATION. No fallible query
    // occurs before the caller stores this Child in its retained arena slot.
    let _thread = Handle(info.hThread);
    Ok(Child {
        pin: Handle(info.hProcess),
        identity: None,
        pid: ProcessId(info.dwProcessId),
    })
}

#[cfg(test)]
#[test]
fn batch_scripts_and_embedded_nuls_are_refused_before_creation() {
    for image in [r"C:\tools\RUN.CMD. ", "C:\\run.bat\0.exe"] {
        let command = Command {
            executable: image.into(),
            arguments: vec!["\"&whoami".into()],
            environment: Environment { entries: vec![] },
            stdio: StandardIo {
                stdin: None,
                stdout: None,
                stderr: None,
            },
            mode: LaunchMode::Headless,
            cwd: std::env::temp_dir(),
            capabilities: vec![],
        };
        let refused = create_command(command, &Handle(ptr::null_mut())).err();
        assert!(
            refused.is_some_and(|e| e.code == ProcErrorCode::InvalidInput),
            "{image:?}"
        );
    }
}
