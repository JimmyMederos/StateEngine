//! Verify the server end of a connected local pipe and keep it pinned.
use crate::{
    Error, ErrorKind,
    process::{self, ProcessFacts},
    security,
};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE},
    Storage::FileSystem::SECURITY_IDENTIFICATION,
    System::{
        Pipes::{GetNamedPipeInfo, GetNamedPipeServerProcessId, PIPE_SERVER_END},
        Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE},
    },
};

type Result<T> = std::result::Result<T, Error>;

/// The proved server of a connected pipe. Its process stays pinned by a handle
/// held inside this value, so its ID cannot be reused while it is alive.
#[derive(Debug)]
pub struct VerifiedPipeServer {
    facts: ProcessFacts,
    process: OwnedHandle,
}

/// Open the client end of the local named pipe `name` (`\\.\pipe\...`) for
/// reading and writing, then hand it to [`verify_connected_pipe`].
///
/// The open sets `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: the server
/// can query who connected but never impersonate this process, which a plain
/// `OpenOptions::open` would let any process serving the name do before
/// verification runs. Only the local pipe namespace is accepted.
pub fn connect_pipe(name: &OsStr) -> Result<File> {
    const OPERATION: &str = "connect to local pipe";
    const LOCAL: &str = r"\\.\pipe\";
    // Win32 maps `/` to `\`, collapses `.`/`..` and trims trailing dots and
    // spaces (`.. ` is `..`), so such components could leave the namespace.
    let local = name.to_str().is_some_and(|text| {
        text.get(..LOCAL.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(LOCAL))
            && !text.contains(['/', '\0'])
            && text.get(LOCAL.len()..).is_some_and(|rest| {
                rest.split('\\')
                    .all(|part| !part.is_empty() && !part.ends_with(['.', ' ']))
            })
    });
    if !local {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            r"a local pipe name of the form \\.\pipe\NAME is required",
        ));
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(name)
        .map_err(|cause| {
            let kind = match cause.kind() {
                io::ErrorKind::NotFound => ErrorKind::Absent,
                _ => ErrorKind::Unreadable,
            };
            Error::with_source(kind, OPERATION, cause)
        })
}

/// Verify the connected client end `pipe` of a local named pipe:
///
/// - the pipe is owned by the current user and its protected DACL grants the
///   current user alone (not even the local system account);
/// - its server process ID is `expected_pid`;
/// - that process runs as the current user, is alive, and its image path names
///   the very executable file the kernel mapped to start it.
///
/// What this proves is the pipe's protection and the identity of whichever
/// process serves it. The caller establishes provenance: it opens the client
/// end itself, by the pipe name it expects, and passes the process ID it
/// expects from the same source. It then compares the returned creation time
/// and image with what it expects of that server, for example a recorded birth
/// or an executable hash, and may recheck [`VerifiedPipeServer::is_still_live`]
/// after hashing.
pub fn verify_connected_pipe(
    pipe: BorrowedHandle<'_>,
    expected_pid: u32,
) -> Result<VerifiedPipeServer> {
    require_client_end(pipe)?;
    security::verify_owner_only_pipe(pipe.as_raw_handle())?;
    let mut pid = 0;
    // SAFETY: borrowed connected pipe handle and writable ID output.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(security::last(
            ErrorKind::Unreadable,
            "read pipe server process ID",
        ));
    }
    if pid != expected_pid {
        return Err(Error::new(
            ErrorKind::Changed,
            "the pipe server is not the expected process",
        ));
    }
    let process = open_process(pid)?;
    // SAFETY: `process` is a query-capable handle held for this call.
    let facts = unsafe { process::observe(process.as_raw_handle(), pid) }
        .map_err(|cause| classify(&process, cause))?;
    let server = VerifiedPipeServer { facts, process };
    if !server.is_still_live()? {
        return Err(Error::new(
            ErrorKind::Changed,
            "the pipe server exited during verification",
        ));
    }
    Ok(server)
}

/// A server end also reports a "server" process ID, its own, so it could prove
/// itself; only a client end is accepted.
fn require_client_end(pipe: BorrowedHandle<'_>) -> Result<()> {
    let mut flags = 0;
    // SAFETY: borrowed pipe handle and one writable flags output; the other
    // outputs are optional and passed as null.
    if unsafe {
        GetNamedPipeInfo(
            pipe.as_raw_handle(),
            &mut flags,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(security::last(ErrorKind::Unreadable, "read pipe end"));
    }
    if flags & PIPE_SERVER_END != 0 {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "a client end of the pipe is required, not its server end",
        ));
    }
    Ok(())
}

const ACCESS_DENIED: &str = "access denied inspecting the pipe server process; the client and server may run under different Windows accounts, privilege levels or sessions. Run the client as the same account and privilege level as the server, for example both elevated or both not";

/// A failed read of the pinned server is a changed server if the process has
/// exited, and an account or privilege mismatch if access was denied. Any
/// other failure stays as it was; it never proves the server exited.
fn classify(process: &OwnedHandle, cause: Error) -> Error {
    // SAFETY: `process` is a retained synchronize-capable handle.
    if unsafe { process::is_live(process.as_raw_handle()) }.is_ok_and(|live| !live) {
        let operation = cause.operation();
        return cause.reclassify(ErrorKind::Changed, operation);
    }
    denied(cause)
}

fn denied(cause: Error) -> Error {
    const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
    let code = cause.raw_os_error();
    if code == Some(ERROR_ACCESS_DENIED as i32) || code == Some(STATUS_ACCESS_DENIED) {
        let kind = cause.kind();
        return cause.reclassify(kind, ACCESS_DENIED);
    }
    cause
}

fn open_process(pid: u32) -> Result<OwnedHandle> {
    const OPERATION: &str = "open pipe server process";
    // SAFETY: query and synchronize rights only; the handle is not inherited.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        let cause = io::Error::last_os_error();
        // A process ID that can no longer be opened belonged to a server that
        // is gone; it does not prove the ID is unused.
        let kind = if cause.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            ErrorKind::Changed
        } else {
            ErrorKind::Unreadable
        };
        return Err(denied(Error::with_source(kind, OPERATION, cause)));
    }
    // SAFETY: a successful OpenProcess transferred one owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

impl VerifiedPipeServer {
    /// The server owner's SID, in `S-1-...` form.
    pub fn owner_sid(&self) -> &str {
        &self.facts.owner_sid
    }
    /// The server process ID.
    pub fn pid(&self) -> u32 {
        self.facts.pid
    }
    /// The server's exact creation time, in 100-nanosecond FILETIME units.
    pub fn creation_filetime(&self) -> u64 {
        self.facts.creation_filetime
    }
    /// The server's full image path in UTF-16, without a terminating NUL.
    pub fn image_path_utf16(&self) -> &[u16] {
        &self.facts.image_path_utf16
    }
    /// The open executable file the kernel mapped to start the server.
    pub fn image_file(&self) -> &File {
        &self.facts.image_file
    }
    /// A second handle to the server's mapping-verified executable file.
    pub fn try_clone_image_file(&self) -> io::Result<File> {
        self.facts.image_file.try_clone()
    }
    /// Whether the pinned server process is still running, for example after
    /// hashing its image. Only a signalled process handle reads as exited.
    pub fn is_still_live(&self) -> Result<bool> {
        // SAFETY: `self.process` is a retained synchronize-capable handle.
        unsafe { process::is_live(self.process.as_raw_handle()) }
    }
}
