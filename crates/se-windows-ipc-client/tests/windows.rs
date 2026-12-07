//! Development checks for the three public surfaces on native Windows. Each
//! fixture builds its own protected directory or pipe with an explicit
//! descriptor, so the result does not depend on the machine's defaults.
#![cfg(windows)]
use se_windows_ipc_client::{
    ErrorKind, PrivateStateDir, connect_pipe, observe_self_process, verify_connected_pipe,
};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::Write,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};
use windows_sys::Win32::{
    Foundation::{INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, RevertToSelf, SECURITY_ATTRIBUTES,
        SECURITY_IMPERSONATION_LEVEL, SecurityIdentification, SecurityImpersonation,
        SetFileSecurityW, SetKernelObjectSecurity, TOKEN_QUERY, TokenImpersonationLevel,
    },
    Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, PIPE_ACCESS_DUPLEX, READ_CONTROL,
        ReadFile, WRITE_DAC,
    },
    System::{
        Pipes::{
            CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

type Check = Result<(), Box<dyn std::error::Error>>;

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

/// A LocalFree-owned security descriptor parsed from SDDL.
struct Descriptor(*mut std::ffi::c_void);
impl Descriptor {
    fn parse(sddl: &str) -> Result<Self, std::io::Error> {
        let text = wide(OsStr::new(sddl));
        let mut raw = ptr::null_mut();
        // SAFETY: terminated SDDL and writable LocalFree-owned output.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self(raw))
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: this allocation came from the SDDL conversion above.
        unsafe { LocalFree(self.0) };
    }
}

/// A name no other fixture in this run, or any concurrent run, is using.
fn unique(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "{prefix}-{}-{clock}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn user_sid() -> Result<String, Box<dyn std::error::Error>> {
    Ok(observe_self_process()?.owner_sid().to_owned())
}

/// Set the owner of `path`, and its DACL too when `sddl` has one (`D:`). A
/// `D:P` DACL is also protected from inheritance.
fn secure(path: &Path, sddl: &str) -> Check {
    let descriptor = Descriptor::parse(sddl)?;
    let name = wide(path.as_os_str());
    let information = OWNER_SECURITY_INFORMATION
        | if sddl.contains("D:") {
            DACL_SECURITY_INFORMATION
        } else {
            0
        }
        | if sddl.contains("D:P") {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            0
        };
    // SAFETY: terminated path and a valid descriptor retained for the call.
    if unsafe { SetFileSecurityW(name.as_ptr(), information, descriptor.0) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// A fresh directory protected for the current user and the local system
/// account, with one inheriting file named `token`.
struct StateHome(PathBuf);
impl StateHome {
    fn new(extra_ace: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let sid = user_sid()?;
        let path = std::env::temp_dir().join(unique("se-ipc-client"));
        std::fs::create_dir(&path)?;
        let home = Self(path);
        secure(
            &home.0,
            &format!("O:{sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid}){extra_ace}"),
        )?;
        std::fs::write(home.0.join("token"), b"synthetic-secret")?;
        // Only the owner is set; the file keeps the ACEs it inherited.
        secure(&home.0.join("token"), &format!("O:{sid}"))?;
        Ok(home)
    }
}
impl Drop for StateHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn kind<T>(result: Result<T, se_windows_ipc_client::Error>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

#[test]
fn self_observation_names_this_process_and_its_mapped_image() -> Check {
    let observed = observe_self_process()?;
    assert_eq!(observed.pid(), std::process::id());
    assert!(observed.owner_sid().starts_with("S-1-"));
    assert_ne!(observed.creation_filetime(), 0);
    assert!(!observed.image_path_utf16().is_empty());
    assert!(observed.image_file().metadata()?.len() > 0);
    let again = observe_self_process()?;
    assert_eq!(again.creation_filetime(), observed.creation_filetime());
    assert!(observed.into_image_file().metadata()?.is_file());
    Ok(())
}

#[test]
fn a_private_directory_reads_bounded_inheriting_files() -> Check {
    let home = StateHome::new("")?;
    let directory = PrivateStateDir::open(&home.0)?;
    assert_eq!(
        &directory.read_leaf_bounded("token", 64)?[..],
        b"synthetic-secret"
    );
    assert_eq!(
        &directory.read_leaf_bounded("token", 16)?[..],
        b"synthetic-secret"
    );
    assert_eq!(
        kind(directory.read_leaf_bounded("token", 15)),
        Some(ErrorKind::Oversized)
    );
    assert_eq!(
        kind(directory.read_leaf_bounded("missing", 64)),
        Some(ErrorKind::Absent)
    );
    for leaf in [
        "",
        ".",
        "..",
        r"a\b",
        "a/b",
        "token:stream",
        "token.",
        "token ",
        "tok*",
        "tok?",
        "a|b",
        "a<b",
        "a\u{1}b",
    ] {
        assert_eq!(
            kind(directory.read_leaf_bounded(leaf, 64)),
            Some(ErrorKind::InvalidInput),
            "{leaf:?}"
        );
    }
    std::fs::create_dir(home.0.join("nested"))?;
    assert_eq!(
        kind(directory.read_leaf_bounded("nested", 64)),
        Some(ErrorKind::SecurityRefusal)
    );
    std::fs::hard_link(home.0.join("token"), home.0.join("second"))?;
    assert_eq!(
        kind(directory.read_leaf_bounded("token", 64)),
        Some(ErrorKind::SecurityRefusal)
    );
    Ok(())
}

#[test]
fn a_leaf_that_is_a_link_or_open_for_writing_is_not_read() -> Check {
    let home = StateHome::new("")?;
    let directory = PrivateStateDir::open(&home.0)?;
    std::fs::create_dir(home.0.join("nested"))?;
    junction(&home.0.join("junction"), &home.0.join("nested"))?;
    assert_eq!(
        kind(directory.read_leaf_bounded("junction", 64)),
        Some(ErrorKind::SecurityRefusal)
    );
    match std::os::windows::fs::symlink_file(home.0.join("token"), home.0.join("link")) {
        Ok(()) => assert_eq!(
            kind(directory.read_leaf_bounded("link", 64)),
            Some(ErrorKind::SecurityRefusal)
        ),
        // Creating a file symlink needs a privilege a standard user may lack.
        Err(error) if error.raw_os_error() == Some(1314) => {
            eprintln!("file symlink leaf NOT RUN: this account cannot create symlinks")
        }
        Err(error) => return Err(error.into()),
    }
    let writer = OpenOptions::new().write(true).open(home.0.join("token"))?;
    assert_eq!(
        kind(directory.read_leaf_bounded("token", 64)),
        Some(ErrorKind::Unreadable)
    );
    drop(writer);
    assert_eq!(
        &directory.read_leaf_bounded("token", 64)?[..],
        b"synthetic-secret"
    );
    Ok(())
}

#[test]
fn an_ancestor_junction_owned_by_this_user_is_followed() -> Check {
    let home = StateHome::new("")?;
    let parent = home.0.parent().ok_or("fixture has no parent")?;
    let link = parent.join(unique("se-ipc-client-junction"));
    junction(&link, parent)?;
    let leaf = home.0.file_name().ok_or("fixture has no name")?;
    let opened = PrivateStateDir::open(&link.join(leaf));
    // Removes the junction itself, never what it points to.
    std::fs::remove_dir(&link)?;
    assert_eq!(
        &opened?.read_leaf_bounded("token", 64)?[..],
        b"synthetic-secret"
    );
    Ok(())
}

#[test]
fn an_ancestor_junction_others_may_rewrite_is_not_followed() -> Check {
    let home = StateHome::new("")?;
    let sid = user_sid()?;
    let parent = home.0.parent().ok_or("fixture has no parent")?;
    let leaf = home.0.file_name().ok_or("fixture has no name")?;
    let mut verdicts = Vec::new();
    // Everyone may rewrite the link's attributes, then only its children.
    for grant in ["(A;;0x00000100;;;WD)", "(A;OICIIO;FA;;;WD)"] {
        let link = parent.join(unique("se-ipc-client-junction"));
        junction(&link, parent)?;
        let dacl = format!("D:P(A;;FA;;;{sid})(A;;FA;;;SY){grant}");
        let opened = secure_link(&link, &dacl).map(|()| PrivateStateDir::open(&link.join(leaf)));
        // Removes the junction itself, never what it points to.
        std::fs::remove_dir(&link)?;
        verdicts.push(kind(opened?));
    }
    assert_eq!(verdicts, [Some(ErrorKind::SecurityRefusal), None]);
    Ok(())
}

/// Replace the protected DACL of the link `link` itself, never its target.
fn secure_link(link: &Path, dacl: &str) -> Check {
    let descriptor = Descriptor::parse(dacl)?;
    let handle = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(link)?;
    // SAFETY: retained link handle and a valid descriptor retained for the call.
    if unsafe {
        SetKernelObjectSecurity(
            handle.as_raw_handle(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor.0,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// A directory junction at `link` pointing to `target`.
fn junction(link: &Path, target: &Path) -> Check {
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()?;
    if !made.status.success() {
        return Err(format!(
            "mklink /J failed: {}",
            String::from_utf8_lossy(&made.stderr)
        )
        .into());
    }
    Ok(())
}

#[test]
fn directories_that_are_absent_shared_or_relative_are_refused_distinctly() -> Check {
    let home = StateHome::new("")?;
    assert_eq!(
        kind(PrivateStateDir::open(&home.0.join("missing"))),
        Some(ErrorKind::Absent)
    );
    assert_eq!(
        kind(PrivateStateDir::open(Path::new("relative"))),
        Some(ErrorKind::InvalidInput)
    );
    let shared = StateHome::new("(A;OICI;FR;;;WD)")?;
    assert_eq!(
        kind(PrivateStateDir::open(&shared.0)),
        Some(ErrorKind::SecurityRefusal)
    );
    let inheriting = home.0.join("inheriting");
    std::fs::create_dir(&inheriting)?;
    assert_eq!(
        kind(PrivateStateDir::open(&inheriting)),
        Some(ErrorKind::SecurityRefusal)
    );
    Ok(())
}

/// A server end of a fresh local pipe with the given DACL, and a client end
/// connected through the crate's [`connect_pipe`].
fn pipe(dacl: &str) -> Result<(OwnedHandle, File), Box<dyn std::error::Error>> {
    pipe_with(dacl, |name| Ok(connect_pipe(OsStr::new(name))?))
}

/// As [`pipe`], with the client end opened by `connect`.
fn pipe_with(
    dacl: &str,
    connect: impl FnOnce(&str) -> Result<File, Box<dyn std::error::Error>>,
) -> Result<(OwnedHandle, File), Box<dyn std::error::Error>> {
    let sid = user_sid()?;
    let descriptor = Descriptor::parse(&format!("O:{sid}D:P{dacl}"))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name = format!(r"\\.\pipe\{}", unique("se-ipc-client-test"));
    let wide_name = wide(OsStr::new(&name));
    // SAFETY: terminated name and security attributes retained for the call.
    let raw = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            &attributes,
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: a successful CreateNamedPipeW returned one owned handle.
    let server = unsafe { OwnedHandle::from_raw_handle(raw) };
    let client = connect(&name)?;
    Ok((server, client))
}

#[test]
fn an_owner_only_pipe_proves_its_live_server() -> Check {
    let sid = user_sid()?;
    let (_server, client) = pipe(&format!("(A;;GA;;;{sid})"))?;
    let verified = verify_connected_pipe(client.as_handle(), std::process::id())?;
    let this = observe_self_process()?;
    assert_eq!(verified.pid(), this.pid());
    assert_eq!(verified.owner_sid(), this.owner_sid());
    assert_eq!(verified.creation_filetime(), this.creation_filetime());
    assert_eq!(verified.image_path_utf16(), this.image_path_utf16());
    assert!(verified.try_clone_image_file()?.metadata()?.len() > 0);
    assert!(verified.is_still_live()?);
    assert_eq!(
        kind(verify_connected_pipe(
            client.as_handle(),
            std::process::id().wrapping_add(4)
        )),
        Some(ErrorKind::Changed)
    );
    Ok(())
}

#[test]
fn a_server_end_cannot_prove_itself() -> Check {
    let sid = user_sid()?;
    let (server, _client) = pipe(&format!("(A;;GA;;;{sid})"))?;
    assert_eq!(
        kind(verify_connected_pipe(
            server.as_handle(),
            std::process::id()
        )),
        Some(ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn a_pipe_whose_grant_is_marked_inherited_is_refused() -> Check {
    let sid = user_sid()?;
    let (_server, client) = pipe(&format!("(A;ID;GA;;;{sid})"))?;
    assert_eq!(
        kind(verify_connected_pipe(
            client.as_handle(),
            std::process::id()
        )),
        Some(ErrorKind::SecurityRefusal)
    );
    Ok(())
}

#[test]
fn a_pipe_that_also_grants_the_system_account_is_refused() -> Check {
    let sid = user_sid()?;
    let (_server, client) = pipe(&format!("(A;;GA;;;{sid})(A;;GA;;;SY)"))?;
    assert_eq!(
        kind(verify_connected_pipe(
            client.as_handle(),
            std::process::id()
        )),
        Some(ErrorKind::SecurityRefusal)
    );
    Ok(())
}

/// The impersonation level the server end obtains from its connected client.
fn impersonation_level(
    server: &OwnedHandle,
    client: &mut File,
) -> Result<SECURITY_IMPERSONATION_LEVEL, Box<dyn std::error::Error>> {
    // A server may impersonate only after reading from the pipe.
    client.write_all(b"x")?;
    let (mut byte, mut read) = (0u8, 0u32);
    // SAFETY: connected synchronous server end, one writable byte and count.
    if unsafe {
        ReadFile(
            server.as_raw_handle(),
            &mut byte,
            1,
            &mut read,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: connected server end that has read client data; impersonation
    // applies to this test thread only and is reverted below.
    if unsafe { ImpersonateNamedPipeClient(server.as_raw_handle()) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let level = (|| -> Result<SECURITY_IMPERSONATION_LEVEL, Box<dyn std::error::Error>> {
        let mut token = ptr::null_mut();
        // SAFETY: this thread's pseudo handle, query access, writable output;
        // `OpenAsSelf` reads the token with the process's own identity.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: a successful OpenThreadToken transferred one owned handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let (mut level, mut length): (SECURITY_IMPERSONATION_LEVEL, u32) = (0, 0);
        // SAFETY: query-capable token and an exactly sized writable output.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenImpersonationLevel,
                (&mut level as *mut SECURITY_IMPERSONATION_LEVEL).cast(),
                size_of::<SECURITY_IMPERSONATION_LEVEL>() as u32,
                &mut length,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(level)
    })();
    // SAFETY: ends this thread's impersonation started above.
    if unsafe { RevertToSelf() } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    level
}

/// Fails on a client opened without `SECURITY_SQOS_PRESENT |
/// SECURITY_IDENTIFICATION`: the server then impersonates it fully.
#[test]
fn a_connected_client_caps_the_server_at_identification() -> Check {
    let sid = user_sid()?;
    let dacl = format!("(A;;GA;;;{sid})");
    let (server, mut client) = pipe(&dacl)?;
    assert_eq!(
        impersonation_level(&server, &mut client)?,
        SecurityIdentification,
        "the pipe server could impersonate a connect_pipe client"
    );
    // The hole connect_pipe closes: a plain open grants full impersonation.
    let (server, mut client) = pipe_with(&dacl, |name| {
        Ok(OpenOptions::new().read(true).write(true).open(name)?)
    })?;
    assert_eq!(
        impersonation_level(&server, &mut client)?,
        SecurityImpersonation
    );
    Ok(())
}

#[test]
fn connect_pipe_reaches_only_the_local_pipe_namespace() -> Check {
    for name in [
        r"\\.\pipe\",
        r"\\.\pipe\..\C:\Windows\win.ini",
        r"\\.\pipe\a\.\b",
        r"\\.\pipe\.. \C:\Windows\win.ini",
        r"\\.\pipe\name.",
        r"\\.\pipe\name ",
        r"\\.\pipe\a/b",
        r"\\server\pipe\name",
        r"\\?\pipe\name",
        r"C:\Windows\win.ini",
    ] {
        assert_eq!(
            kind(connect_pipe(OsStr::new(name))),
            Some(ErrorKind::InvalidInput),
            "{name}"
        );
    }
    let absent = format!(r"\\.\PIPE\{}", unique("se-ipc-client-absent"));
    assert_eq!(
        kind(connect_pipe(OsStr::new(&absent))),
        Some(ErrorKind::Absent)
    );
    Ok(())
}
