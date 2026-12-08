//! Container seccomp profiles commonly deny newer syscalls with `EPERM` rather
//! than `ENOSYS`. A real kernel filter on one thread proves workspace writes
//! fall back to `fstatat`/`openat` instead of refusing every write.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use se_source_watch::NativeSourceRoot;
use std::{error::Error, fs};

type Judged = Result<(), Box<dyn Error>>;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

fn statement(code: u32, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

fn equals(k: u32, jt: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf: 0,
        k,
    }
}

/// Deny `statx` and `openat2` with `EPERM` on the calling thread only.
fn deny_new_stat_syscalls_on_this_thread() -> std::io::Result<()> {
    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let ret = libc::BPF_RET | libc::BPF_K;
    let deny = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);
    let mut filter = [
        statement(load, 4),
        equals(AUDIT_ARCH, 1),
        statement(ret, libc::SECCOMP_RET_KILL_PROCESS),
        statement(load, 0),
        equals(libc::SYS_statx as u32, 2),
        equals(libc::SYS_openat2 as u32, 1),
        statement(ret, libc::SECCOMP_RET_ALLOW),
        statement(ret, deny),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: no_new_privs only restricts this thread's future privilege gains.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a valid, fully initialized BPF program that outlives this call;
    // without SECCOMP_FILTER_FLAG_TSYNC it binds only the calling thread.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &program as *const libc::sock_fprog,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn filtered_statx_errno() -> Option<i32> {
    // SAFETY: zeroed POD output buffer; "/" is a NUL-terminated literal.
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: valid path, flags and writable buffer for this synchronous call.
    let rc = unsafe { libc::statx(libc::AT_FDCWD, c"/".as_ptr(), 0, 0, &mut stx) };
    (rc < 0).then(|| std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

const CHILD: &str = "SE_SECCOMP_WRITE_CHILD_ROOT";
const NAME: &str = "workspace_writes_fall_back_when_seccomp_denies_statx_with_eperm";

/// Child half: the filter lands before this process's first `statx`, as in a
/// container, so std's own one-time `statx` probe also sees the denial.
fn filtered_writes(root: &std::path::Path) -> Result<(), String> {
    deny_new_stat_syscalls_on_this_thread().map_err(|e| format!("seccomp: {e}"))?;
    if filtered_statx_errno() != Some(libc::EPERM) {
        return Err("the filter did not deny statx".into());
    }
    let source = NativeSourceRoot::open(root).map_err(|e| format!("open: {e}"))?;
    source
        .write_relative("nested/note.txt", b"v1")
        .map_err(|e| format!("create under seccomp: {e}"))?;
    source
        .write_relative("nested/note.txt", b"v2-updated")
        .map_err(|e| format!("replace under seccomp: {e}"))
}

#[test]
fn workspace_writes_fall_back_when_seccomp_denies_statx_with_eperm() -> Judged {
    if let Some(root) = std::env::var_os(CHILD) {
        return Ok(filtered_writes(std::path::Path::new(&root))?);
    }
    let root = std::env::temp_dir().join(format!(
        "se-write-seccomp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    fs::create_dir(&root)?;
    // One test thread: libtest then skips its parallelism probe, whose cgroup
    // reads would otherwise make std cache statx as present before the filter.
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", NAME, "--nocapture"])
        .env(CHILD, &root)
        .env("RUST_TEST_THREADS", "1")
        .output();
    let written = fs::read(root.join("nested/note.txt"));
    let cleanup = fs::remove_dir_all(&root);
    let child = child?;
    assert!(
        child.status.success(),
        "filtered child failed: {}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert_eq!(written?, b"v2-updated");
    cleanup?;
    Ok(())
}
