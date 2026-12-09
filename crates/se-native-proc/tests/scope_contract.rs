//! Linux background-lifetime admission contracts that need neither a systemd
//! user manager nor any change to this host: identity validation, launcher
//! pinning, and refusals asserted by their exact cause.
#![cfg(target_os = "linux")]

use se_native_proc::user_manager::linux as user_manager;
use std::{
    error::Error,
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

type Check = Result<(), Box<dyn Error>>;

/// A 32-character lowercase hexadecimal unit nonce, the only shape accepted.
fn nonce() -> &'static str {
    "0123456789abcdef0123456789abcdef"
}

fn unit() -> String {
    format!("se-runtime-{}.scope", nonce())
}

fn effective_uid() -> Result<u32, Box<dyn Error>> {
    Ok(fs::metadata("/proc/self")?.uid())
}

fn cgroup_for(unit: &str, uid: u32) -> String {
    format!("/user.slice/user-{uid}.slice/user@{uid}.service/{unit}")
}

/// A process id that cannot name a live process on this host.
fn unused_pid() -> Result<u32, Box<dyn Error>> {
    for candidate in (400_000..400_512u32).rev() {
        if !Path::new(&format!("/proc/{candidate}")).exists() {
            return Ok(candidate);
        }
    }
    Err("no unused process id was found".into())
}

/// True when the unified cgroup v2 filesystem is mounted at the fixed kernel
/// location, the exact mount `scope_empty()` requires.
fn cgroup_mounted() -> bool {
    fs::read_to_string("/proc/self/mountinfo").is_ok_and(|text| {
        text.lines()
            .any(|line| line.contains(" /sys/fs/cgroup ") && line.contains(" - cgroup2 "))
    })
}

/// True when the current account's systemd linger marker would pass the
/// product's own administrator-protection checks, so this file can predict
/// which exact verification refusal is reachable on the host.
fn lingering_enabled() -> Result<bool, Box<dyn Error>> {
    // SAFETY: immutable native owner query, independent of process environment.
    let uid = unsafe { libc::geteuid() };
    let mut storage = vec![0u8; 65536];
    // SAFETY: native passwd output is initialized by the reentrant lookup below.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: reentrant native lookup; `storage` is retained for the call and
    // `entry` is initialized zeroed for the native writer.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            storage.as_mut_ptr().cast(),
            storage.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() || entry.pw_name.is_null() {
        return Ok(false);
    }
    // SAFETY: successful getpwuid_r returns a terminated name in `storage`.
    let account = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }
        .to_str()?
        .to_owned();
    if account.is_empty() || account.contains('/') || matches!(account.as_str(), "." | "..") {
        return Ok(false);
    }
    let protected = |path: &Path, want_dir: bool| -> bool {
        fs::symlink_metadata(path).is_ok_and(|meta| {
            let kind_ok = if want_dir {
                meta.is_dir()
            } else {
                meta.is_file()
            };
            !meta.file_type().is_symlink() && kind_ok && meta.uid() == 0 && meta.mode() & 0o022 == 0
        })
    };
    let directory = Path::new("/var/lib/systemd/linger");
    Ok(protected(directory, true) && protected(&directory.join(account), false))
}

#[test]
fn a_malformed_recorded_identity_is_refused_before_any_kernel_read() -> Check {
    let uid = effective_uid()?;
    let valid = unit();
    let group = cgroup_for(&valid, uid);
    let mut refused: Vec<(String, String, String)> = Vec::new();
    refused.push((
        "unit without the runtime prefix".into(),
        "runtime-x.scope".into(),
        group.clone(),
    ));
    refused.push((
        "unit without the scope suffix".into(),
        "se-runtime-x".into(),
        group.clone(),
    ));
    refused.push((
        "unit nonce one character short".into(),
        format!("se-runtime-{}.scope", &nonce()[..31]),
        group.clone(),
    ));
    refused.push((
        "unit nonce one character long".into(),
        format!("se-runtime-{}0.scope", nonce()),
        group.clone(),
    ));
    refused.push((
        "unit nonce that is not lowercase hex".into(),
        format!("se-runtime-{}.scope", nonce().to_uppercase()),
        group.clone(),
    ));
    refused.push((
        "cgroup of another account".into(),
        valid.clone(),
        cgroup_for(&valid, uid + 1),
    ));
    refused.push((
        "cgroup outside the user manager".into(),
        valid.clone(),
        format!("/user.slice/{valid}"),
    ));
    refused.push((
        "cgroup that does not end in its own unit".into(),
        valid.clone(),
        format!("/user.slice/user-{uid}.slice/user@{uid}.service/other.scope"),
    ));
    refused.push((
        "cgroup traversing above itself".into(),
        valid.clone(),
        format!("/user.slice/user-{uid}.slice/../{valid}"),
    ));
    for (label, rejected_unit, rejected_group) in refused {
        let error = user_manager::scope_empty(&rejected_unit, &rejected_group)
            .err()
            .ok_or_else(|| format!("{label} was accepted"))?;
        assert_eq!(
            error, "recorded native cgroup identity is invalid",
            "{label} was refused for the wrong reason: {error}"
        );
    }
    Ok(())
}

#[test]
fn an_absent_recorded_scope_reports_empty_only_with_a_cgroup_mount() -> Check {
    let uid = effective_uid()?;
    let recorded = unit();
    let group = cgroup_for(&recorded, uid);
    let outcome = user_manager::scope_empty(&recorded, &group);
    match (cgroup_mounted(), outcome) {
        // A scope that was never created has no kernel tasks, so it is empty.
        (true, Ok(empty)) => assert!(
            empty,
            "a recorded scope that never existed was reported populated"
        ),
        (true, Err(error)) => panic!("the cgroup mount is present but the read failed: {error}"),
        (false, Ok(empty)) => {
            panic!("a verdict of {empty} was returned with no cgroup mount at all")
        }
        (false, Err(_)) => {}
    }
    Ok(())
}

#[test]
fn admission_refuses_a_pid_whose_proc_entry_is_absent() -> Check {
    // Admission reads the inherited placement before it touches the pin or the
    // manager, so any usable descriptor stands in here and nothing is created.
    let pin = fs::File::open("/proc/self/status")?;
    let absent = unused_pid()?;
    // A pid with no /proc entry never reaches the login-scope verdict: the
    // refusal witnesses the absent cgroup fact itself, so the expected cause
    // is the same read the product performs.
    let expected = fs::read_to_string(format!("/proc/{absent}/cgroup"))
        .err()
        .map(|error| error.to_string())
        .ok_or("the supposedly unused pid has a readable cgroup file")?;
    let error = user_manager::admit(&pin, absent, Instant::now() + Duration::from_secs(1))
        .err()
        .ok_or("admission accepted a process that does not exist")?;
    assert_eq!(
        error, expected,
        "admission refused pid {absent} for a different reason"
    );
    Ok(())
}

#[test]
fn the_launcher_pin_attaches_to_a_live_process_and_refuses_a_dead_one() -> Check {
    let live = i32::try_from(std::process::id())?;
    let pinned = user_manager::pin_launcher(live)?;
    assert!(
        pinned.metadata().is_ok(),
        "the pinned descriptor is not a usable process descriptor"
    );
    let absent = i32::try_from(unused_pid()?)?;
    let error = user_manager::pin_launcher(absent)
        .err()
        .ok_or("pinning a process that does not exist succeeded")?;
    assert!(
        error.contains("launcher pin"),
        "the refusal does not name the launcher pin: {error}"
    );
    Ok(())
}

#[test]
fn verification_refuses_a_scope_the_process_does_not_occupy() -> Check {
    let uid = effective_uid()?;
    let recorded = unit();
    let group = cgroup_for(&recorded, uid);
    // verify() checks the account's linger marker before the scope, so the
    // exact refusal depends on the host: without lingering the account-level
    // refusal is the only reachable one and the scope check is never hit.
    let error = user_manager::verify(
        &recorded,
        nonce(),
        &group,
        std::process::id(),
        Instant::now() + Duration::from_secs(1),
    )
    .err()
    .ok_or("verification accepted a scope this process does not occupy")?;
    if lingering_enabled()? {
        assert_eq!(
            error, "The exact runtime is outside its admitted user scope",
            "the scope check refused for a different reason"
        );
    } else {
        assert_eq!(
            error, "Lingering is not enabled for this account",
            "verification refused for a different reason without lingering"
        );
    }
    Ok(())
}
