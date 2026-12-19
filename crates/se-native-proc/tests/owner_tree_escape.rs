//! A managed Linux agent tree stays recognizable to the owner probe wherever
//! the kernel or the host witnessed it, and the probe refuses rather than
//! reporting "outside" when it cannot read what it needs.
//!
//! Tracked groups: a member double-forks into its own session, so its
//! ancestry, session and group no longer reach the recorded root. Without
//! retained history it is unrecognizable, which is the documented bound; once
//! the host retained it as a witnessed member, it and its descendants stay
//! inside the tree.
//!
//! Cgroups: membership compares kernel objects, not path text, so a
//! sub-cgroup is inside, a sibling whose name extends the recorded one is not,
//! and a recorded cgroup that changed or cannot be read refuses.
#![cfg(target_os = "linux")]
use se_proc::*;
use std::{
    fs,
    io::{self, BufRead, BufReader},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";
const OUTSIDE: [AgentTreeBasis; 0] = [];

fn identity(pid: u32) -> Check<ProcessIdentity> {
    match read_process(MachineId::new("owner-tree-escape")?, ProcessId(pid))
        .map_err(|e| format!("{e:?}"))?
    {
        ProcessRead::Present(live) => Ok(live.identity),
        other => Err(format!("process {pid} is not live: {other:?}").into()),
    }
}

/// `(parent, group, session)` from this process's native stat line.
fn relations(pid: u32) -> Check<(u32, u32, u32)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let after = stat.rfind(')').ok_or("malformed stat")? + 1;
    let fields: Vec<u32> = stat
        .get(after..)
        .ok_or("truncated stat")?
        .split_whitespace()
        .skip(1)
        .take(3)
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    match fields[..] {
        [parent, group, session] => Ok((parent, group, session)),
        _ => Err("truncated stat".into()),
    }
}

/// Every process this test started, stopped by exact birth on drop. Escaped
/// processes were reparented away from the test, so their new parent reaps
/// them; only direct children are reaped here.
#[derive(Default)]
struct Owned {
    children: Vec<Child>,
    escaped: Vec<ProcessIdentity>,
}
impl Drop for Owned {
    fn drop(&mut self) {
        for process in &self.escaped {
            if identity(process.pid.0).is_ok_and(|now| now.start == process.start) {
                // SAFETY: kill only sends a signal; the exact birth of this
                // test-started process was re-read immediately above.
                if unsafe { libc::kill(process.pid.0 as libc::pid_t, libc::SIGKILL) } != 0 {
                    eprintln!(
                        "stop escaped {}: {}",
                        process.pid.0,
                        io::Error::last_os_error()
                    );
                }
            }
        }
        for child in &mut self.children {
            if let Err(error) = child.kill().and_then(|()| child.wait().map(drop)) {
                eprintln!("stop owned child: {error}");
            }
        }
    }
}

fn sleeper(owned: &mut Owned, own_session: bool) -> Check<ProcessIdentity> {
    let mut command = Command::new("sleep");
    command.arg("60").stdin(Stdio::null());
    if own_session {
        // SAFETY: setsid is async-signal-safe and touches no parent state.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    } else {
        command.process_group(0);
    }
    let child = command.spawn()?;
    let pid = child.id();
    owned.children.push(child);
    identity(pid)
}

fn record(
    root: &ProcessIdentity,
    scope: ScopeIdentity,
    members: Option<Vec<ProcessIdentity>>,
) -> Check<ProcessRecord> {
    let (guarantee, entry) = match scope {
        ScopeIdentity::LinuxCgroup { .. } => (
            ContainmentGuarantee::KernelScope {
                explicit_breakaway: false,
            },
            EntryMethod::LinuxClone3,
        ),
        _ => (
            ContainmentGuarantee::Uncontained {
                reason: UncontainedReason::NoDelegation,
            },
            EntryMethod::LinuxProcessGroup,
        ),
    };
    Ok(ProcessRecord {
        format_version: 1,
        lifecycle: LifecycleId::from_parts(1_700_000_000_000, [0x4d; 10])?,
        host: HostInstanceId([0x4d; 16]),
        owner: root.clone(),
        generation: GenerationId::new(1)?,
        root: root.clone(),
        macos_boot_session: None,
        scope,
        tracked_obligations: members.map(|members| TrackedObligations {
            members,
            escaped: true,
        }),
        guarantee,
        entry,
        state: LifecycleState::Running,
        ownership_release: None,
        exit_status: None,
        observed_at_unix_ns: 1,
        argv_sha256: [0; 32],
    })
}

fn bases(target: &ProcessIdentity, records: &[ProcessRecord]) -> Check<Vec<AgentTreeBasis>> {
    let observed = observe_owner(
        OwnerTarget::Process {
            pid: target.pid,
            start: &target.start,
        },
        records,
    )?;
    Ok(observed.agent_trees().iter().map(|m| m.basis).collect())
}

fn refusal(target: &ProcessIdentity, records: &[ProcessRecord]) -> Check<String> {
    match bases(target, records) {
        Ok(found) => Err(format!("unreadable scope read as {found:?}").into()),
        Err(error) => Ok(error.to_string()),
    }
}

// The outer shell becomes the recorded root. A short-lived inner shell starts
// the escapee in a new session and exits, so the escapee is reparented away
// from the root before the root reports ready. The escapee prints its own PID
// and the PID of one descendant.
const OUTER: &str = r#"sh -c "$1" sh "$2"; echo ready; exec sleep 60"#;
const INNER: &str = r#"setsid sh -c "$1" sh </dev/null &"#;
const ESCAPEE: &str =
    r#"echo $$; sleep 60 </dev/null >/dev/null 2>&1 & echo $!; exec >/dev/null 2>&1; wait"#;

fn escaped_tree(owned: &mut Owned) -> Check<(ProcessIdentity, ProcessIdentity, ProcessIdentity)> {
    let mut root = Command::new("sh")
        .args(["-c", OUTER, "sh", INNER, ESCAPEE])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let stdout = root.stdout.take().ok_or("root stdout missing")?;
    let root_pid = root.id();
    owned.children.push(root);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().take(3) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observed = Vec::new();
    let mut ready = false;
    for _ in 0..3 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("escape fixture timed out waiting for readiness".into());
        };
        let line = match rx.recv_timeout(remaining) {
            Ok(Ok(line)) => line,
            Ok(Err(error)) => return Err(error.into()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err("escape fixture timed out waiting for readiness".into());
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if line == "ready" {
            ready = true;
        } else {
            let pid = line.parse::<u32>()?;
            // Register each escaped process immediately before any further
            // fallible reads so Drop always stops every spawned PID.
            let process = identity(pid)?;
            owned.escaped.push(process.clone());
            observed.push(process);
        }
    }
    let (escapee, descendant) = match (observed.as_slice(), ready) {
        ([escapee, descendant], true) => (escapee.clone(), descendant.clone()),
        _ => return Err(format!("escape fixture printed {observed:?}, ready={ready}").into()),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while reaches(escapee.pid.0, root_pid)? {
        if Instant::now() >= deadline {
            return Err("escapee was not reparented away from the root".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok((identity(root_pid)?, escapee, descendant))
}

fn reaches(mut pid: u32, ancestor: u32) -> Check<bool> {
    while pid > 1 {
        if pid == ancestor {
            return Ok(true);
        }
        pid = relations(pid)?.0;
    }
    Ok(false)
}

/// A double-forked, session-escaped member is outside every ancestry, group
/// and session check. It is inside only when the record retains it as a
/// witnessed member, matched by exact birth and never by PID alone.
#[test]
fn escaped_member_is_inside_once_witnessed() -> Check {
    let mut owned = Owned::default();
    let (root, escapee, descendant) = escaped_tree(&mut owned)?;
    let (_, root_group, root_session) = relations(root.pid.0)?;
    let (_, group, session) = relations(escapee.pid.0)?;
    assert_eq!((group, session), (escapee.pid.0, escapee.pid.0));
    assert_ne!(group, root_group);
    assert_ne!(session, root_session);
    assert!(!reaches(escapee.pid.0, root.pid.0)?);
    assert!(!reaches(descendant.pid.0, root.pid.0)?);
    let scope = ScopeIdentity::LinuxTracked {
        process_group: root.pid,
        root: root.clone(),
    };

    let unwitnessed = [record(&root, scope.clone(), None)?];
    assert_eq!(bases(&root, &unwitnessed)?, [AgentTreeBasis::ExactRoot]);
    assert_eq!(bases(&escapee, &unwitnessed)?, OUTSIDE);
    assert_eq!(bases(&descendant, &unwitnessed)?, OUTSIDE);

    let members = vec![root.clone(), escapee.clone()];
    let witnessed = [record(&root, scope.clone(), Some(members))?];
    assert_eq!(
        bases(&escapee, &witnessed)?,
        [AgentTreeBasis::TrackedMember]
    );
    assert_eq!(
        bases(&descendant, &witnessed)?,
        [AgentTreeBasis::TrackedMember]
    );
    assert_eq!(
        AgentTreeRelation::of(
            observe_owner(
                OwnerTarget::Process {
                    pid: descendant.pid,
                    start: &descendant.start,
                },
                &witnessed,
            )?
            .agent_trees()
        ),
        AgentTreeRelation::Witnessed(&AgentTreeMatch {
            record_index: 0,
            basis: AgentTreeBasis::TrackedMember,
        })
    );

    let StartIdentity::Linux { start_ticks } = escapee.start else {
        return Err("not a Linux birth".into());
    };
    let mut reused = escapee.clone();
    reused.start = StartIdentity::Linux {
        start_ticks: start_ticks + 1,
    };
    let other_birth = [record(&root, scope, Some(vec![root.clone(), reused]))?];
    assert_eq!(bases(&escapee, &other_birth)?, OUTSIDE);
    assert_eq!(bases(&descendant, &other_birth)?, OUTSIDE);
    Ok(())
}

/// This process's unified cgroup directory, when the unified hierarchy is
/// mounted at its usual place and names this process's cgroup there.
fn own_cgroup() -> Check<Option<PathBuf>> {
    if !Path::new(CGROUP_MOUNT).join("cgroup.controllers").is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string("/proc/self/cgroup")?;
    let Some(relative) = text.lines().find_map(|line| line.strip_prefix("0::")) else {
        return Ok(None);
    };
    let path = Path::new(CGROUP_MOUNT).join(relative.trim_start_matches('/'));
    Ok(path.is_dir().then_some(path))
}

fn cgroup_scope(path: &Path, boot: &BootIdentity) -> Check<ScopeIdentity> {
    let meta = fs::symlink_metadata(path)?;
    let BootIdentity::Linux { boot_id } = boot else {
        return Err("not a Linux boot".into());
    };
    Ok(ScopeIdentity::LinuxCgroup {
        path: path.to_path_buf(),
        device: meta.dev(),
        inode: meta.ino(),
        boot_id: *boot_id,
    })
}

/// Removes only directories this test created, newest first.
#[derive(Default)]
struct Dirs(Vec<PathBuf>);
impl Dirs {
    fn create(&mut self, dir: PathBuf) -> io::Result<()> {
        fs::create_dir(&dir)?;
        self.0.push(dir);
        Ok(())
    }
}
impl Drop for Dirs {
    fn drop(&mut self) {
        for dir in self.0.iter().rev() {
            if let Err(error) = fs::remove_dir(dir) {
                eprintln!("remove {}: {error}", dir.display());
            }
        }
    }
}

/// Restores directory permissions on unwind before `Dirs` removes children.
struct RestoreMode(PathBuf);
impl Drop for RestoreMode {
    fn drop(&mut self) {
        if let Err(error) = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)) {
            eprintln!("restore permissions on {}: {error}", self.0.display());
        }
    }
}

/// Membership compares the recorded cgroup object with every ancestor of the
/// target's own cgroup. Any other directory is not membership; a recorded
/// object that changed, vanished or cannot be read refuses.
#[test]
fn cgroup_membership_compares_kernel_objects() -> Check {
    let Some(own) = own_cgroup()? else {
        println!("unified cgroup hierarchy unavailable; cgroup cases not exercised");
        return Ok(());
    };
    let mut owned = Owned::default();
    let root = sleeper(&mut owned, false)?;
    let me = identity(std::process::id())?;
    let at = |path: &Path| -> Check<[ProcessRecord; 1]> {
        Ok([record(&root, cgroup_scope(path, &root.boot)?, None)?])
    };
    assert_eq!(bases(&me, &at(&own)?)?, [AgentTreeBasis::Cgroup]);
    if let Some(parent) = own.parent().filter(|p| p.starts_with(CGROUP_MOUNT)) {
        assert_eq!(bases(&me, &at(parent)?)?, [AgentTreeBasis::Cgroup]);
    }
    assert_eq!(bases(&root, &at(&own)?)?, [AgentTreeBasis::ExactRoot]);

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let temp = std::env::temp_dir().join(format!("se-owner-tree-{}-{stamp}", std::process::id()));
    let locked = temp.join("locked");
    let recorded = locked.join("cgroup");
    let mut dirs = Dirs::default();
    dirs.create(temp.clone())?;
    dirs.create(locked.clone())?;
    dirs.create(recorded.clone())?;
    assert_eq!(bases(&me, &at(&recorded)?)?, OUTSIDE);

    let [mut changed] = at(&own)?;
    if let ScopeIdentity::LinuxCgroup { inode, .. } = &mut changed.scope {
        *inode += 1;
    }
    let reason = refusal(&me, &[changed])?;
    assert!(
        reason.contains("recorded native cgroup object changed"),
        "{reason}"
    );

    let [mut missing] = at(&recorded)?;
    if let ScopeIdentity::LinuxCgroup { path, .. } = &mut missing.scope {
        *path = temp.join("absent");
    }
    let reason = refusal(&me, &[missing])?;
    assert!(reason.contains("read managed cgroup"), "{reason}");

    let unreadable = at(&recorded)?;
    let _restore = RestoreMode(locked.clone());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        println!("running as root; the unreadable recorded cgroup case is not exercised");
    } else {
        let reason = refusal(&me, &unreadable)?;
        assert!(reason.contains("Permission denied"), "{reason}");
    }
    Ok(())
}

fn move_into(cgroup: &Path, pid: ProcessId) -> io::Result<()> {
    fs::write(cgroup.join("cgroup.procs"), pid.0.to_string())
}

fn unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::EROFS | libc::EBUSY | libc::EOPNOTSUPP)
    )
}

/// With a delegated cgroup, a session-escaped process in `<name>2` is not in
/// the recorded `<name>`, and a process in a sub-cgroup of `<name>` is.
#[test]
fn delegated_sibling_cgroups_never_collide() -> Check {
    let Some(own) = own_cgroup()? else {
        println!("unified cgroup hierarchy unavailable; delegated cgroup case not exercised");
        return Ok(());
    };
    let name = format!("se-owner-tree-{}", std::process::id());
    let scope = own.join(&name);
    let sibling = own.join(format!("{name}2"));
    let inner = scope.join("inner");
    let mut dirs = Dirs::default();
    for dir in [&scope, &sibling, &inner] {
        match dirs.create(dir.clone()) {
            Ok(()) => {}
            Err(error) if unavailable(&error) => {
                println!("cgroup is not delegated to this user ({error}); case not exercised");
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
    let mut owned = Owned::default();
    let root = sleeper(&mut owned, false)?;
    let escaped = sleeper(&mut owned, true)?;
    if let Err(error) = move_into(&sibling, escaped.pid) {
        if unavailable(&error) {
            println!("cannot move a process between delegated cgroups ({error}); not exercised");
            return Ok(());
        }
        return Err(error.into());
    }
    let recorded = [record(&root, cgroup_scope(&scope, &root.boot)?, None)?];
    let neighbour = [record(&root, cgroup_scope(&sibling, &root.boot)?, None)?];
    assert_eq!(bases(&escaped, &recorded)?, OUTSIDE);
    assert_eq!(bases(&escaped, &neighbour)?, [AgentTreeBasis::Cgroup]);
    move_into(&inner, escaped.pid)?;
    assert_eq!(bases(&escaped, &recorded)?, [AgentTreeBasis::Cgroup]);
    assert_eq!(bases(&escaped, &neighbour)?, OUTSIDE);
    drop(owned);
    let deadline = Instant::now() + Duration::from_secs(5);
    while fs::read_to_string(inner.join("cgroup.procs"))?.trim() != "" {
        if Instant::now() >= deadline {
            return Err("test cgroup did not empty".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("delegated sibling and sub-cgroup cases exercised");
    Ok(())
}
