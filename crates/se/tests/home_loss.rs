//! A real foreground host loses its home while a protocol double is busy.
//! The sibling keeps its original process and remains usable throughout.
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
#[path = "support/codex_fixture.rs"]
mod fixture;
#[path = "support/foreground_host.rs"]
mod foreground_host;
#[path = "../../test-support/home_reaper.rs"]
mod home_reaper;
#[path = "../../test-support/provider_home.rs"]
mod provider_home;

use fixture::{Check, Fixture};
use foreground_host::ForegroundHost;
use std::{
    fs,
    io::Read,
    time::{Duration, Instant},
};

fn main() -> Check {
    fixture::main("home_loss", run)
}

fn start(f: &mut Fixture) -> Check<(ForegroundHost, String, String)> {
    let (project, agent) = f.init_agent()?;
    f.ok(&["down"])?;
    let host = ForegroundHost::start(f.command(&[]), &f.state)?;
    Ok((host, project, agent))
}

fn healthy(f: &mut Fixture, host: &ForegroundHost) -> Check {
    let status = f.ok(&["status"])?;
    assert_eq!(
        status["runtime"]["process"]["pid"],
        host.ready()["process"]["pid"]
    );
    Ok(())
}

// Open the log while it still has a name, before moving or deleting its directory.
fn stderr(f: &Fixture) -> Check<fs::File> {
    for entry in fs::read_dir(&f.state)? {
        let path = entry?.path();
        if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("fixture-host-"))
            && path.extension().is_some_and(|ext| ext == "stderr")
        {
            return Ok(fs::File::open(path)?);
        }
    }
    Err("missing host diagnostic log".into())
}

const DISPLACED: &str = "State home was removed or replaced. Shutting down.";
const KEY_MISSING: &str = "State home machine credential is missing. Shutting down. Run `se credential recover` to create a new one, restore the original credential, or initialize a new state home.";

fn exited(mut log: fs::File, host: &ForegroundHost, since: Instant, expected: &str) -> Check {
    let exit = host.wait();
    let mut text = String::new();
    log.read_to_string(&mut text)?;
    assert!(exit.is_ok(), "{exit:?}: {text}");
    assert!(since.elapsed() < Duration::from_secs(10));
    assert_eq!(text.lines().collect::<Vec<_>>(), [expected]);
    Ok(())
}

fn inventory(
    home: &std::path::Path,
) -> Check<std::collections::BTreeMap<std::path::PathBuf, [u8; 32]>> {
    use sha2::{Digest, Sha256};
    let mut entries = std::collections::BTreeMap::new();
    let mut pending = vec![home.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let key = path.strip_prefix(home)?.to_owned();
            if entry.file_type()?.is_dir() {
                entries.insert(key, [0; 32]);
                pending.push(path);
            } else {
                assert!(entry.file_type()?.is_file());
                entries.insert(key, Sha256::digest(fs::read(path)?).into());
            }
        }
    }
    Ok(entries)
}

#[cfg(unix)]
fn deny_parent_temporarily(f: &Fixture) -> Check {
    use std::os::unix::fs::PermissionsExt;
    let held = se_proc::NativeStateFiles::open(&f.state)?;
    let perms = fs::metadata(&f.root)?.permissions();
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o000))?;
    let observed = held.root_displaced();
    let accessible = fs::symlink_metadata(&f.state);
    std::thread::sleep(Duration::from_secs(5));
    fs::set_permissions(&f.root, perms)?;
    // A privileged runner may retain search access even with mode zero.
    match observed {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Ok(false) if accessible.is_ok() => Ok(()),
        other => Err(format!("unexpected state of inaccessible home: {other:?}").into()),
    }
}

#[cfg(target_os = "linux")]
fn idle_ancestor_rename() -> Check {
    let root = directory::private_directory()?;
    let mut fixture = Fixture::new(&root)?;
    let ancestor = root.join("outer");
    fixture.state = ancestor.join("inner/state");
    let (host, _, _) = start(&mut fixture)?;
    let log = stderr(&fixture)?;
    // Let startup reads and the last background checkpoint settle. The
    // listener receives no requests after readiness.
    std::thread::sleep(Duration::from_secs(2));
    let since = Instant::now();
    fs::rename(&ancestor, root.join("moved"))?;
    exited(log, &host, since, DISPLACED)
}

// Open database and lease handles can prevent a Windows tree removal from
// reaching the directory itself. Keep that directory in place on every OS.
fn remove_contents() -> Check {
    let root = directory::private_directory()?;
    let mut f = Fixture::new(&root)?;
    let (host, project, id) = start(&mut f)?;
    let agent = f.launch(&project, id)?;
    let server = f.server()?;
    f.turn(&agent.thread, 1)?;
    let log = stderr(&f)?;
    let since = Instant::now();
    fs::remove_file(f.state.join("endpoint.json"))?;
    fs::remove_file(f.state.join("credential"))?;
    let mut pending = vec![f.state.clone()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
                continue;
            }
            match fs::remove_file(entry.path()) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                #[cfg(windows)]
                Err(error) if matches!(error.raw_os_error(), Some(5 | 32)) => (),
                Err(error) => return Err(error.into()),
            }
        }
    }
    exited(log, &host, since, KEY_MISSING)?;
    assert!(!f.live(&agent.process)?);
    assert!(!f.live(&server)?);
    fs::remove_dir_all(&f.state)?;
    Ok(())
}

fn run(mut f: Fixture) -> Check {
    #[cfg(target_os = "linux")]
    idle_ancestor_rename()?;
    let replacement_root = directory::private_directory()?;
    let mut replacement = Fixture::new(&replacement_root)?;
    replacement.init_agent()?;
    let clean = ForegroundHost::start(replacement.command(&[]), &replacement.state)?;
    let stop = replacement.ok(&["down"])?;
    assert_eq!(stop["complete"], true);
    assert!(stop.get("already_down").is_none());
    clean.wait()?;
    drop(clean);
    for name in ["state.db-wal", "state.db-shm"] {
        assert!(
            !replacement.state.join(name).try_exists()?,
            "clean close left {name}"
        );
    }
    for name in ["runtime.lock", "state.db", "credential"] {
        assert!(replacement.state.join(name).is_file());
    }
    for name in ["endpoint.json", "state.db-wal", "state.db-shm"] {
        let path = replacement.state.join(name);
        if !path.try_exists()? {
            fs::File::create_new(path)?;
        }
    }
    let expected = inventory(&replacement.state)?;
    let sibling_root = directory::private_directory()?;
    let mut sibling = Fixture::new(&sibling_root)?;
    let (other, _, _) = start(&mut sibling)?;
    remove_contents()?;
    healthy(&mut sibling, &other)?;
    let (host, project, id) = start(&mut f)?;
    let agent = f.launch(&project, id)?;
    let server = f.server()?;
    f.turn(&agent.thread, 1)?;
    let log = stderr(&f)?;
    let original = f.root.join("original");
    let since = Instant::now();
    match fs::rename(&f.state, &original) {
        Ok(()) => {
            fs::rename(&replacement.state, &f.state)?;
            exited(log, &host, since, DISPLACED)?;
            assert!(!f.live(&agent.process)?);
            assert!(!f.live(&server)?);
            assert_eq!(inventory(&f.state)?, expected);
        }
        // A live Windows directory pin can deny rename altogether. A denied
        // attempt must leave this exact host and its agent available.
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(5 | 32)) => {
            healthy(&mut f, &host)?;
            f.require_live(&[agent], &server, "after denied rename")?;
            f.ok(&["down"])?;
            host.wait()?;
        }
        Err(error) => return Err(error.into()),
    }
    healthy(&mut sibling, &other)?;
    #[cfg(unix)]
    {
        deny_parent_temporarily(&sibling)?;
        healthy(&mut sibling, &other)?;
        let log = stderr(&sibling)?;
        let since = Instant::now();
        fs::remove_dir_all(&sibling.state)?;
        exited(log, &other, since, DISPLACED)?;
        assert!(!sibling.state.try_exists()?);
    }
    #[cfg(windows)]
    {
        sibling.ok(&["down"])?;
        other.wait()?;
    }
    Ok(())
}
