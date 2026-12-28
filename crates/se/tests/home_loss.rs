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

fn exited(mut log: fs::File, host: &ForegroundHost, since: Instant) -> Check {
    let exit = host.wait();
    let mut text = String::new();
    log.read_to_string(&mut text)?;
    assert!(exit.is_ok(), "{exit:?}: {text}");
    assert!(since.elapsed() < Duration::from_secs(10));
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        ["State home was removed or replaced. Shutting down."]
    );
    Ok(())
}

fn run(mut f: Fixture) -> Check {
    let sibling_root = directory::private_directory()?;
    let mut sibling = Fixture::new(&sibling_root)?;
    let (other, _, _) = start(&mut sibling)?;
    let (host, project, id) = start(&mut f)?;
    let agent = f.launch(&project, id)?;
    let server = f.server()?;
    f.turn(&agent.thread, 1)?;
    let log = stderr(&f)?;
    let original = f.root.join("original");
    let since = Instant::now();
    match fs::rename(&f.state, &original) {
        Ok(()) => {
            fs::create_dir(&f.state)?;
            for name in ["endpoint.json", "state.db-wal", "state.db-shm"] {
                fs::write(f.state.join(name), b"replacement")?;
            }
            exited(log, &host, since)?;
            assert!(!f.live(&agent.process)?);
            assert!(!f.live(&server)?);
            for name in ["endpoint.json", "state.db-wal", "state.db-shm"] {
                assert_eq!(fs::read(f.state.join(name))?, b"replacement");
            }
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
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::metadata(&sibling.state)?.permissions();
        fs::set_permissions(&sibling.state, fs::Permissions::from_mode(0o000))?;
        std::thread::sleep(Duration::from_secs(5));
        fs::set_permissions(&sibling.state, perms)?;
        healthy(&mut sibling, &other)?;
        let log = stderr(&sibling)?;
        let since = Instant::now();
        fs::remove_dir_all(&sibling.state)?;
        exited(log, &other, since)?;
        assert!(!sibling.state.try_exists()?);
    }
    #[cfg(windows)]
    {
        sibling.ok(&["down"])?;
        other.wait()?;
    }
    Ok(())
}
