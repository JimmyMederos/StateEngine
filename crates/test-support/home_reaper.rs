//! A detached runtime deliberately outlives the process that started it, so a
//! test that starts one must stop it on every exit. Drop guards cover returns
//! and panics; a test process killed outright runs none of them. The reaper is
//! a separate process holding the read end of a private pipe: a normal drop
//! disarms it, while the owner's death closes the pipe and the reaper runs the
//! fixture's own `down` command, the same graceful stop a person would use.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// What the owner writes when it leaves normally; anything else is a death.
const DISARM: &[u8] = b"disarm\n";

/// An in-flight CLI can publish after the first down. Recheck custody after
/// the startup window, even if no endpoint ever appeared.
const WATCH_SECONDS: u32 = 60;
static NEXT_LOG: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
const SCRIPT: &str = r#"IFS= read -r word
[ "$word" = disarm ] && exit 0
home=$1
watch=$2
shift 2
printf '%s\n' 'fixture owner pipe closed; recovering runtime custody'
sleep "$watch" &
settle=$!
if [ -d "$home" ]; then
  "$@"
  printf 'initial fixture down exit status: %s\n' "$?"
fi
wait "$settle" || exit 1
if [ ! -d "$home" ]; then
  printf '%s\n' 'fixture home unavailable; runtime cleanup unproved' >&2
  exit 1
fi
"$@"
result=$?
printf 'final fixture down exit status: %s\n' "$result"
exit "$result""#;

/// Stops `home`'s runtime with `down` if this test process dies without
/// disarming it. It never acts while the owner is alive.
pub struct HomeReaper {
    disarm: Option<io::PipeWriter>,
    child: Option<Child>,
    log: PathBuf,
}

impl HomeReaper {
    /// Arm before the first command that can start a runtime for `home`.
    /// `down` is the fixture's own command with its `down` arguments. `Command`
    /// does not reveal `env_clear`, so `cleared` states whether `down` called
    /// it: the stop must see the socket directory and session markers that
    /// the runtime's own commands saw, no more and no fewer.
    /// The log is created in `home`'s parent, which must exist and be writable.
    /// A clean disarm removes it. Owner death or reaper failure leaves it for diagnosis.
    pub fn arm(down: &Command, home: &Path, cleared: bool) -> io::Result<Self> {
        let (reader, writer) = io::pipe()?;
        let mut command = reaper_command(down, home);
        if let Some(directory) = down.get_current_dir() {
            command.current_dir(directory);
        }
        if cleared {
            command.env_clear();
        }
        for (key, value) in down.get_envs() {
            match value {
                Some(value) => command.env(key, value),
                None => command.env_remove(key),
            };
        }
        let parent = home
            .parent()
            .ok_or_else(|| io::Error::other("fixture home has no parent"))?;
        let log = parent.join(format!(
            "fixture-reaper-{}-{}.log",
            std::process::id(),
            NEXT_LOG.fetch_add(1, Ordering::Relaxed)
        ));
        let output = OpenOptions::new().write(true).create_new(true).open(&log)?;
        command
            .stdin(Stdio::from(reader))
            .stderr(Stdio::from(output.try_clone()?))
            .stdout(Stdio::from(output));
        let child = match spawn(&mut command) {
            Ok(child) => child,
            Err(error) => {
                let _ = fs::remove_file(&log);
                return Err(error);
            }
        };
        // The read end now lives only in the reaper; our copy closed with it.
        Ok(Self {
            disarm: Some(writer),
            child: Some(child),
            log,
        })
    }
}

#[cfg(unix)]
fn reaper_command(down: &Command, home: &Path) -> Command {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(SCRIPT)
        .arg("se-test-home-reaper")
        .arg(home)
        .arg(WATCH_SECONDS.to_string())
        .arg(down.get_program())
        .args(down.get_args())
        // A runner that signals the test's process group must not take the
        // reaper with it: the reaper exists for exactly that death.
        .process_group(0);
    command
}

#[cfg(windows)]
fn reaper_command(down: &Command, home: &Path) -> Command {
    let quoted =
        |value: &std::ffi::OsStr| format!("'{}'", value.to_string_lossy().replace('\'', "''"));
    let mut call = format!("& {}", quoted(down.get_program()));
    for argument in down.get_args() {
        call.push(' ');
        call.push_str(&quoted(argument));
    }
    let home = quoted(home.as_os_str());
    let script = format!(
        "if ([Console]::In.ReadLine() -eq 'disarm') {{ exit 0 }}\n\
         Write-Output 'fixture owner pipe closed; recovering runtime custody'\n\
         $watch = [Diagnostics.Stopwatch]::StartNew()\n\
         if (Test-Path -LiteralPath {home} -PathType Container) {{\n\
           {call}\n\
           $result = if ($?) {{ 0 }} elseif ($LASTEXITCODE) {{ $LASTEXITCODE }} else {{ 1 }}\n\
           Write-Output \"initial fixture down exit status: $result\"\n\
         }}\n\
         $remaining = {WATCH_SECONDS} - [int]$watch.Elapsed.TotalSeconds\n\
         if ($remaining -gt 0) {{ Start-Sleep -Seconds $remaining }}\n\
         if (-not (Test-Path -LiteralPath {home} -PathType Container)) {{\n\
           Write-Error 'fixture home unavailable; runtime cleanup unproved'\n\
           exit 1\n\
         }}\n\
         {call}\n\
         $result = if ($?) {{ 0 }} elseif ($LASTEXITCODE) {{ $LASTEXITCODE }} else {{ 1 }}\n\
         Write-Output \"final fixture down exit status: $result\"\n\
         exit $result"
    );
    let mut command = Command::new("powershell.exe");
    command.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]);
    command.arg(script);
    command
}

#[cfg(unix)]
fn spawn(command: &mut Command) -> io::Result<Child> {
    command.spawn()
}

#[cfg(windows)]
fn spawn(command: &mut Command) -> io::Result<Child> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const ERROR_ACCESS_DENIED: i32 = 5;
    // A runner that closes the test's job must not take the reaper with it.
    // A job that forbids breakaway still gets a reaper for every other death.
    let quiet = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;
    match command
        .creation_flags(quiet | CREATE_BREAKAWAY_FROM_JOB)
        .spawn()
    {
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
            command.creation_flags(quiet).spawn()
        }
        outcome => outcome,
    }
}

impl Drop for HomeReaper {
    fn drop(&mut self) {
        if let Some(mut writer) = self.disarm.take()
            && let Err(error) = writer.write_all(DISARM)
        {
            eprintln!("test home reaper could not be disarmed: {error}");
        }
        let Some(mut child) = self.child.take() else {
            return;
        };
        // A disarmed reaper exits at once; reap it so no zombie outlives us.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        if let Err(error) = fs::remove_file(&self.log)
                            && error.kind() != io::ErrorKind::NotFound
                        {
                            eprintln!(
                                "could not remove fixture reaper log {}: {error}",
                                self.log.display()
                            );
                        }
                    } else {
                        eprintln!(
                            "fixture reaper exited with {status}; see {}",
                            self.log.display()
                        );
                    }
                    return;
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) => {
                    eprintln!(
                        "test home reaper {} is still running; see {}",
                        child.id(),
                        self.log.display()
                    );
                    return;
                }
                Err(error) => {
                    eprintln!("test home reaper {} is unobservable: {error}", child.id());
                    return;
                }
            }
        }
    }
}
