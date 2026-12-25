//! Two homes of this account that act as two machines. The far one is reached
//! only through stand-ins for the OpenSSH clients.
#[path = "../../../test-support/provider_home.rs"]
mod provider_home;

use serde_json::Value;
use std::{
    fmt::Write as _,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

pub type Fallible<T> = Result<T, Box<dyn std::error::Error>>;
pub type Check = Fallible<()>;

const SE: &str = env!("CARGO_BIN_EXE_se");
const PTY: &str =
    "import os, pty, sys\nraise SystemExit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))";
static NEXT: AtomicU64 = AtomicU64::new(1);

pub struct Pair {
    pub near: Machine,
    pub far: Machine,
    root: PathBuf,
}
impl Pair {
    pub fn new(label: &str) -> Fallible<Self> {
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("se-pair-{label}-{}-{nonce}", std::process::id());
        let root = std::env::temp_dir().join(name);
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let clients = root.join("bin");
        fs::create_dir(&clients)?;
        let pair = Self {
            near: Machine::new(&root, &clients, "near"),
            far: Machine::new(&root, &clients, "far"),
            root,
        };
        let far_home = pair.far.home().display().to_string();
        for (name, script) in [
            ("ssh", include_str!("ssh.py")),
            ("sftp", include_str!("sftp.py")),
        ] {
            let client = clients.join(name);
            fs::write(&client, script.replace("@FAR_HOME@", &far_home))?;
            fs::set_permissions(&client, fs::Permissions::from_mode(0o755))?;
        }
        for machine in [&pair.near, &pair.far] {
            machine.init()?;
        }
        Ok(pair)
    }
}
impl Drop for Pair {
    fn drop(&mut self) {
        for machine in [&self.near, &self.far] {
            let _ = machine.command(SE, &["down"]).output();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub struct Machine {
    pub repo: PathBuf,
    folder: PathBuf,
    clients: PathBuf,
}
impl Machine {
    fn new(root: &Path, clients: &Path, name: &str) -> Self {
        let folder = root.join(name);
        Self {
            repo: folder.join("repo"),
            folder,
            clients: clients.into(),
        }
    }

    fn home(&self) -> PathBuf {
        self.folder.join("user-home")
    }

    fn init(&self) -> Check {
        let mut private = fs::DirBuilder::new();
        private.mode(0o700).recursive(true).create(self.home())?;
        fs::create_dir(&self.repo)?;
        fs::write(self.script(), include_str!("agent.py"))?;
        self.json(&["init", "--preset", "locked", "--no-provider-mcp"])?;
        Ok(())
    }

    fn script(&self) -> PathBuf {
        self.folder.join("agent.py")
    }

    /// The Owner's own shell on this machine: its private home, and nothing
    /// that marks a coding agent.
    fn command(&self, program: &str, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        for (name, _) in std::env::vars_os() {
            let marked = |name: &str| {
                let prefixes = ["SE_", "STATEENGINE", "CLAUDE", "CODEX", "XDG_"];
                prefixes.iter().any(|prefix| name.starts_with(prefix))
            };
            if name.to_str().is_some_and(marked) {
                command.env_remove(name);
            }
        }
        provider_home::isolate(&mut command, &self.folder);
        let path = std::env::var("PATH").unwrap_or_default();
        command
            .env("PATH", format!("{}:{path}", self.clients.display()))
            .current_dir(&self.repo)
            .stdin(Stdio::null())
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Fallible<(bool, Value)> {
        let done = self.command(SE, &[args, &["--json"]].concat()).output()?;
        let (out, err) = (
            String::from_utf8_lossy(&done.stdout),
            String::from_utf8_lossy(&done.stderr),
        );
        let value = serde_json::from_str(&out)
            .or_else(|_| serde_json::from_str(&err))
            .map_err(|_| format!("se {args:?} gave no JSON: {out}{err}"))?;
        Ok((done.status.success(), value))
    }

    pub fn json(&self, args: &[&str]) -> Fallible<Value> {
        match self.run(args)? {
            (true, value) => Ok(value),
            (false, value) => Err(format!("se {args:?} failed: {value}").into()),
        }
    }

    pub fn refused(&self, args: &[&str]) -> Check {
        match self.run(args)? {
            (false, _) => Ok(()),
            (true, value) => Err(format!("se {args:?} was not refused: {value}").into()),
        }
    }

    /// Run a command the Owner may only give at a terminal.
    pub fn at_a_terminal(&self, args: &[&str]) -> Check {
        let done = self
            .command("python3", &[&["-c", PTY, SE], args].concat())
            .output()?;
        if done.status.success() {
            return Ok(());
        }
        Err(format!(
            "se {args:?} failed: {}",
            String::from_utf8_lossy(&done.stdout)
        )
        .into())
    }

    /// Save an agent that runs the scripted `role`.
    pub fn add_agent(&self, name: &str, role: &str) -> Check {
        let script = self.script().display().to_string();
        let log = self.folder.join(name).display().to_string();
        let args: Vec<String> = ["-u", &script, role, &log, SE]
            .iter()
            .map(|arg| format!("--arg={arg}"))
            .collect();
        let mut add = vec!["harness", "add", role, "--command", "python3"];
        add.extend(args.iter().map(String::as_str));
        self.json(&add)?;
        self.configure(|config| {
            let permissions = format!("harnesses.{role}.permissions.locked");
            write!(config, "\n[{permissions}]\narguments = []\nmode = \"\"\n")
        })?;
        self.json(&[
            "agent",
            "add",
            name,
            "--harness",
            role,
            "--profile",
            "locked",
        ])?;
        Ok(())
    }

    /// Let agents of this machine, or of a paired one, start ACP helpers.
    pub fn set_delegation(&self, list: &str) -> Check {
        self.configure(|config| {
            let allowed = format!("{list} = [{{ provider = \"acp\", profile = \"locked\" }}]\n");
            match config.find("[delegation]\n") {
                Some(at) => config.insert_str(at + "[delegation]\n".len(), &allowed),
                None => write!(config, "\n[delegation]\n{allowed}")?,
            }
            Ok(())
        })
    }

    /// Run the helpers that a paired machine starts here as the scripted agent.
    pub fn run_acp_helpers(&self) -> Check {
        self.set_delegation("remote_allow")?;
        let script = self.script().display().to_string();
        let log = self.folder.join("helper").display().to_string();
        self.configure(|config| {
            let command = "[providers.acp]\ncommand = \"/usr/bin/python3\"\n";
            *config = config.replacen("[providers.acp]\n", command, 1);
            write!(
                config,
                "\n[acp]\narguments = [\"-u\", {script:?}, \"helps\", {log:?}, {SE:?}]\n"
            )
        })
    }

    fn configure(&self, change: impl FnOnce(&mut String) -> std::fmt::Result) -> Check {
        let config = self.home().join(".local/state/stateengine/config.toml");
        let mut contents = fs::read_to_string(&config)?;
        change(&mut contents)?;
        Ok(fs::write(&config, contents)?)
    }

    /// The JSON lines a scripted agent wrote so far.
    pub fn lines(&self, name: &str) -> Fallible<Vec<Value>> {
        let written = match fs::read_to_string(self.folder.join(name)) {
            Ok(written) => written,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.into()),
        };
        let whole = written.rfind('\n').map_or("", |end| &written[..end]);
        let lines = whole.lines().map(serde_json::from_str);
        Ok(lines.collect::<Result<_, _>>()?)
    }
}

pub fn text(value: &Value) -> Fallible<String> {
    let text = value.as_str().map(str::to_owned);
    text.ok_or_else(|| format!("expected text, found {value}").into())
}

/// Wait for `probe` to find something, for at most 40 seconds.
pub fn eventually<T>(what: &str, mut probe: impl FnMut() -> Fallible<Option<T>>) -> Fallible<T> {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if let Some(found) = probe()? {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
