//! Resolve terminal presentation before reserving or starting any native work.
//!
//! - Windows: `WindowSpec::WindowsConsole` (respects Windows 11 Default Terminal App).
//! - Linux (Wayland & X11): `[launch].terminal` -> `$TERMINAL` -> `xdg-terminal-exec` ->
//!   `gsettings org.gnome.desktop.default-applications.terminal` / `x-terminal-emulator` ->
//!   modern installed terminals -> `xterm` last fallback.
//!   Explicit `xterm` (or final fallback) keeps native `TerminalAdapter::Xterm`;
//!   all other terminals launch the contained PTY viewer bridge (`se __pty-attach <dir>`).
//! - macOS: `[launch].terminal` -> `$TERM_PROGRAM` -> `Terminal.app`, all using
//!   the exact same contained PTY viewer bridge.
use super::*;
use se_core::ops::agent_launch::LaunchPlan;
#[cfg(target_os = "linux")]
use se_proc::TerminalAdapter;
use se_proc::WindowSpec;
#[cfg(unix)]
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

pub(super) struct SelectedWindow {
    pub spec: WindowSpec,
    #[cfg(unix)]
    pub viewers: Vec<TerminalViewer>,
}

#[cfg(unix)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TerminalViewer {
    /// Direct CLI terminal executable with its exact exec/title convention.
    Cli {
        executable: PathBuf,
        kind: TerminalKind,
    },
    /// macOS GUI app opened via `/usr/bin/open -a <app_name> <dir>/run.command`.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    MacOsApp { app_name: String },
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalKind {
    XdgTerminalExec,
    Ptyxis,
    Kgx,
    GnomeTerminal,
    Konsole,
    Ghostty,
    Kitty,
    Alacritty,
    WezTerm,
    Foot,
    Xfce4Terminal,
    Tilix,
    Xterm,
    GenericDashE,
}

#[cfg(unix)]
impl TerminalKind {
    pub(crate) fn from_executable(path: &Path) -> Self {
        if let Ok(resolved) = std::fs::canonicalize(path) {
            let kind = Self::from_file_name(&resolved);
            if kind != Self::GenericDashE {
                return kind;
            }
        }
        Self::from_file_name(path)
    }

    fn from_file_name(path: &Path) -> Self {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match name.as_str() {
            "xdg-terminal-exec" => Self::XdgTerminalExec,
            "ptyxis" => Self::Ptyxis,
            "kgx" => Self::Kgx,
            "gnome-terminal" | "gnome-terminal.wrapper" => Self::GnomeTerminal,
            "konsole" => Self::Konsole,
            "ghostty" => Self::Ghostty,
            "kitty" => Self::Kitty,
            "alacritty" => Self::Alacritty,
            "wezterm" | "wezterm-gui" => Self::WezTerm,
            "foot" | "footclient" => Self::Foot,
            "xfce4-terminal" => Self::Xfce4Terminal,
            "tilix" => Self::Tilix,
            "xterm" => Self::Xterm,
            _ => Self::GenericDashE,
        }
    }
}

#[cfg(unix)]
impl TerminalViewer {
    pub(crate) fn display_name(&self) -> &str {
        match self {
            Self::Cli { executable, .. } => executable
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("terminal"),
            Self::MacOsApp { app_name } => app_name.as_str(),
        }
    }

    /// Construct `(program, args)` to launch `se __pty-attach <bridge_dir>` inside
    /// the viewer. Never includes any secret token in argv or script files.
    pub(crate) fn build_command(
        &self,
        se_exe: &Path,
        bridge_dir: &Path,
        title: &str,
    ) -> Result<(PathBuf, Vec<OsString>)> {
        match self {
            Self::Cli { executable, kind } => Ok((
                executable.clone(),
                build_cli_args(*kind, se_exe, bridge_dir, title),
            )),
            Self::MacOsApp { app_name } => build_macos_app_command(app_name, se_exe, bridge_dir),
        }
    }
}

#[cfg(unix)]
fn build_cli_args(
    kind: TerminalKind,
    se_exe: &Path,
    bridge_dir: &Path,
    title: &str,
) -> Vec<OsString> {
    let attach = [
        se_exe.as_os_str().to_os_string(),
        OsString::from("__pty-attach"),
        bridge_dir.as_os_str().to_os_string(),
    ];
    let mut args: Vec<OsString> = Vec::new();
    match kind {
        TerminalKind::XdgTerminalExec => {
            args.push("--".into());
            args.extend(attach);
        }
        TerminalKind::Ptyxis | TerminalKind::Kgx | TerminalKind::Kitty | TerminalKind::Foot => {
            args.extend([OsString::from("--title"), title.into(), "--".into()]);
            args.extend(attach);
        }
        TerminalKind::GnomeTerminal => {
            args.extend([format!("--title={title}").into(), "--".into()]);
            args.extend(attach);
        }
        TerminalKind::Konsole => {
            args.extend([
                OsString::from("-p"),
                format!("tabtitle={title}").into(),
                "-e".into(),
            ]);
            args.extend(attach);
        }
        TerminalKind::Ghostty => {
            args.extend([format!("--title={title}").into(), "-e".into()]);
            args.extend(attach);
        }
        TerminalKind::Alacritty => {
            args.extend([OsString::from("--title"), title.into(), "-e".into()]);
            args.extend(attach);
        }
        TerminalKind::WezTerm => {
            args.extend([OsString::from("start"), "--".into()]);
            args.extend(attach);
        }
        TerminalKind::Xfce4Terminal => {
            args.extend([OsString::from("--title"), title.into(), "-x".into()]);
            args.extend(attach);
        }
        TerminalKind::Tilix => {
            let quoted = format!(
                "{} __pty-attach {}",
                shell_single_quote(&se_exe.to_string_lossy()),
                shell_single_quote(&bridge_dir.to_string_lossy()),
            );
            args.extend([
                OsString::from("-t"),
                title.into(),
                "-e".into(),
                quoted.into(),
            ]);
        }
        TerminalKind::Xterm => {
            args.extend([OsString::from("-title"), title.into(), "-e".into()]);
            args.extend(attach);
        }
        TerminalKind::GenericDashE => {
            args.push("-e".into());
            args.extend(attach);
        }
    }
    args
}

#[cfg(unix)]
fn build_macos_app_command(
    app_name: &str,
    se_exe: &Path,
    bridge_dir: &Path,
) -> Result<(PathBuf, Vec<OsString>)> {
    use std::{fs::OpenOptions, io::Write as _, os::unix::fs::OpenOptionsExt};
    let script_path = bridge_dir.join("run.command");
    let script = format!(
        "#!/bin/sh\nexec {} __pty-attach {}\n",
        shell_single_quote(&se_exe.to_string_lossy()),
        shell_single_quote(&bridge_dir.to_string_lossy()),
    );
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&script_path)
        .map_err(|e| se_core::scope::unreadable("macOS terminal launcher", &e.to_string()))?;
    f.write_all(script.as_bytes())
        .map_err(|e| se_core::scope::unreadable("macOS terminal launcher", &e.to_string()))?;
    drop(f);
    Ok((
        PathBuf::from("/usr/bin/open"),
        vec![
            OsString::from("-a"),
            OsString::from(app_name),
            script_path.into_os_string(),
        ],
    ))
}

#[cfg(unix)]
fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(super) fn select(
    plan: &LaunchPlan,
    configuration: &ConfigFile,
) -> Result<Option<SelectedWindow>> {
    if plan.input.detach {
        return Ok(None);
    }
    #[cfg(windows)]
    if plan.profile.provider == se_store::Provider::Codex {
        return Err(se_types::SeError::new(
            se_types::Detail::ProviderIncompatible(se_types::details::ProviderIncompatible {
                subject: "codex".into(),
                reason: "this build cannot open an attended Codex window on Windows".into(),
                next_step:
                    "For an attended Windows console, initialize a project with Claude Code.".into(),
            }),
        ));
    }
    #[cfg(windows)]
    {
        let _ = configuration;
        Ok(Some(SelectedWindow {
            spec: WindowSpec::WindowsConsole,
        }))
    }
    #[cfg(target_os = "linux")]
    {
        select_linux(plan, configuration).map(Some)
    }
    #[cfg(target_os = "macos")]
    {
        select_macos(plan, configuration).map(Some)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = configuration;
        Err(unavailable(vec![
            "no qualified native terminal adapter on this platform".into(),
        ]))
    }
}

#[cfg(target_os = "linux")]
const LINUX_MODERN_TERMINALS: &[&str] = &[
    "ptyxis",
    "kgx",
    "gnome-terminal",
    "konsole",
    "ghostty",
    "kitty",
    "alacritty",
    "wezterm",
    "foot",
    "xfce4-terminal",
    "tilix",
];

#[cfg(target_os = "linux")]
const GSETTINGS_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

#[cfg(target_os = "linux")]
fn select_linux(plan: &LaunchPlan, configuration: &ConfigFile) -> Result<SelectedWindow> {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
    let env_terminal = std::env::var("TERMINAL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    select_linux_with_resolver(
        plan.profile.provider == se_store::Provider::Codex,
        configuration.launch.terminal.trim(),
        env_terminal.as_deref(),
        query_gnome_default_terminal,
        has_wayland,
        has_x11,
        |cmd| super::launch_util::resolve_command(cmd).ok(),
    )
}

#[cfg(target_os = "linux")]
fn try_linux_candidate(
    cmd: &str,
    explicit: bool,
    is_codex: bool,
    has_x11: bool,
    resolve: &mut impl FnMut(&str) -> Option<PathBuf>,
    tried: &mut Vec<String>,
) -> Result<Option<SelectedWindow>> {
    let Some(executable) = resolve(cmd) else {
        tried.push(format!("{cmd}: not found on PATH"));
        if explicit {
            return Err(unavailable(std::mem::take(tried)));
        }
        return Ok(None);
    };
    let kind = TerminalKind::from_executable(&executable);
    if kind == TerminalKind::Xterm {
        if !has_x11 {
            tried.push("xterm requires DISPLAY (not set under Wayland-only session)".into());
            if explicit {
                return Err(unavailable(std::mem::take(tried)));
            }
            return Ok(None);
        }
        let spec = if is_codex {
            WindowSpec::UnixTerminalWithBackend {
                executable,
                adapter: TerminalAdapter::Xterm,
            }
        } else {
            WindowSpec::UnixTerminal {
                executable,
                adapter: TerminalAdapter::Xterm,
            }
        };
        return Ok(Some(SelectedWindow {
            spec,
            viewers: Vec::new(),
        }));
    }
    let spec = if is_codex {
        WindowSpec::UnixPtyBridgeWithBackend {
            slave_path: PathBuf::new(),
        }
    } else {
        WindowSpec::UnixPtyBridge
    };
    Ok(Some(SelectedWindow {
        spec,
        viewers: vec![TerminalViewer::Cli { executable, kind }],
    }))
}

#[cfg(target_os = "linux")]
fn select_linux_with_resolver(
    is_codex: bool,
    config_terminal: &str,
    env_terminal: Option<&str>,
    mut query_gsettings: impl FnMut() -> Option<String>,
    has_wayland: bool,
    has_x11: bool,
    mut resolve: impl FnMut(&str) -> Option<PathBuf>,
) -> Result<SelectedWindow> {
    if !has_wayland && !has_x11 {
        return Err(unavailable(vec![
            "no graphical display session (neither WAYLAND_DISPLAY nor DISPLAY is set)".into(),
        ]));
    }

    let mut tried = Vec::new();
    if !config_terminal.is_empty() {
        return match try_linux_candidate(
            config_terminal,
            true,
            is_codex,
            has_x11,
            &mut resolve,
            &mut tried,
        )? {
            Some(selected) => Ok(selected),
            None => Err(unavailable(tried)),
        };
    }

    // Collect all resolved automatic PTY-bridge candidates in priority order so
    // an installed-but-unusable terminal falls back to the next automatic one.
    let mut viewers = Vec::new();
    let mut xterm_fallback = None;
    let mut consider = |cmd: &str, resolve: &mut dyn FnMut(&str) -> Option<PathBuf>| {
        let Some(executable) = resolve(cmd) else {
            tried.push(format!("{cmd}: not found on PATH"));
            return;
        };
        let kind = TerminalKind::from_executable(&executable);
        if kind == TerminalKind::Xterm {
            if !has_x11 {
                tried.push("xterm requires DISPLAY (not set under Wayland-only session)".into());
            } else if xterm_fallback.is_none() {
                xterm_fallback = Some(executable);
            }
            return;
        }
        let viewer = TerminalViewer::Cli { executable, kind };
        if !viewers.contains(&viewer) {
            viewers.push(viewer);
        }
    };

    for cmd in env_terminal
        .into_iter()
        .chain(std::iter::once("xdg-terminal-exec"))
    {
        consider(cmd, &mut resolve);
    }
    if let Some(term) = query_gsettings() {
        consider(&term, &mut resolve);
    }
    for cmd in std::iter::once("x-terminal-emulator")
        .chain(LINUX_MODERN_TERMINALS.iter().copied())
        .chain(std::iter::once("xterm"))
    {
        consider(cmd, &mut resolve);
    }

    if !viewers.is_empty() {
        if let Some(executable) = xterm_fallback {
            let xterm = TerminalViewer::Cli {
                executable,
                kind: TerminalKind::Xterm,
            };
            if !viewers.contains(&xterm) {
                viewers.push(xterm);
            }
        }
        let spec = if is_codex {
            WindowSpec::UnixPtyBridgeWithBackend {
                slave_path: PathBuf::new(),
            }
        } else {
            WindowSpec::UnixPtyBridge
        };
        return Ok(SelectedWindow { spec, viewers });
    }
    if let Some(executable) = xterm_fallback {
        let spec = if is_codex {
            WindowSpec::UnixTerminalWithBackend {
                executable,
                adapter: TerminalAdapter::Xterm,
            }
        } else {
            WindowSpec::UnixTerminal {
                executable,
                adapter: TerminalAdapter::Xterm,
            }
        };
        return Ok(SelectedWindow {
            spec,
            viewers: Vec::new(),
        });
    }

    Err(unavailable(tried))
}

#[cfg(target_os = "linux")]
fn query_gnome_default_terminal() -> Option<String> {
    if !std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty()) {
        return None;
    }
    let raw = run_bounded_stdout(
        "gsettings",
        &[
            "get",
            "org.gnome.desktop.default-applications.terminal",
            "exec",
        ],
        GSETTINGS_TIMEOUT,
    )?;
    let trimmed = raw.trim().trim_matches('\'').trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(target_os = "linux")]
fn run_bounded_stdout(
    program: &str,
    args: &[&str],
    timeout: std::time::Duration,
) -> Option<String> {
    use std::{
        io::{ErrorKind, Read as _},
        os::fd::AsRawFd as _,
        process::{Command, Stdio},
        time::Instant,
    };
    const MAX_BYTES: usize = 4096;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    if se_proc::pty_bridge::set_nonblocking(stdout.as_raw_fd()).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let stdout_fd = stdout.as_raw_fd();
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    let mut eof = false;
    let mut exit_status = None;
    loop {
        if !eof {
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > MAX_BYTES {
                            let _ = child.kill();
                            let _ = child.wait();
                            return None;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                }
            }
        }
        if exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_status = Some(status),
                Ok(None) => {}
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
        if let Some(status) = exit_status
            && eof
        {
            return status.success().then(|| String::from_utf8(buf).ok())?;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let wait_ms = rem.as_millis().clamp(1, 20) as i32;
        if !eof {
            if se_proc::pty_bridge::poll_readable(stdout_fd, wait_ms).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(wait_ms as u64));
        }
    }
}

#[cfg(target_os = "macos")]
fn select_macos(plan: &LaunchPlan, configuration: &ConfigFile) -> Result<SelectedWindow> {
    let term_program = std::env::var("TERM_PROGRAM")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    select_macos_with_resolver(
        plan.profile.provider == se_store::Provider::Codex,
        configuration.launch.terminal.trim(),
        term_program.as_deref(),
        |cmd| super::launch_util::resolve_command(cmd).ok(),
    )
}

#[cfg(any(target_os = "macos", all(test, unix)))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn select_macos_with_resolver(
    is_codex: bool,
    config_terminal: &str,
    term_program: Option<&str>,
    mut resolve: impl FnMut(&str) -> Option<PathBuf>,
) -> Result<SelectedWindow> {
    if is_codex {
        return Err(se_types::SeError::new(
            se_types::Detail::ProviderIncompatible(se_types::details::ProviderIncompatible {
                subject: "codex".into(),
                reason: "this build cannot open an attended Codex window on macOS".into(),
                next_step: "Use --detach for Codex on macOS, or initialize a project with Claude Code for an attended window.".into(),
            }),
        ));
    }
    let chosen = if !config_terminal.is_empty() {
        config_terminal
    } else {
        term_program.unwrap_or("Terminal")
    };
    let lower = chosen.to_ascii_lowercase();
    let viewer = match lower.as_str() {
        "terminal" | "terminal.app" | "apple_terminal" => TerminalViewer::MacOsApp {
            app_name: "Terminal".into(),
        },
        "iterm" | "iterm2" | "iterm.app" => TerminalViewer::MacOsApp {
            app_name: "iTerm".into(),
        },
        "ghostty" => resolve("ghostty").map_or_else(
            || TerminalViewer::MacOsApp {
                app_name: "Ghostty".into(),
            },
            |executable| TerminalViewer::Cli {
                executable,
                kind: TerminalKind::Ghostty,
            },
        ),
        "kitty" => resolve("kitty").map_or_else(
            || TerminalViewer::MacOsApp {
                app_name: "kitty".into(),
            },
            |executable| TerminalViewer::Cli {
                executable,
                kind: TerminalKind::Kitty,
            },
        ),
        "wezterm" => resolve("wezterm").map_or_else(
            || TerminalViewer::MacOsApp {
                app_name: "WezTerm".into(),
            },
            |executable| TerminalViewer::Cli {
                executable,
                kind: TerminalKind::WezTerm,
            },
        ),
        "alacritty" => resolve("alacritty").map_or_else(
            || TerminalViewer::MacOsApp {
                app_name: "Alacritty".into(),
            },
            |executable| TerminalViewer::Cli {
                executable,
                kind: TerminalKind::Alacritty,
            },
        ),
        _ => {
            if let Some(executable) = resolve(chosen) {
                let kind = TerminalKind::from_executable(&executable);
                TerminalViewer::Cli { executable, kind }
            } else if !config_terminal.is_empty() {
                return Err(unavailable(vec![format!(
                    "{config_terminal}: not found on PATH"
                )]));
            } else {
                TerminalViewer::MacOsApp {
                    app_name: "Terminal".into(),
                }
            }
        }
    };
    let mut viewers = vec![viewer];
    if config_terminal.is_empty() {
        let terminal_app = TerminalViewer::MacOsApp {
            app_name: "Terminal".into(),
        };
        if !viewers.contains(&terminal_app) {
            viewers.push(terminal_app);
        }
    }
    Ok(SelectedWindow {
        spec: WindowSpec::UnixPtyBridge,
        viewers,
    })
}

#[cfg(not(windows))]
fn unavailable(tried: Vec<String>) -> se_types::SeError {
    se_types::SeError::new(se_types::Detail::WindowUnavailable(
        se_types::details::WindowUnavailable { tried },
    ))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/support/window_tests.rs"]
mod tests;
