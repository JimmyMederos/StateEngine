use super::*;

#[test]
fn linux_discovery_priority_and_wayland_without_display() -> Result<()> {
    // 1. Wayland-only (no DISPLAY) succeeds with ptyxis (modern terminal).
    let sel = select_linux_with_resolver(
        false,
        "",
        None,
        || None,
        true,
        false,
        |cmd| (cmd == "ptyxis").then(|| PathBuf::from("/usr/bin/ptyxis")),
    )?;
    assert_eq!(sel.spec, WindowSpec::UnixPtyBridge);
    assert_eq!(
        sel.viewers,
        vec![TerminalViewer::Cli {
            executable: PathBuf::from("/usr/bin/ptyxis"),
            kind: TerminalKind::Ptyxis,
        }]
    );

    // 2. Config override takes precedence over $TERMINAL and stays single-attempt.
    let sel = select_linux_with_resolver(
        false,
        "ghostty",
        Some("kitty"),
        || Some("gnome-terminal".into()),
        true,
        true,
        |cmd| Some(PathBuf::from(format!("/usr/bin/{cmd}"))),
    )?;
    assert_eq!(
        sel.viewers,
        vec![TerminalViewer::Cli {
            executable: PathBuf::from("/usr/bin/ghostty"),
            kind: TerminalKind::Ghostty,
        }]
    );

    // 3. Explicit xterm keeps native TerminalAdapter::Xterm on X11.
    let sel = select_linux_with_resolver(
        false,
        "xterm",
        None,
        || None,
        false,
        true,
        |cmd| (cmd == "xterm").then(|| PathBuf::from("/usr/bin/xterm")),
    )?;
    assert_eq!(
        sel.spec,
        WindowSpec::UnixTerminal {
            executable: PathBuf::from("/usr/bin/xterm"),
            adapter: TerminalAdapter::Xterm,
        }
    );
    assert!(sel.viewers.is_empty());

    // 4. Neither WAYLAND_DISPLAY nor DISPLAY refuses cleanly.
    let err = select_linux_with_resolver(
        false,
        "",
        None,
        || None,
        false,
        false,
        |_| Some(PathBuf::from("/usr/bin/ptyxis")),
    )
    .err()
    .ok_or_else(|| se_types::SeError::invalid("test", "missing display must refuse"))?;
    assert_eq!(err.code(), se_types::Code::WindowUnavailable);
    Ok(())
}

#[test]
fn linux_discovery_preserves_fallback_candidates_and_handles_missing_env_terminal() -> Result<()> {
    // 5. Automatic discovery preserves ordered fallback candidates (xdg-terminal-exec -> gsettings -> modern -> xterm on X11).
    let sel = select_linux_with_resolver(
        true,
        "",
        None,
        || Some("gnome-terminal".into()),
        true,
        true,
        |cmd| {
            matches!(
                cmd,
                "xdg-terminal-exec" | "gnome-terminal" | "kitty" | "xterm"
            )
            .then(|| PathBuf::from(format!("/usr/bin/{cmd}")))
        },
    )?;
    assert!(matches!(
        sel.spec,
        WindowSpec::UnixPtyBridgeWithBackend { .. }
    ));
    assert_eq!(
        sel.viewers,
        vec![
            TerminalViewer::Cli {
                executable: PathBuf::from("/usr/bin/xdg-terminal-exec"),
                kind: TerminalKind::XdgTerminalExec,
            },
            TerminalViewer::Cli {
                executable: PathBuf::from("/usr/bin/gnome-terminal"),
                kind: TerminalKind::GnomeTerminal,
            },
            TerminalViewer::Cli {
                executable: PathBuf::from("/usr/bin/kitty"),
                kind: TerminalKind::Kitty,
            },
            TerminalViewer::Cli {
                executable: PathBuf::from("/usr/bin/xterm"),
                kind: TerminalKind::Xterm,
            },
        ]
    );

    // 6. Unresolvable $TERMINAL still falls back to gsettings.
    let sel = select_linux_with_resolver(
        false,
        "",
        Some("missing-custom-term"),
        || Some("gnome-terminal".into()),
        true,
        true,
        |cmd| (cmd == "gnome-terminal").then(|| PathBuf::from("/usr/bin/gnome-terminal")),
    )?;
    assert_eq!(
        sel.viewers,
        vec![TerminalViewer::Cli {
            executable: PathBuf::from("/usr/bin/gnome-terminal"),
            kind: TerminalKind::GnomeTerminal,
        }]
    );
    Ok(())
}

#[test]
fn symlink_resolution_classifies_target_terminal_kind() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("se-win-symlink-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)
        .map_err(|e| se_types::SeError::invalid("test", &e.to_string()))?;
    let target = dir.join("gnome-terminal.wrapper");
    std::fs::write(&target, b"#!/bin/sh\n")
        .map_err(|e| se_types::SeError::invalid("test", &e.to_string()))?;
    let link = dir.join("x-terminal-emulator");
    std::os::unix::fs::symlink(&target, &link)
        .map_err(|e| se_types::SeError::invalid("test", &e.to_string()))?;
    let kind = TerminalKind::from_executable(&link);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(kind, TerminalKind::GnomeTerminal);
    Ok(())
}

#[test]
fn bounded_stdout_kills_stalled_helper_and_bounds_inherited_stdout() {
    let started = std::time::Instant::now();
    let out = run_bounded_stdout(
        "/bin/sh",
        &["-c", "sleep 5"],
        std::time::Duration::from_millis(60),
    );
    assert!(out.is_none());
    assert!(started.elapsed() < std::time::Duration::from_secs(2));

    // A helper that exits while a background descendant keeps stdout open must
    // still time out within the bounded deadline rather than hanging read_to_end.
    let started = std::time::Instant::now();
    let out = run_bounded_stdout(
        "/bin/sh",
        &["-c", "(sleep 5) &"],
        std::time::Duration::from_millis(80),
    );
    assert!(out.is_none());
    assert!(started.elapsed() < std::time::Duration::from_secs(2));

    let ok = run_bounded_stdout(
        "/bin/sh",
        &["-c", "printf \"'gnome-terminal'\\n\""],
        std::time::Duration::from_millis(500),
    );
    assert_eq!(ok.as_deref(), Some("'gnome-terminal'\n"));

    // Output exceeding the 4,096-byte cap must be rejected rather than truncated.
    let oversized = run_bounded_stdout(
        "/bin/sh",
        &[
            "-c",
            "dd if=/dev/zero bs=5000 count=1 2>/dev/null | tr '\\0' 'a'",
        ],
        std::time::Duration::from_millis(500),
    );
    assert!(oversized.is_none());
}

#[test]
fn terminal_exec_flags_and_zero_secret_in_argv() -> Result<()> {
    let se = Path::new("/usr/local/bin/se");
    let dir = Path::new("/tmp/se-pty-0123456789abcdef");
    let cases: &[(&str, TerminalKind, &[&str])] = &[
        ("xdg-terminal-exec", TerminalKind::XdgTerminalExec, &["--"]),
        ("ptyxis", TerminalKind::Ptyxis, &["--title", "agent", "--"]),
        (
            "gnome-terminal",
            TerminalKind::GnomeTerminal,
            &["--title=agent", "--"],
        ),
        (
            "konsole",
            TerminalKind::Konsole,
            &["-p", "tabtitle=agent", "-e"],
        ),
        ("ghostty", TerminalKind::Ghostty, &["--title=agent", "-e"]),
        ("kitty", TerminalKind::Kitty, &["--title", "agent", "--"]),
        (
            "alacritty",
            TerminalKind::Alacritty,
            &["--title", "agent", "-e"],
        ),
        ("wezterm", TerminalKind::WezTerm, &["start", "--"]),
        ("foot", TerminalKind::Foot, &["--title", "agent", "--"]),
        (
            "xfce4-terminal",
            TerminalKind::Xfce4Terminal,
            &["--title", "agent", "-x"],
        ),
    ];
    for &(name, kind, expected_prefix) in cases {
        let viewer = TerminalViewer::Cli {
            executable: PathBuf::from(format!("/usr/bin/{name}")),
            kind,
        };
        let (prog, args) = viewer.build_command(se, dir, "agent")?;
        assert_eq!(prog, PathBuf::from(format!("/usr/bin/{name}")));
        let strs: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for (i, exp) in expected_prefix.iter().enumerate() {
            assert_eq!(&strs[i], exp, "flag mismatch for {name}");
        }
        assert_eq!(strs[strs.len() - 3], "/usr/local/bin/se");
        assert_eq!(strs[strs.len() - 2], "__pty-attach");
        assert_eq!(strs[strs.len() - 1], "/tmp/se-pty-0123456789abcdef");
    }
    Ok(())
}

#[test]
fn macos_discovery_selects_default_or_configured_terminal() -> Result<()> {
    let def = select_macos_with_resolver(false, "", None, |_| None)?;
    assert_eq!(
        def.viewers,
        vec![TerminalViewer::MacOsApp {
            app_name: "Terminal".into(),
        }]
    );
    let iterm = select_macos_with_resolver(false, "", Some("iTerm.app"), |_| None)?;
    assert_eq!(
        iterm.viewers,
        vec![
            TerminalViewer::MacOsApp {
                app_name: "iTerm".into(),
            },
            TerminalViewer::MacOsApp {
                app_name: "Terminal".into(),
            },
        ]
    );
    let ghostty = select_macos_with_resolver(false, "ghostty", Some("Apple_Terminal"), |cmd| {
        (cmd == "ghostty").then(|| PathBuf::from("/opt/homebrew/bin/ghostty"))
    })?;
    assert_eq!(
        ghostty.viewers,
        vec![TerminalViewer::Cli {
            executable: PathBuf::from("/opt/homebrew/bin/ghostty"),
            kind: TerminalKind::Ghostty,
        }]
    );
    let err = select_macos_with_resolver(true, "", None, |_| None)
        .err()
        .ok_or_else(|| se_types::SeError::invalid("test", "macOS Codex window must refuse"))?;
    assert_eq!(err.code(), se_types::Code::ProviderIncompatible);
    Ok(())
}
