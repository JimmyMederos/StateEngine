#![cfg(feature = "remote")]

use se_host::remote::ssh::{build_remote_se_command, posix_single_quote, powershell_single_quote};
use se_remote_cli::{derive_alias, parse_remote_spec, validate_agent_name};

#[test]
fn parse_remote_spec_accepts_unix_ipv6_and_windows_paths() {
    assert_eq!(
        parse_remote_spec("user@build-box:/srv/repo").ok(),
        Some(("user@build-box".into(), "/srv/repo".into()))
    );
    assert_eq!(
        parse_remote_spec("[::1]:/srv/repo").ok(),
        Some(("[::1]".into(), "/srv/repo".into()))
    );
    assert_eq!(
        parse_remote_spec("winhost:C:\\work\\repo").ok(),
        Some(("winhost".into(), "C:\\work\\repo".into()))
    );
}

#[test]
fn parse_remote_spec_refuses_injection_and_malformed_inputs() {
    for bad in [
        "missing-colon",
        ":/only-path",
        "host:",
        "-oProxyCommand=evil:/tmp",
        "host;id:/tmp",
        "host:/tmp/\0bad",
        "host:/tmp/\nnewline",
        "host:C:\\work\\has\"quote",
        "host:C:\\work\\trailing\\",
        "host:C:\\work\\space\\ dir",
    ] {
        assert!(parse_remote_spec(bad).is_err(), "must refuse {bad:?}");
    }
}

#[test]
fn derive_alias_sanitizes_user_and_host() {
    assert_eq!(
        derive_alias("dev@build-01.example.com").ok().as_deref(),
        Some("build-01-example-com")
    );
    assert_eq!(derive_alias("gpu-box").ok().as_deref(), Some("gpu-box"));
}

#[test]
fn validate_agent_name_rejects_shell_metacharacters() {
    assert!(validate_agent_name("worker_1-a").is_ok());
    for bad in [
        "",
        "-leading",
        "--flag",
        "a;rm -rf /",
        "$(whoami)",
        "has space",
        "a/b",
    ] {
        assert!(validate_agent_name(bad).is_err(), "must refuse {bad:?}");
    }
}

#[test]
fn quoting_neutralizes_shell_metacharacters() -> Result<(), Box<dyn std::error::Error>> {
    let evil = "/tmp/o'reilly; $(rm -rf /) `id` $HOME";
    assert_eq!(
        posix_single_quote(evil),
        "'/tmp/o'\\''reilly; $(rm -rf /) `id` $HOME'"
    );
    assert_eq!(
        powershell_single_quote(evil),
        "'/tmp/o''reilly; $(rm -rf /) `id` $HOME'"
    );
    assert_eq!(
        powershell_single_quote("a\u{2018}b\u{2019}c\u{201A}d\u{201B}e"),
        "'a\u{2018}\u{2018}b\u{2019}\u{2019}c\u{201A}\u{201A}d\u{201B}\u{201B}e'"
    );

    let cmd = build_remote_se_command(".se-bin", false, &["init", "--repo", evil, "--json"]);
    assert!(cmd.starts_with("/bin/sh -c '"));
    let word = cmd
        .rsplit_once(" sh '")
        .and_then(|(_, word)| word.strip_suffix('\''))
        .ok_or("encoded script missing")?;
    assert!(
        word.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
    );
    assert!(!cmd.contains(evil));

    let win_cmd = build_remote_se_command(
        ".se-bin",
        true,
        &["init", "--repo", "a\u{2019};calc", "--json"],
    );
    assert!(win_cmd.starts_with("powershell"));
    assert!(win_cmd.contains("-EncodedCommand"));
    Ok(())
}

#[test]
fn remote_init_is_strictly_owner_only_and_absent_from_mcp_tools()
-> Result<(), Box<dyn std::error::Error>> {
    let tools = se_core::ops::mcp_tools()?;
    assert!(
        !tools
            .iter()
            .any(|tool| tool.name.contains("remote_init") || tool.name.contains("remote_add")),
        "owner SSH bootstrap controls must never appear as MCP tools"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_ssh_command_preserves_arguments_and_stdin_across_login_shells()
-> Result<(), Box<dyn std::error::Error>> {
    use std::{
        fs,
        io::Write,
        os::unix::fs::PermissionsExt,
        process::{Command, Stdio},
    };

    let root = std::env::temp_dir().join(format!("se-ssh-shell-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root)?;
    let run = || -> Result<(), Box<dyn std::error::Error>> {
        let name = "probe's file";
        let probe = root.join(name);
        fs::write(
            &probe,
            b"#!/bin/sh\nIFS= read -r line\nprintf '%s\\000' \"$@\" \"$line\"\n",
        )?;
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o700))?;
        let args = ["a'b", r"a\'b\c", "$(printf sentinel)", "a b", "a\nb", ""];
        let command = build_remote_se_command(name, false, &args);
        let input = "request on private stdin";
        let expected = args
            .iter()
            .chain([&input])
            .flat_map(|arg| arg.bytes().chain([0]))
            .collect::<Vec<_>>();
        for shell in ["/bin/sh", "bash", "zsh", "fish", "nu"] {
            if shell != "/bin/sh"
                && Command::new(shell)
                    .arg("--version")
                    .output()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                continue;
            }
            let mut child = Command::new(shell)
                .current_dir(&root)
                .env("HOME", &root)
                .env("ZDOTDIR", &root)
                .env("XDG_CONFIG_HOME", &root)
                .env_remove("BASH_ENV")
                .env_remove("ENV")
                .args(["-c", &command])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            writeln!(child.stdin.take().ok_or("shell stdin missing")?, "{input}")?;
            let output = child.wait_with_output()?;
            assert!(
                output.status.success(),
                "{shell}: {:?}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, expected, "{shell}");
        }
        Ok(())
    };
    let outcome = run();
    let cleanup = fs::remove_dir_all(&root);
    outcome?;
    cleanup?;
    Ok(())
}
