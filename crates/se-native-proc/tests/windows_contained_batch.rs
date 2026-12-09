//! `CreateProcessW` hands a `.bat`/`.cmd` target to `cmd.exe`, which re-parses
//! the command line and ignores argv quoting (CVE-2024-24576). Contained
//! launches refuse such targets, including disguised extensions, before any
//! process exists; ordinary images still launch.
#![cfg(windows)]

use se_native_proc::{ContainedChild, ContainedChildSpec};
use std::{error::Error, ffi::OsString, io::ErrorKind, path::PathBuf};

type Judged = Result<(), Box<dyn Error>>;

fn spec(command: impl Into<OsString>, args: &[&str]) -> ContainedChildSpec {
    ContainedChildSpec {
        command: command.into(),
        args: args.iter().map(OsString::from).collect(),
        cwd: std::env::temp_dir(),
        env: Vec::new(),
    }
}

#[test]
fn batch_targets_are_refused_before_cmd_exe_can_parse_arguments() -> Judged {
    for command in [
        "run.bat",
        r"C:\tools\RUN.CMD",
        "x.Bat. . ",
        "dir/sub/x.cmd...",
        r"\\server\share\deploy.cMd ",
        "run.bat::$DATA",
        r"C:\tools\x.cmd:stream:$DATA",
        "y.bat .::$DATA",
        "C:deploy.bat",
    ] {
        let refused = ContainedChild::spawn(spec(command, &["\"&whoami"]))
            .err()
            .ok_or_else(|| format!("{command:?} launched a batch script"))?;
        assert_eq!(refused.kind(), ErrorKind::InvalidInput, "{command:?}");
        assert!(
            refused
                .to_string()
                .starts_with("batch scripts cannot receive"),
            "{command:?} refused for another cause: {refused}"
        );
    }
    Ok(())
}

#[test]
fn a_nul_cannot_hide_a_batch_target_from_the_refusal() -> Judged {
    let refused = ContainedChild::spawn(spec("evil.bat\0.exe", &["\"&whoami"]))
        .err()
        .ok_or("a NUL-truncated batch target launched")?;
    assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    assert!(refused.to_string().contains("NUL"), "{refused}");
    Ok(())
}

#[test]
fn an_ordinary_image_still_launches() -> Judged {
    let system = std::env::var_os("SystemRoot").ok_or("SystemRoot is unset")?;
    let cmd = PathBuf::from(system).join("System32").join("cmd.exe");
    let (mut child, _stdout, _stderr) =
        ContainedChild::spawn(spec(cmd, &["/d", "/c", "exit", "7"]))?;
    assert_eq!(child.wait()?.exit_code, Some(7));
    Ok(())
}
