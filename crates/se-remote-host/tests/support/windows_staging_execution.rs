//! Run the encoded staging payload in native Windows PowerShell.
use super::{check, powershell, prepare, publish, remove, tests::decode_windows, verify};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
const DIRECTORY: &str = ".stateengine-runtime/hash";
const IMAGE: &str = ".stateengine-runtime/hash/se.exe";
const UPLOAD: &str = ".stateengine-runtime/hash/se.exe.upload-first";
const SECOND: &str = ".stateengine-runtime/hash/se.exe.upload-second";

struct Profile(PathBuf);

impl Profile {
    fn new(label: &str) -> Check<Self> {
        let suffix = se_types::hex_lower(&crate::session::entropy::<8>()?);
        let path = std::env::temp_dir().join(format!("{label}-{suffix}"));
        fs::create_dir(&path)?;
        let profile = Self(path);
        success(run(
            &profile.0,
            &powershell(
                r#"$ErrorActionPreference='Stop';
$i=Get-Item -LiteralPath $HOME -Force; $a=$i.GetAccessControl('Access');
$a.SetAccessRuleProtection($true,$false);
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;
$a.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')));
$i.SetAccessControl($a)"#,
            ),
        )?)?;
        Ok(profile)
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "could not remove PowerShell fixture {}: {error}",
                self.0.display()
            );
        }
    }
}

fn command(profile: &Path, encoded: &str) -> Command {
    // Set the subprocess profile and confirm PowerShell resolved it before
    // running any production or setup code that can create or alter paths.
    let script = format!(
        "if ($HOME -cne $env:SE_TEST_PROFILE) {{ throw 'fixture profile mismatch' }};\n{}",
        decode_windows(encoded)
    );
    let mut command = Command::new("powershell.exe");
    command.args(powershell(&script).split_whitespace().skip(1));
    command.env("USERPROFILE", profile);
    command.env("SE_TEST_PROFILE", profile);
    command
}

fn run(profile: &Path, encoded: &str) -> Check<Output> {
    Ok(command(profile, encoded).output()?)
}

fn success(output: Output) -> Check {
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("PowerShell command failed: {output:?}").into())
    }
}

fn refused(output: Output, marker: &str, path: &Path) {
    assert!(!output.status.success(), "{output:?}");
    let expected = format!("{marker}:{}", path.display()).replace('/', "\\");
    let stdout = String::from_utf8_lossy(&output.stdout).replace('/', "\\");
    assert!(stdout.lines().any(|line| line == expected), "{output:?}");
}

#[test]
fn native_staging_verifies_and_publishes_under_plain_and_unicode_profiles() -> Check {
    let original = b"fixture image bytes";
    let digest = se_types::hex_lower(&Sha256::digest(original));
    let corrupt = [b'x'; b"fixture image bytes".len()];
    for label in ["se-staging-plain", "se staging 雪 profile"] {
        let profile = Profile::new(label)?;
        success(run(&profile.0, &prepare(DIRECTORY, true, false))?)?;
        success(run(&profile.0, &prepare(DIRECTORY, true, false))?)?;
        let upload = profile.0.join(UPLOAD);
        for wrong in [&original[..4], &corrupt] {
            fs::write(&upload, wrong)?;
            let result = run(&profile.0, &verify(UPLOAD, &digest, true, false))?;
            assert!(!result.status.success(), "{result:?}");
            assert!(!profile.0.join(IMAGE).try_exists()?);
        }
        fs::write(&upload, original)?;
        success(run(&profile.0, &verify(UPLOAD, &digest, true, false))?)?;
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&upload)?;
        refused(
            run(&profile.0, &publish(UPLOAD, IMAGE, true))?,
            "image-publish-refused:move-failed",
            &profile.0.join(IMAGE),
        );
        assert!(!profile.0.join(IMAGE).try_exists()?);
        drop(locked);

        fs::write(profile.0.join(SECOND), original)?;
        success(run(&profile.0, &verify(SECOND, &digest, true, false))?)?;
        let start = |upload| {
            command(&profile.0, &publish(upload, IMAGE, true))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        };
        let first = start(UPLOAD)?;
        let second = start(SECOND);
        let first = first.wait_with_output()?;
        let second = second?.wait_with_output()?;
        assert_ne!(first.status.success(), second.status.success());
        let (loser, staged) = if first.status.success() {
            (second, SECOND)
        } else {
            (first, UPLOAD)
        };
        refused(
            loser,
            "image-publish-refused:incumbent",
            &profile.0.join(IMAGE),
        );
        success(run(&profile.0, &check(IMAGE, true, false))?)?;
        success(run(&profile.0, &verify(IMAGE, &digest, true, false))?)?;
        success(run(&profile.0, &remove(staged, true))?)?;
        assert!(!profile.0.join(staged).try_exists()?);
    }
    Ok(())
}

#[test]
fn native_prepare_refuses_foreign_writable_and_reparse_directories() -> Check {
    let profile = Profile::new("se staging unsafe 雪")?;
    let cache = profile.0.join(".stateengine-runtime");
    // Windows PowerShell can create AppData under USERPROFILE on startup.
    // A regular file in the path keeps this profile uncreatable.
    let blocker = profile.0.join("blocker.txt");
    fs::write(&blocker, b"not a directory")?;
    let missing = blocker.join("home");
    refused(
        run(&missing, &prepare(DIRECTORY, true, false))?,
        "image-cache-refused:stat-failed",
        &missing,
    );
    success(run(&profile.0, &prepare(DIRECTORY, true, false))?)?;
    success(run(
        &profile.0,
        &powershell(
            r#"$ErrorActionPreference='Stop';
$p=Join-Path $HOME '.stateengine-runtime'; $i=Get-Item -LiteralPath $p -Force; $a=$i.GetAccessControl('Access');
$sid=[Security.Principal.SecurityIdentifier]'S-1-1-0';
$a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'Write','None','None','Allow')));
$i.SetAccessControl($a)"#,
        ),
    )?)?;
    refused(
        run(&profile.0, &prepare(DIRECTORY, true, false))?,
        "image-cache-refused:foreign-write-access",
        &cache,
    );
    fs::remove_dir_all(&cache)?;
    let target = profile.0.join("junction-target");
    fs::create_dir(&target)?;
    success(run(
        &profile.0,
        &powershell(
            r#"$ErrorActionPreference='Stop';
New-Item -ItemType Junction -Path (Join-Path $HOME '.stateengine-runtime') -Value (Join-Path $HOME 'junction-target') | Out-Null"#,
        ),
    )?)?;
    refused(
        run(&profile.0, &prepare(DIRECTORY, true, false))?,
        "image-cache-refused:unsafe-path",
        &cache,
    );
    assert!(!target.join("hash").try_exists()?);
    Ok(())
}
