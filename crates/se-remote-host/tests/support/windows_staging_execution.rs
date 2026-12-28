//! Run the live fused Windows staging and accept transactions in native Windows PowerShell.
use super::super::transactions::{
    CACHE_PREPARED, VERIFY_FAILED, accept_windows, cached_windows, has_marker, publish_windows,
    starts_with_marker,
};
use super::{check, powershell, remove, tests::decode_windows};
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
fn native_fused_staging_verifies_and_publishes_under_plain_and_unicode_profiles() -> Check {
    let original = b"fixture image bytes";
    let digest = se_types::hex_lower(&Sha256::digest(original));
    let corrupt = [b'x'; b"fixture image bytes".len()];
    for label in ["se-staging-plain", "se staging 雪 profile"] {
        let profile = Profile::new(label)?;

        let miss = run(&profile.0, &cached_windows(DIRECTORY, IMAGE, &digest))?;
        assert!(!miss.status.success(), "{miss:?}");
        assert!(starts_with_marker(&miss.stdout, CACHE_PREPARED), "{miss:?}");

        let upload = profile.0.join(UPLOAD);
        for wrong in [&original[..4], &corrupt] {
            fs::write(&upload, wrong)?;
            let result = run(&profile.0, &publish_windows(UPLOAD, IMAGE, &digest))?;
            assert!(!result.status.success(), "{result:?}");
            assert!(has_marker(&result.stdout, VERIFY_FAILED), "{result:?}");
            assert!(!profile.0.join(IMAGE).try_exists()?);
            assert!(!upload.try_exists()?);
        }

        fs::write(&upload, original)?;
        // FILE_SHARE_READ lets publish_windows hash the upload before hitting move-failed.
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&upload)?;
        refused(
            run(&profile.0, &publish_windows(UPLOAD, IMAGE, &digest))?,
            "image-publish-refused:move-failed",
            &profile.0.join(IMAGE),
        );
        assert!(!profile.0.join(IMAGE).try_exists()?);
        drop(locked);
        success(run(&profile.0, &remove(UPLOAD, true))?)?;
        assert!(!upload.try_exists()?);

        fs::write(&upload, original)?;
        fs::write(profile.0.join(SECOND), original)?;
        let start = |u| {
            command(&profile.0, &publish_windows(u, IMAGE, &digest))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        };
        let first = start(UPLOAD)?;
        let second = start(SECOND);
        let first = first.wait_with_output()?;
        let second = second?.wait_with_output()?;
        success(first)?;
        success(second)?;
        assert!(!upload.try_exists()?);
        assert!(!profile.0.join(SECOND).try_exists()?);

        let hit = run(&profile.0, &cached_windows(DIRECTORY, IMAGE, &digest))?;
        assert!(hit.status.success(), "{hit:?}");
        assert!(starts_with_marker(&hit.stdout, CACHE_PREPARED), "{hit:?}");
        success(run(&profile.0, &check(IMAGE, true, false))?)?;

        fs::write(profile.0.join(IMAGE), corrupt)?;
        let tampered_cache = run(&profile.0, &cached_windows(DIRECTORY, IMAGE, &digest))?;
        assert!(!tampered_cache.status.success(), "{tampered_cache:?}");
        assert!(starts_with_marker(&tampered_cache.stdout, CACHE_PREPARED));
        fs::write(&upload, original)?;
        let tampered_pub = run(&profile.0, &publish_windows(UPLOAD, IMAGE, &digest))?;
        assert!(!tampered_pub.status.success(), "{tampered_pub:?}");
        assert!(
            has_marker(&tampered_pub.stdout, VERIFY_FAILED),
            "{tampered_pub:?}"
        );
        assert!(!upload.try_exists()?);
    }
    Ok(())
}

#[test]
fn native_fused_cache_refuses_foreign_writable_and_reparse_directories() -> Check {
    let digest = "a".repeat(64);
    let profile = Profile::new("se staging unsafe 雪")?;
    let cache = profile.0.join(".stateengine-runtime");
    // Windows PowerShell can create AppData under USERPROFILE on startup.
    // A regular file in the path keeps this profile uncreatable.
    let blocker = profile.0.join("blocker.txt");
    fs::write(&blocker, b"not a directory")?;
    let missing = blocker.join("home");
    let out = run(&missing, &cached_windows(DIRECTORY, IMAGE, &digest))?;
    assert!(!starts_with_marker(&out.stdout, CACHE_PREPARED), "{out:?}");
    refused(out, "image-cache-refused:stat-failed", &missing);

    let miss = run(&profile.0, &cached_windows(DIRECTORY, IMAGE, &digest))?;
    assert!(starts_with_marker(&miss.stdout, CACHE_PREPARED), "{miss:?}");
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
    let writable = run(&profile.0, &cached_windows(DIRECTORY, IMAGE, &digest))?;
    assert!(
        !starts_with_marker(&writable.stdout, CACHE_PREPARED),
        "{writable:?}"
    );
    refused(writable, "image-cache-refused:foreign-write-access", &cache);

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
    let junction = run(&profile.0, &cached_windows(DIRECTORY, IMAGE, &digest))?;
    assert!(
        !starts_with_marker(&junction.stdout, CACHE_PREPARED),
        "{junction:?}"
    );
    refused(junction, "image-cache-refused:unsafe-path", &cache);
    assert!(!target.join("hash").try_exists()?);
    Ok(())
}

#[test]
fn native_fused_accept_verifies_and_passes_literal_args() -> Check {
    let digest = "a".repeat(64);
    let profile = Profile::new("se-accept-plain")?;
    let miss = run(&profile.0, &cached_windows(DIRECTORY, IMAGE, &digest))?;
    assert!(starts_with_marker(&miss.stdout, CACHE_PREPARED), "{miss:?}");

    let missing_accept = accept_windows(".stateengine-runtime/hash/missing.exe", &["--json"])
        .ok_or("accept_windows fits limit")?;
    let missing_out = run(&profile.0, &missing_accept)?;
    assert!(!missing_out.status.success(), "{missing_out:?}");
    assert!(
        starts_with_marker(&missing_out.stdout, VERIFY_FAILED),
        "{missing_out:?}"
    );

    let helper_rel = ".stateengine-runtime/hash/echo.cmd";
    fs::write(
        profile.0.join(helper_rel),
        "@echo off\r\necho ARG=%~1\r\nexit /b 7\r\n",
    )?;
    let accept_cmd =
        accept_windows(helper_rel, &["lit$(id)'q`"]).ok_or("accept_windows fits limit")?;
    let accept_out = run(&profile.0, &accept_cmd)?;
    assert_eq!(accept_out.status.code(), Some(7), "{accept_out:?}");
    assert!(
        String::from_utf8_lossy(&accept_out.stdout).contains("ARG=lit$(id)'q`"),
        "{accept_out:?}"
    );
    Ok(())
}
