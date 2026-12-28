//! Verify image reuse, fused Windows/Unix staging transactions, and platform discovery bounds.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use se_remote_host::native_image::test_support::{
    CACHE_PREPARED, CLEANUP_FAILED, VERIFY_FAILED, WINDOWS_COMMAND_MAX_CHARS, accept_windows,
    cached_windows, discover_platform_with, has_marker, hash_local_image, publish_windows,
    reuse_or_describe, starts_with_marker,
};
#[cfg(unix)]
use se_remote_host::native_image::test_support::{cached, publish};
use se_remote_host::ssh::{FileStamp, PreparedImage, RemotePlatform};
use se_remote_host::ssh_transport::{SshFailure, SshOutcome};
use se_types::Sha256;

type Check = Result<(), Box<dyn std::error::Error>>;

fn decode_windows(encoded: &str) -> Result<String, Box<dyn std::error::Error>> {
    let b64 = encoded
        .split(' ')
        .next_back()
        .ok_or("missing encoded command")?;
    let raw = STANDARD.decode(b64)?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(String::from_utf16(&units)?)
}

#[test]
fn prepared_image_rejects_invalid_size_and_nanos() {
    let valid = PreparedImage {
        digest: Sha256::from_bytes([1; 32]),
        platform: RemotePlatform::LinuxX86_64,
        stamp: Some(FileStamp {
            size: 4096,
            modified_secs: 1_700_000_000,
            modified_nanos: 999_999_999,
            unix_inode: Some((1, 2)),
        }),
    };
    assert!(valid.validate().is_ok());

    for bad in [
        FileStamp {
            size: 0,
            modified_secs: 10,
            modified_nanos: 0,
            unix_inode: None,
        },
        FileStamp {
            size: 4 * 1024 * 1024 * 1024 + 1,
            modified_secs: 10,
            modified_nanos: 0,
            unix_inode: None,
        },
        FileStamp {
            size: 128,
            modified_secs: 10,
            modified_nanos: 1_000_000_000,
            unix_inode: None,
        },
    ] {
        let img = PreparedImage {
            digest: Sha256::from_bytes([1; 32]),
            platform: RemotePlatform::WindowsX64,
            stamp: Some(bad),
        };
        assert!(img.validate().is_err());
    }
}

#[tokio::test]
async fn reuse_or_describe_skips_rehash_and_detects_mutation() -> Check {
    let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => RemotePlatform::LinuxX86_64,
        ("windows", "x86_64") => RemotePlatform::WindowsX64,
        ("macos", "aarch64") => RemotePlatform::DarwinArm64,
        ("macos", "x86_64") => RemotePlatform::DarwinX86_64,
        _ => return Ok(()),
    };
    let path = std::env::temp_dir().join(format!(
        "se-prepared-reuse-{}.bin",
        se_types::hex_lower(&se_remote_host::session::entropy::<8>()?)
    ));
    std::fs::write(&path, b"stateengine-fixture-binary-payload")?;
    let (expected, digest, stamp) = hash_local_image(&path).await?;
    let prepared = PreparedImage {
        digest,
        platform,
        stamp,
    };
    // Unreachable dummy host proves reuse completes with zero SSH probes and zero disk re-hash.
    let reused = reuse_or_describe("nonexistent.invalid", &path, Some(&prepared)).await?;
    assert_eq!(reused.expected, expected);
    assert_eq!(reused.prepared.digest, digest);
    assert_eq!(reused.prepared.platform, platform);

    // Mutating the file or mismatching the stamp invalidates reuse so stale metadata is never trusted.
    let stale = PreparedImage {
        digest,
        platform,
        stamp: Some(FileStamp {
            size: expected,
            modified_secs: 1,
            modified_nanos: 0,
            unix_inode: None,
        }),
    };
    std::fs::write(&path, b"stateengine-fixture-binary-payload-mutated")?;
    // Keep the mutated file on disk so reuse must be invalidated by FileStamp, not ENOENT.
    let res_mutated = reuse_or_describe("nonexistent.invalid", &path, Some(&prepared)).await;
    let res_stale = reuse_or_describe("nonexistent.invalid", &path, Some(&stale)).await;
    std::fs::remove_file(&path)?;
    assert!(res_mutated.is_err());
    assert!(res_stale.is_err());
    Ok(())
}

#[tokio::test]
async fn discover_platform_minimizes_probes_and_fails_closed_on_spoofed_output() -> Check {
    let make = |success, exit_code, stdout: &[u8], stderr_tail: &str| SshOutcome {
        success,
        exit_code,
        stdout: zeroize::Zeroizing::new(stdout.to_vec()),
        stderr_tail: stderr_tail.to_owned(),
        ssh_failure: None,
    };

    // Linux: 1 probe.
    let mut n = 0usize;
    let linux = discover_platform_with("box", |_| {
        n += 1;
        async { Ok(make(true, Some(0), b"Linux x86_64\n", "")) }
    })
    .await?;
    assert_eq!((linux, n), (RemotePlatform::LinuxX86_64, 1));

    // Windows OpenSSH: 2 probes (PowerShell immediately after uname fails; skips /bin/sh).
    let mut n = 0usize;
    let win = discover_platform_with("winbox", |_| {
        n += 1;
        let step = n;
        async move {
            if step == 1 {
                Ok(make(false, Some(1), b"", "'uname' is not recognized"))
            } else {
                Ok(make(true, Some(0), b"X64\r\n", ""))
            }
        }
    })
    .await?;
    assert_eq!((win, n), (RemotePlatform::WindowsX64, 2));

    // Non-POSIX Unix shell falls back to POSIX sh on probe 3.
    let mut n = 0usize;
    let nu = discover_platform_with("nubox", |_| {
        n += 1;
        let step = n;
        async move {
            match step {
                1 => Ok(make(false, Some(1), b"", "bad flag")),
                2 => Ok(make(false, Some(127), b"", "no powershell")),
                _ => Ok(make(true, Some(0), b"Darwin arm64\n", "")),
            }
        }
    })
    .await?;
    assert_eq!((nu, n), (RemotePlatform::DarwinArm64, 3));

    // Adversarial/spoofed outputs fail closed.
    for spoof in [
        &b"Linux x86_64\n$(id)\n"[..],
        b"\x1b[31mLinux x86_64\n",
        b"X64\r\nextra\r\n",
        b"\xff\xfe",
    ] {
        let res = discover_platform_with(
            "evil",
            |_| async move { Ok(make(true, Some(0), spoof, "")) },
        )
        .await;
        assert!(res.is_err(), "spoofed output must fail closed: {spoof:?}");
    }
    Ok(())
}

#[tokio::test]
async fn discover_platform_short_circuits_only_on_classified_stderr() -> Check {
    // Silent exit 255 (empty stderr -> Unreachable(None)) must NOT short-circuit on probe 1;
    // a reachable Windows shell returning silent 255 still succeeds on probe 2.
    let mut n = 0usize;
    let silent_win = discover_platform_with("winbox-255", |_| {
        n += 1;
        let step = n;
        async move {
            if step == 1 {
                Ok(SshOutcome {
                    success: false,
                    exit_code: Some(255),
                    stdout: zeroize::Zeroizing::new(Vec::new()),
                    stderr_tail: String::new(),
                    ssh_failure: Some(SshFailure::Unreachable(None)),
                })
            } else {
                Ok(SshOutcome {
                    success: true,
                    exit_code: Some(0),
                    stdout: zeroize::Zeroizing::new(b"X64\r\n".to_vec()),
                    stderr_tail: String::new(),
                    ssh_failure: None,
                })
            }
        }
    })
    .await?;
    assert_eq!((silent_win, n), (RemotePlatform::WindowsX64, 2));

    // Stderr-classified transport/auth/host-key failure (exit 255) short-circuits on probe 1.
    let mut n = 0usize;
    let refused = discover_platform_with("downbox", |_| {
        n += 1;
        async {
            Ok(SshOutcome {
                success: false,
                exit_code: Some(255),
                stdout: zeroize::Zeroizing::new(Vec::new()),
                stderr_tail: "ssh: connect to host downbox port 22: Connection refused".into(),
                ssh_failure: Some(SshFailure::ConnectionRefused),
            })
        }
    })
    .await;
    assert!(refused.is_err());
    assert_eq!(
        n, 1,
        "classified SSH transport failure must short-circuit on probe 1"
    );
    Ok(())
}

#[test]
fn windows_fused_transactions_fit_cmd_limit_and_preserve_security_guards() -> Check {
    let digest = "a".repeat(64);
    let dir = format!(".stateengine-runtime/{digest}");
    let path = format!("{dir}/se.exe");
    let upload = format!("{path}.upload-{}", "b".repeat(32));

    let cached_cmd = cached_windows(&dir, &path, &digest);
    assert!(cached_cmd.len() <= WINDOWS_COMMAND_MAX_CHARS);
    let cached_ps = decode_windows(&cached_cmd)?;
    assert!(cached_ps.contains("image-cache-refused:"));
    assert!(cached_ps.contains("Write-Output 'image-cache-prepared'"));
    assert!(cached_ps.contains("Get-FileHash -LiteralPath $p -Algorithm SHA256"));
    assert!(cached_ps.contains(&format!("-ne '{digest}'")));

    let pub_cmd = publish_windows(&upload, &path, &digest);
    assert!(pub_cmd.len() <= WINDOWS_COMMAND_MAX_CHARS);
    let pub_ps = decode_windows(&pub_cmd)?;
    for needle in [
        "[IO.File]::Move($s,$d)",
        "image-publish-refused:move-failed:",
        VERIFY_FAILED,
        CLEANUP_FAILED,
        "if ($moved) { $ok=(Chk $d '') }",
    ] {
        assert!(pub_ps.contains(needle), "missing {needle}");
    }
    assert!(pub_ps.contains(&format!("$ok=(Chk $d '{digest}')")));

    let acc_cmd = accept_windows(
        &path,
        &["remote", "__accept", "--source-host", &digest, "--json"],
    )
    .ok_or("standard accept fits fused limit")?;
    assert!(acc_cmd.len() <= WINDOWS_COMMAND_MAX_CHARS);
    let acc_ps = decode_windows(&acc_cmd)?;
    assert!(acc_ps.contains("Get-Acl -LiteralPath $p"));
    assert!(acc_ps.contains("Write-Output 'image-verification-failed'; exit 1"));
    assert!(acc_ps.contains("$ErrorActionPreference='Continue';"));
    assert!(acc_ps.contains("& $p @args"));

    let evil = "a\u{2019}; $(calc) 'quoted' `id` $HOME\n";
    let inj_cmd =
        accept_windows(&path, &["init", "--repo", evil, "--json"]).ok_or("short arg fits")?;
    let inj_ps = decode_windows(&inj_cmd)?;
    assert!(!inj_ps.contains(evil));
    assert!(!inj_ps.contains("$(calc)"));
    assert!(!inj_ps.contains("`id`"));

    assert!(accept_windows(&path, &["init", "--repo", &"x".repeat(3000)]).is_none());
    Ok(())
}

#[test]
fn marker_parsers_handle_lf_crlf_and_reject_spoofed_text() {
    for ok in [
        &b"image-cache-prepared\n"[..],
        b"image-cache-prepared\r\n",
        b"image-cache-prepared\r\nextra\r\n",
    ] {
        assert!(starts_with_marker(ok, CACHE_PREPARED));
    }
    for bad in [
        &b"image-cache-prepared"[..],
        b"image-cache-prepared-spoof\n",
        b"image-cache-prepared ok\r\n",
        b"noise\nimage-cache-prepared\n",
    ] {
        assert!(!starts_with_marker(bad, CACHE_PREPARED));
    }
    assert!(starts_with_marker(
        b"image-verification-failed\r\n",
        VERIFY_FAILED
    ));
    assert!(!starts_with_marker(
        b"{\"error\":\"image-verification-failed\"}\n",
        VERIFY_FAILED
    ));
    assert!(has_marker(
        b"foo\r\nimage-cleanup-failed\r\n",
        CLEANUP_FAILED
    ));
    assert!(has_marker(b"foo\nimage-cleanup-failed\n", CLEANUP_FAILED));
    assert!(!has_marker(b"foo image-cleanup-failed\r\n", CLEANUP_FAILED));
}

#[cfg(unix)]
#[test]
fn unix_fused_cached_and_publish_execute_against_real_sh_and_fail_closed() -> Check {
    use sha2::{Digest, Sha256 as Sha256Hasher};
    use std::os::unix::fs::PermissionsExt;

    let suffix = se_types::hex_lower(&se_remote_host::session::entropy::<8>()?);
    let root = std::env::temp_dir().join(format!("se-tx-unix-{suffix}"));
    let home = root.join("home with spaces");
    std::fs::create_dir_all(&home)?;
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755))?;
    let run = |cmd: &str| {
        std::process::Command::new("/bin/sh")
            .current_dir(&home)
            .args(["-c", cmd])
            .output()
    };

    let payload = b"stateengine-unix-fused-binary";
    let digest = se_types::hex_lower(&Sha256Hasher::digest(payload));
    let dir = format!(".stateengine-runtime/{digest}");
    let path = format!("{dir}/se");
    let upload = format!("{path}.upload-n1");
    let apple = cfg!(target_os = "macos");

    let miss = run(&cached(&dir, &path, &digest, apple))?;
    assert!(!miss.status.success());
    assert!(starts_with_marker(&miss.stdout, CACHE_PREPARED));

    std::fs::write(home.join(&upload), b"corrupt")?;
    let bad = run(&publish(&upload, &path, &digest, apple))?;
    assert!(!bad.status.success());
    assert!(has_marker(&bad.stdout, VERIFY_FAILED));
    assert!(!home.join(&upload).exists());
    assert!(!home.join(&path).exists());

    std::fs::write(home.join(&upload), payload)?;
    assert!(
        run(&publish(&upload, &path, &digest, apple))?
            .status
            .success()
    );
    assert!(!home.join(&upload).exists());
    assert!(home.join(&path).exists());

    let hit = run(&cached(&dir, &path, &digest, apple))?;
    assert!(hit.status.success());
    assert!(starts_with_marker(&hit.stdout, CACHE_PREPARED));

    let upload2 = format!("{path}.upload-n2");
    std::fs::write(home.join(&upload2), payload)?;
    assert!(
        run(&publish(&upload2, &path, &digest, apple))?
            .status
            .success()
    );
    assert!(!home.join(&upload2).exists());

    std::fs::set_permissions(
        home.join(".stateengine-runtime"),
        std::fs::Permissions::from_mode(0o775),
    )?;
    let bad_dir = run(&cached(&dir, &path, &digest, apple))?;
    assert!(!bad_dir.status.success());
    assert!(!starts_with_marker(&bad_dir.stdout, CACHE_PREPARED));
    assert!(
        String::from_utf8_lossy(&bad_dir.stdout)
            .contains("image-cache-refused:group-or-other-writable:")
    );

    std::fs::remove_dir_all(&root)?;
    Ok(())
}
