//! Exercise the production package lookup on each host; these fixtures are not executed.
#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[path = "../../test-support/directory.rs"]
mod directory;
#[path = "../src/provider_image/windows_executable.rs"]
mod windows_executable;

use se_harness::provider_image::package_roots;
use se_types::Provider;
use std::{fs, io, path::Path};

type Check = Result<(), Box<dyn std::error::Error>>;

fn fixture(check: impl FnOnce(&Path) -> Check) -> Check {
    let root = directory::private_directory()?;
    check(&root)?;
    Ok(())
}

fn put(root: &Path, relative: &str, bytes: &[u8]) -> io::Result<std::path::PathBuf> {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().ok_or_else(|| io::Error::other("no parent"))?)?;
    fs::write(&path, bytes)?;
    Ok(path)
}

fn package(root: &Path) -> io::Result<()> {
    put(
        root,
        "node_modules/@openai/codex/package.json",
        br#"{"name":"@openai/codex","version":"0.0.0-test"}"#,
    )?;
    Ok(())
}

fn target() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64-pc-windows-msvc"
    } else {
        "x86_64-pc-windows-msvc"
    }
}

fn platform() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "codex-win32-arm64"
    } else {
        "codex-win32-x64"
    }
}

#[test]
fn extensionless_package_launcher_selects_native_payload() -> Check {
    fixture(|root| {
        package(root)?;
        let launcher = put(root, "codex", b"#!/bin/sh\nexec node launcher.js\n")?;
        let payload = put(
            root,
            &format!(
                "node_modules/@openai/codex/node_modules/@openai/{}/vendor/{}/bin/codex.exe",
                platform(),
                target()
            ),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&launcher, Some(Provider::Codex))?,
            Some(payload)
        );
        Ok(())
    })
}

#[test]
fn command_and_powershell_shims_find_hoisted_payloads() -> Check {
    fixture(|root| {
        package(root)?;
        let payload = put(
            root,
            &format!(
                "node_modules/@openai/{}/vendor/{}/bin/codex.exe",
                platform(),
                target()
            ),
            b"MZ native-header fixture",
        )?;
        for extension in ["cmd", "ps1"] {
            let shim = put(
                root,
                &format!("codex.{extension}"),
                b"synthetic script launcher",
            )?;
            assert_eq!(
                windows_executable::resolve(&shim, Some(Provider::Codex))?,
                Some(payload.clone())
            );
            assert_eq!(
                windows_executable::resolve(&root.join("codex"), Some(Provider::Codex))?,
                Some(payload.clone())
            );
            fs::remove_file(shim)?;
        }
        Ok(())
    })
}

#[test]
fn embedded_vendor_payload_is_available_to_an_explicit_shim() -> Check {
    fixture(|root| {
        package(root)?;
        let launcher = put(root, "codex.cmd", b"@echo off\n")?;
        let payload = put(
            root,
            &format!(
                "node_modules/@openai/codex/vendor/{}/bin/codex.exe",
                target()
            ),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&launcher, Some(Provider::Codex))?,
            Some(payload)
        );
        Ok(())
    })
}

#[test]
fn native_executable_takes_precedence_over_a_script() -> Check {
    fixture(|root| {
        put(root, "codex", b"#!/bin/sh\n")?;
        let image = put(root, "codex.exe", b"MZ native-header fixture")?;
        for provider in [None, Some(Provider::Claude), Some(Provider::Codex)] {
            assert_eq!(
                windows_executable::resolve(&root.join("codex"), provider)?,
                Some(image.clone())
            );
            assert_eq!(
                windows_executable::resolve(&image, provider)?,
                Some(image.clone())
            );
        }
        Ok(())
    })
}

#[test]
fn scripts_and_missing_images_are_not_native_executables() -> Check {
    fixture(|root| {
        let launcher = put(root, "codex", b"#!/bin/sh\n")?;
        for provider in [None, Some(Provider::Claude), Some(Provider::Codex)] {
            assert_eq!(windows_executable::resolve(&launcher, provider)?, None);
        }
        assert_eq!(
            windows_executable::resolve(&root.join("absent"), None)?,
            None
        );
        let invalid = put(root, "broken.exe", b"script")?;
        assert_eq!(
            windows_executable::resolve(&invalid, None)
                .err()
                .ok_or("invalid image accepted")?
                .kind(),
            io::ErrorKind::InvalidData
        );
        Ok(())
    })
}

#[test]
fn package_lookup_requires_both_the_launcher_and_provider() -> Check {
    fixture(|root| {
        package(root)?;
        put(
            root,
            &format!(
                "node_modules/@openai/codex/vendor/{}/bin/codex.exe",
                target()
            ),
            b"MZ native-header fixture",
        )?;
        let launcher = root.join("codex");
        assert_eq!(
            windows_executable::resolve(&launcher, Some(Provider::Codex))?,
            None
        );
        put(root, "codex.cmd", b"synthetic script launcher")?;
        assert_eq!(
            windows_executable::resolve(&launcher, Some(Provider::Claude))?,
            None
        );
        assert_eq!(windows_executable::resolve(&launcher, None)?, None);
        Ok(())
    })
}

#[test]
fn unreadable_package_metadata_is_not_reported_absent() -> Check {
    fixture(|root| {
        let launcher = put(root, "codex.cmd", b"synthetic script launcher")?;
        for metadata in [
            b"{".to_vec(),
            br#"{"name":"different-package"}"#.to_vec(),
            vec![b' '; 65537],
        ] {
            put(root, "node_modules/@openai/codex/package.json", &metadata)?;
            assert_eq!(
                windows_executable::resolve(&launcher, Some(Provider::Codex))
                    .err()
                    .ok_or("bad metadata accepted")?
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        Ok(())
    })
}

#[test]
fn opencode_windows_shims_resolve_packaged_native_executable() -> Check {
    fixture(|root| {
        put(
            root,
            "node_modules/opencode-ai/package.json",
            br#"{"name":"opencode-ai","version":"0.0.0-test","bin":{"opencode":"./bin/opencode"}}"#,
        )?;
        let plat = if cfg!(target_arch = "aarch64") {
            "opencode-windows-arm64"
        } else {
            "opencode-windows-x64"
        };
        let payload = put(
            root,
            &format!("node_modules/{plat}/bin/opencode.exe"),
            b"MZ native-header fixture",
        )?;
        for extension in ["cmd", "ps1"] {
            let shim = put(
                root,
                &format!("opencode.{extension}"),
                b"synthetic script launcher",
            )?;
            assert_eq!(
                windows_executable::resolve(&shim, Some(Provider::Acp))?,
                Some(payload.clone())
            );
            assert_eq!(
                windows_executable::resolve(&root.join("opencode"), Some(Provider::Acp))?,
                Some(payload.clone())
            );
            fs::remove_file(shim)?;
        }
        Ok(())
    })
}

#[test]
fn opencode_scoped_cli_shims_resolve_declared_and_platform_executables() -> Check {
    fixture(|root| {
        put(
            root,
            "node_modules/@opencode/cli/package.json",
            br#"{"name":"@opencode/cli","version":"0.0.0-test","bin":{"opencode":"./bin/opencode.exe"}}"#,
        )?;
        let declared = put(
            root,
            "node_modules/@opencode/cli/bin/opencode.exe",
            b"MZ native-header fixture",
        )?;
        let expected_declared = se_proc::canonicalize_path(&declared)?;
        for extension in ["cmd", "ps1"] {
            let shim = put(
                root,
                &format!("opencode.{extension}"),
                b"synthetic script launcher",
            )?;
            assert_eq!(
                windows_executable::resolve(&shim, Some(Provider::Acp))?,
                Some(expected_declared.clone())
            );
            assert_eq!(
                windows_executable::resolve(&root.join("opencode"), Some(Provider::Acp))?,
                Some(expected_declared.clone())
            );
            fs::remove_file(shim)?;
        }

        fs::remove_file(&declared)?;
        let plat = if cfg!(target_arch = "aarch64") {
            "cli-windows-arm64"
        } else {
            "cli-windows-x64"
        };
        let nested = put(
            root,
            &format!("node_modules/@opencode/cli/node_modules/@opencode/{plat}/bin/opencode.exe"),
            b"MZ native-header fixture",
        )?;
        let expected_nested = if cfg!(windows) {
            se_proc::canonicalize_path(&nested)?
        } else {
            nested
        };
        let shim = put(root, "opencode.cmd", b"synthetic script launcher")?;
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))?,
            Some(expected_nested)
        );
        Ok(())
    })
}

#[test]
fn opencode_native_exe_takes_precedence_over_shim() -> Check {
    fixture(|root| {
        put(
            root,
            "opencode.cmd",
            b"@echo off
",
        )?;
        let image = put(root, "opencode.exe", b"MZ native-header fixture")?;
        assert_eq!(
            windows_executable::resolve(&root.join("opencode"), Some(Provider::Acp))?,
            Some(image)
        );
        Ok(())
    })
}

#[test]
fn grok_windows_shims_resolve_packaged_native_executable() -> Check {
    fixture(|root| {
        put(
            root,
            "node_modules/@xai-official/grok/package.json",
            br#"{"name":"@xai-official/grok","version":"1.0.0-test","bin":{"grok":"bin/grok"}}"#,
        )?;
        let plat = if cfg!(target_arch = "aarch64") {
            "grok-win32-arm64"
        } else {
            "grok-win32-x64"
        };
        let payload = put(
            root,
            &format!("node_modules/@xai-official/{plat}/bin/grok.exe"),
            b"MZ native-header fixture",
        )?;
        let expected = fs::canonicalize(&payload)?;
        #[cfg(windows)]
        let expected = se_proc::canonicalize_path(&expected)?;
        for extension in ["cmd", "ps1"] {
            let shim = put(
                root,
                &format!("grok.{extension}"),
                b"synthetic script launcher",
            )?;
            assert_eq!(
                windows_executable::resolve(&shim, Some(Provider::Acp))?,
                Some(expected.clone())
            );
            assert_eq!(
                windows_executable::resolve(&root.join("grok"), Some(Provider::Acp))?,
                Some(expected.clone())
            );
            fs::remove_file(shim)?;
        }
        Ok(())
    })
}

#[test]
fn grok_postinstall_home_resolution_and_containment() -> Check {
    fixture(|root| {
        put(root, "grok.cmd", b"@echo off\n")?;
        let image = put(root, "grok.exe", b"MZ native-header fixture")?;
        assert_eq!(
            windows_executable::resolve(&root.join("grok"), Some(Provider::Acp))?,
            Some(image)
        );

        let pkg = root.join("node_modules/@xai-official/grok");
        let meta: serde_json::Value = serde_json::from_slice(
            br#"{"name":"@xai-official/grok","version":"1.0.0-test","bin":{"grok":"bin/grok"}}"#,
        )?;
        fs::create_dir_all(&pkg)?;

        let grok_home = root.join("custom-grok-home");
        let user_profile = root.join("user-profile");
        let home_exe = put(
            root,
            "custom-grok-home/bin/grok.exe",
            b"MZ native-header fixture",
        )?;
        let profile_exe = put(
            root,
            "user-profile/.grok/bin/grok.exe",
            b"MZ native-header fixture",
        )?;
        let expected_home = fs::canonicalize(&home_exe)?;
        let expected_profile = fs::canonicalize(&profile_exe)?;
        #[cfg(windows)]
        let expected_home = se_proc::canonicalize_path(&expected_home)?;
        #[cfg(windows)]
        let expected_profile = se_proc::canonicalize_path(&expected_profile)?;

        // Explicit GROK_HOME wins over USERPROFILE.
        assert_eq!(
            windows_executable::grok_image_with_homes(
                &pkg,
                "grok",
                &meta,
                Some(grok_home.as_os_str().to_owned()),
                Some(user_profile.as_os_str().to_owned()),
            )?,
            Some(expected_home)
        );
        // Explicit non-absolute GROK_HOME must NOT fall back to USERPROFILE.
        assert_eq!(
            windows_executable::grok_image_with_homes(
                &pkg,
                "grok",
                &meta,
                Some(std::ffi::OsString::from("relative/grok")),
                Some(user_profile.as_os_str().to_owned()),
            )?,
            None
        );
        // Absent or empty GROK_HOME falls back to USERPROFILE/.grok/bin/grok.exe.
        for absent in [None, Some(std::ffi::OsString::new())] {
            assert_eq!(
                windows_executable::grok_image_with_homes(
                    &pkg,
                    "grok",
                    &meta,
                    absent,
                    Some(user_profile.as_os_str().to_owned()),
                )?,
                Some(expected_profile.clone())
            );
        }

        // Symlink escape out of GROK_HOME/bin is rejected with InvalidData.
        #[cfg(unix)]
        {
            let escape_target = put(root, "outside-binary.exe", b"MZ native-header fixture")?;
            let escape_home = root.join("escape-grok-home");
            fs::create_dir_all(escape_home.join("bin"))?;
            std::os::unix::fs::symlink(&escape_target, escape_home.join("bin/grok.exe"))?;
            let err = windows_executable::grok_image_with_homes(
                &pkg,
                "grok",
                &meta,
                Some(escape_home.as_os_str().to_owned()),
                None,
            )
            .err()
            .ok_or("symlink escape outside GROK_HOME/bin accepted")?;
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        Ok(())
    })
}

#[test]
fn muse_windows_shims_resolve_versioned_native_executable() -> Check {
    fixture(|root| {
        for version in ["1.5.0-R11039.1", "1.5.0-R11039"] {
            put(root, ".muse-version", format!("{version}\n").as_bytes())?;
            let payload = put(
                root,
                &format!("muse-bin-{version}.exe"),
                b"MZ native-header fixture",
            )?;
            let expected = fs::canonicalize(&payload)?;
            #[cfg(windows)]
            let expected = se_proc::canonicalize_path(&expected)?;

            for extension in ["cmd", "bat", "ps1"] {
                let shim = put(
                    root,
                    &format!("muse.{extension}"),
                    b"synthetic script launcher",
                )?;
                assert_eq!(
                    windows_executable::resolve(&shim, Some(Provider::Acp))?,
                    Some(expected.clone())
                );
                assert_eq!(
                    windows_executable::resolve(&root.join("muse"), Some(Provider::Acp))?,
                    Some(expected.clone())
                );
                assert_eq!(
                    windows_executable::resolve(&shim, Some(Provider::Claude))?,
                    None
                );
                assert_eq!(windows_executable::resolve(&shim, None)?, None);
                fs::remove_file(shim)?;
            }

            let non_launcher = put(root, "muse.txt", b"notes")?;
            assert_eq!(
                windows_executable::resolve(&non_launcher, Some(Provider::Acp))?,
                None
            );
            fs::remove_file(non_launcher)?;
            fs::remove_file(&payload)?;
        }

        // Direct native muse.exe takes precedence over shim + .muse-version.
        put(root, "muse.cmd", b"@echo off\n")?;
        put(root, ".muse-version", b"1.5.0-R11039.1\n")?;
        let direct = put(root, "muse.exe", b"MZ native-header fixture")?;
        assert_eq!(
            windows_executable::resolve(&root.join("muse"), Some(Provider::Acp))?,
            Some(direct)
        );
        Ok(())
    })
}

#[test]
fn muse_windows_resolver_rejects_invalid_versions_escapes_and_non_pe() -> Check {
    fixture(|root| {
        let shim = put(root, "muse.cmd", b"@echo off\n")?;
        // Missing .muse-version returns None.
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))?,
            None
        );

        // Missing target binary for a valid version returns None.
        put(root, ".muse-version", b"1.5.0-R11039.1\n")?;
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))?,
            None
        );

        // Non-PE muse-bin-*.exe fails closed with InvalidData.
        put(root, "muse-bin-1.5.0-R11039.1.exe", b"not-a-pe")?;
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))
                .err()
                .ok_or("non-PE muse binary accepted")?
                .kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_file(root.join("muse-bin-1.5.0-R11039.1.exe"))?;

        // Invalid, traversal, lowercase-r, oversized, and non-UTF-8 version files fail closed
        // with an actionable message naming .muse-version and how to recover.
        for bad in [
            b"".as_slice(),
            b"../evil",
            b"1.5.0-r11039.1",
            b"1.5.0-R11039.1.2",
            b"1.5.0-R11039.",
            &[0xff, 0xfe],
            &[b'1'; 129],
        ] {
            put(root, ".muse-version", bad)?;
            let err = windows_executable::resolve(&shim, Some(Provider::Acp))
                .err()
                .ok_or("invalid .muse-version accepted")?;
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            let msg = err.to_string();
            assert!(
                msg.contains(".muse-version") && msg.contains("reinstall Muse Code"),
                "msg={msg}"
            );
        }

        // Symlinks for .muse-version or muse-bin-*.exe are rejected without following.
        #[cfg(unix)]
        {
            let outside_ver = put(root, "outside/ver", b"1.5.0-R11039.1\n")?;
            let outside_exe = put(root, "outside/evil.exe", b"MZ native-header fixture")?;
            let dir_ver = root.join("esc-ver");
            let shim_ver = put(&dir_ver, "muse.cmd", b"@echo off\n")?;
            std::os::unix::fs::symlink(&outside_ver, dir_ver.join(".muse-version"))?;
            let err_ver = windows_executable::resolve(&shim_ver, Some(Provider::Acp))
                .err()
                .ok_or("escaping .muse-version symlink accepted")?;
            let msg_ver = err_ver.to_string();
            assert!(
                msg_ver.contains(".muse-version")
                    && msg_ver.contains("reinstall Muse Code")
                    && (matches!(
                        err_ver.kind(),
                        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
                    ) || msg_ver.to_ascii_lowercase().contains("symbolic link")),
                "unexpected kind={:?} err={msg_ver}",
                err_ver.kind()
            );

            let dir_exe = root.join("esc-exe");
            let shim_exe = put(&dir_exe, "muse.cmd", b"@echo off\n")?;
            put(&dir_exe, ".muse-version", b"1.5.0-R11039.1\n")?;
            std::os::unix::fs::symlink(&outside_exe, dir_exe.join("muse-bin-1.5.0-R11039.1.exe"))?;
            let err_exe = windows_executable::resolve(&shim_exe, Some(Provider::Acp))
                .err()
                .ok_or("escaping muse-bin symlink accepted")?;
            assert!(
                matches!(
                    err_exe.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
                ) || err_exe
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("symbolic link"),
                "unexpected kind={:?} err={err_exe}",
                err_exe.kind()
            );
        }
        Ok(())
    })
}

#[test]
fn muse_setup_command_survives_version_rotation_and_utf8_bom() -> Check {
    fixture(|root| {
        let shim = put(root, "muse.cmd", b"@echo off\n")?;
        put(root, ".muse-version", b"1.5.0-R11039.1\r\n")?;
        let v1 = put(
            root,
            "muse-bin-1.5.0-R11039.1.exe",
            b"MZ native-header fixture",
        )?;
        let expected_shim = se_proc::canonicalize_path(&shim)?;
        let expected_v1 = se_proc::canonicalize_path(&v1)?;

        // Setup persists the stable muse.cmd launcher rather than the ephemeral versioned binary.
        let saved = windows_executable::resolve_for_setup(&root.join("muse"), Some(Provider::Acp))?
            .ok_or("expected saved muse launcher")?;
        assert_eq!(saved, expected_shim);
        assert_eq!(
            windows_executable::resolve(&saved, Some(Provider::Acp))?,
            Some(expected_v1)
        );

        // Simulate a Muse self-update that removes v1 and writes a UTF-8 BOM + CRLF .muse-version.
        fs::remove_file(&v1)?;
        put(root, ".muse-version", b"\xef\xbb\xbf1.5.0-R12000.1\r\n")?;
        let v2 = put(
            root,
            "muse-bin-1.5.0-R12000.1.exe",
            b"MZ native-header fixture",
        )?;
        let expected_v2 = se_proc::canonicalize_path(&v2)?;
        assert_eq!(
            windows_executable::resolve(&saved, Some(Provider::Acp))?,
            Some(expected_v2.clone())
        );
        #[cfg(windows)]
        {
            let launch = windows_executable::resolve_launch(&saved, Some(Provider::Acp))?
                .ok_or("expected resolved muse launch")?;
            assert_eq!(launch.executable, expected_v2);
            assert!(
                launch.custody.is_some(),
                "expected retained executable custody"
            );
        }

        // A direct native muse.exe still takes precedence during setup.
        let direct = put(root, "muse.exe", b"MZ native-header fixture")?;
        assert_eq!(
            windows_executable::resolve_for_setup(&root.join("muse"), Some(Provider::Acp))?,
            Some(direct)
        );
        Ok(())
    })
}

fn copilot_platform() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "copilot-win32-arm64"
    } else {
        "copilot-win32-x64"
    }
}

#[test]
fn copilot_npm_package_resolves_nested_hoisted_and_rejects_escape() -> Check {
    fixture(|root| {
        put(
            root,
            "node_modules/@github/copilot/package.json",
            br#"{"name":"@github/copilot","version":"1.0.128","bin":{"copilot":"npm-loader.js"}}"#,
        )?;
        let shim = put(root, "copilot.cmd", b"@echo off\n")?;
        let nested = put(
            root,
            &format!(
                "node_modules/@github/copilot/node_modules/@github/{}/copilot.exe",
                copilot_platform()
            ),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&nested)?)
        );
        // Removing nested falls back to hoisted sibling package under @github.
        fs::remove_file(&nested)?;
        let hoisted = put(
            root,
            &format!("node_modules/@github/{}/copilot.exe", copilot_platform()),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&root.join("copilot"), Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&hoisted)?)
        );
        // Mixed-case scope directory (Windows NTFS casing) still resolves hoisted copilot.exe.
        let case_root = root.join("mixed-case-copilot");
        put(
            &case_root,
            "node_modules/@GitHub/copilot/package.json",
            br#"{"name":"@github/copilot","version":"1.0.128","bin":{"copilot":"npm-loader.js"}}"#,
        )?;
        let case_shim = put(&case_root, "copilot.cmd", b"@echo off\n")?;
        let case_hoisted = put(
            &case_root,
            &format!("node_modules/@GitHub/{}/copilot.exe", copilot_platform()),
            b"MZ native-header fixture",
        )?;
        // On case-insensitive filesystems (Windows NTFS / macOS APFS), lowercase "@github"
        // resolves the "@GitHub" directory, so hoisted resolution must succeed positively.
        if case_root.join("node_modules/@github").exists() {
            assert_eq!(
                windows_executable::resolve(&case_shim, Some(Provider::Acp))?,
                Some(se_proc::canonicalize_path(&case_hoisted)?)
            );
        } else {
            assert_eq!(
                windows_executable::resolve(&case_shim, Some(Provider::Acp))?,
                None
            );
        }
        // Non-ACP provider never resolves Copilot.
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Codex))?,
            None
        );
        // Direct native copilot.exe takes precedence over npm shim.
        let direct = put(root, "copilot.exe", b"MZ native-header fixture")?;
        assert_eq!(
            windows_executable::resolve(&root.join("copilot"), Some(Provider::Acp))?,
            Some(direct)
        );
        #[cfg(unix)]
        {
            let esc_root = root.join("esc-copilot");
            put(
                &esc_root,
                "node_modules/@github/copilot/package.json",
                br#"{"name":"@github/copilot","version":"1.0.128","bin":{"copilot":"npm-loader.js"}}"#,
            )?;
            let esc_shim = put(&esc_root, "copilot.cmd", b"@echo off\n")?;
            let outside = put(root, "outside/evil.exe", b"MZ native-header fixture")?;
            let pkg_dir = esc_root.join(format!("node_modules/@github/{}", copilot_platform()));
            fs::create_dir_all(&pkg_dir)?;
            std::os::unix::fs::symlink(&outside, pkg_dir.join("copilot.exe"))?;
            let err = windows_executable::resolve(&esc_shim, Some(Provider::Acp))
                .err()
                .ok_or("escaping copilot.exe symlink accepted")?;
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        Ok(())
    })
}

fn cline_platform() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "cli-windows-arm64"
    } else {
        "cli-windows-x64"
    }
}

#[test]
fn cline_npm_package_resolves_nested_hoisted_and_rejects_escape() -> Check {
    fixture(|root| {
        put(
            root,
            "node_modules/cline/package.json",
            br#"{"name":"cline","version":"3.0.77","bin":{"cline":"./bin/cline"}}"#,
        )?;
        let shim = put(root, "cline.cmd", b"@echo off\n")?;
        let nested = put(
            root,
            &format!(
                "node_modules/cline/node_modules/@cline/{}/bin/cline.exe",
                cline_platform()
            ),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&nested)?)
        );
        // Removing nested falls back to hoisted sibling package under node_modules/@cline.
        fs::remove_file(&nested)?;
        let hoisted = put(
            root,
            &format!("node_modules/@cline/{}/bin/cline.exe", cline_platform()),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&root.join("cline"), Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&hoisted)?)
        );
        // Non-ACP provider never resolves Cline.
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Codex))?,
            None
        );
        // Direct native cline.exe takes precedence over npm shim.
        let direct = put(root, "cline.exe", b"MZ native-header fixture")?;
        assert_eq!(
            windows_executable::resolve(&root.join("cline"), Some(Provider::Acp))?,
            Some(direct)
        );
        #[cfg(unix)]
        {
            let esc_root = root.join("esc-cline");
            put(
                &esc_root,
                "node_modules/cline/package.json",
                br#"{"name":"cline","version":"3.0.77","bin":{"cline":"./bin/cline"}}"#,
            )?;
            let esc_shim = put(&esc_root, "cline.cmd", b"@echo off\n")?;
            let outside = put(root, "outside/evil.exe", b"MZ native-header fixture")?;
            let bin_dir = esc_root.join(format!("node_modules/@cline/{}/bin", cline_platform()));
            fs::create_dir_all(&bin_dir)?;
            std::os::unix::fs::symlink(&outside, bin_dir.join("cline.exe"))?;
            let err = windows_executable::resolve(&esc_shim, Some(Provider::Acp))
                .err()
                .ok_or("escaping cline.exe symlink accepted")?;
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        Ok(())
    })
}

fn droid_platform() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "cli-win32-arm64"
    } else {
        "cli-win32-x64"
    }
}

#[test]
fn droid_npm_packages_resolve_nested_hoisted_and_reject_escape() -> Check {
    fixture(|root| {
        put(
            root,
            "node_modules/droid/package.json",
            br#"{"name":"droid","version":"1.37.0","bin":{"droid":"bin/droid"}}"#,
        )?;
        let shim = put(root, "droid.cmd", b"@echo off\n")?;
        let nested = put(
            root,
            &format!(
                "node_modules/droid/node_modules/@factory/{}/bin/droid.exe",
                droid_platform()
            ),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&nested)?)
        );
        fs::remove_file(&nested)?;
        let hoisted = put(
            root,
            &format!("node_modules/@factory/{}/bin/droid.exe", droid_platform()),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&root.join("droid"), Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&hoisted)?)
        );
        // Scoped @factory/cli install also resolves hoisted sibling platform package.
        let scoped_root = root.join("scoped-droid");
        put(
            &scoped_root,
            "node_modules/@factory/cli/package.json",
            br#"{"name":"@factory/cli","version":"1.37.0","bin":{"droid":"bin/droid"}}"#,
        )?;
        let scoped_shim = put(&scoped_root, "droid.cmd", b"@echo off\n")?;
        let scoped_hoisted = put(
            &scoped_root,
            &format!("node_modules/@factory/{}/bin/droid.exe", droid_platform()),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&scoped_shim, Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&scoped_hoisted)?)
        );
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Codex))?,
            None
        );
        let direct = put(root, "droid.exe", b"MZ native-header fixture")?;
        assert_eq!(
            windows_executable::resolve(&root.join("droid"), Some(Provider::Acp))?,
            Some(direct)
        );
        #[cfg(unix)]
        {
            let esc_root = root.join("esc-droid");
            put(
                &esc_root,
                "node_modules/droid/package.json",
                br#"{"name":"droid","version":"1.37.0","bin":{"droid":"bin/droid"}}"#,
            )?;
            let esc_shim = put(&esc_root, "droid.cmd", b"@echo off\n")?;
            let outside = put(root, "outside/evil.exe", b"MZ native-header fixture")?;
            let bin_dir = esc_root.join(format!("node_modules/@factory/{}/bin", droid_platform()));
            fs::create_dir_all(&bin_dir)?;
            std::os::unix::fs::symlink(&outside, bin_dir.join("droid.exe"))?;
            let err = windows_executable::resolve(&esc_shim, Some(Provider::Acp))
                .err()
                .ok_or("escaping droid.exe symlink accepted")?;
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        Ok(())
    })
}

#[test]
fn droid_ambiguous_multi_package_install_is_refused() -> Check {
    fixture(|root| {
        put(
            root,
            "node_modules/droid/package.json",
            br#"{"name":"droid","version":"1.37.0","bin":{"droid":"bin/droid"}}"#,
        )?;
        put(
            root,
            "node_modules/@factory/cli/package.json",
            br#"{"name":"@factory/cli","version":"1.37.0","bin":{"droid":"bin/droid"}}"#,
        )?;
        let shim = put(root, "droid.cmd", b"@echo off\n")?;
        // Both packages resolve to the same hoisted platform binary -> allowed.
        let hoisted = put(
            root,
            &format!("node_modules/@factory/{}/bin/droid.exe", droid_platform()),
            b"MZ native-header fixture",
        )?;
        assert_eq!(
            windows_executable::resolve(&shim, Some(Provider::Acp))?,
            Some(se_proc::canonicalize_path(&hoisted)?)
        );
        // Adding a distinct nested binary under node_modules/droid makes the install ambiguous -> refused.
        let nested = put(
            root,
            &format!(
                "node_modules/droid/node_modules/@factory/{}/bin/droid.exe",
                droid_platform()
            ),
            b"MZ native-header fixture",
        )?;
        let err = windows_executable::resolve(&shim, Some(Provider::Acp))
            .err()
            .ok_or("ambiguous droid + @factory/cli install accepted")?;
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let msg = err.to_string();
        assert!(
            msg.contains(&se_proc::canonicalize_path(&nested)?.display().to_string())
                && msg.contains(&se_proc::canonicalize_path(&hoisted)?.display().to_string()),
            "expected ambiguity error to name both executables, got: {msg}"
        );
        Ok(())
    })
}
