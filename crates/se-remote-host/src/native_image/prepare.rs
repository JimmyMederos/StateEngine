//! Image staging is a native CLI stage, outside the short pairing IPC request.
use super::staging;
use super::transactions as image_commands;
use super::{Image, PreparedImage, describe};
use crate::channel::unavailable;
use crate::ssh::command::{ssh, verification_error};
use se_types::{Result, terminal};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageStage {
    Discovering,
    Cached,
    Uploading,
    Verifying,
    Ready,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct ImageProgress {
    pub stage: ImageStage,
    /// Bytes transferred by the owned client, not a remote publication receipt.
    /// None while batch SFTP has no completed transfer receipt.
    pub bytes_streamed: Option<u64>,
    pub total_bytes: Option<u64>,
    pub elapsed_ms: u64,
}
impl ImageProgress {
    const fn new(
        stage: ImageStage,
        bytes_streamed: Option<u64>,
        total_bytes: Option<u64>,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            stage,
            bytes_streamed,
            total_bytes,
            elapsed_ms,
        }
    }
}

pub async fn prepare_image(
    destination: &str,
    distribution: &Path,
    cancelled: &AtomicBool,
    progress: &mut dyn FnMut(ImageProgress) -> Result<()>,
) -> Result<PreparedImage> {
    progress(ImageProgress::new(
        ImageStage::Discovering,
        Some(0),
        None,
        0,
    ))?;
    let image = describe(destination, distribution).await?;
    if cancelled.load(Ordering::Acquire) {
        return Err(unavailable("remote image preparation was cancelled"));
    }
    if cached_image(destination, &image).await? {
        progress(ImageProgress::new(
            ImageStage::Cached,
            Some(0),
            Some(image.expected),
            0,
        ))?;
        return Ok(image.prepared());
    }
    let upload = format!(
        "{}.upload-{}",
        image.remote(),
        se_types::hex_lower(&crate::session::entropy::<16>()?)
    );
    let result = async {
        crate::ssh_transport::upload(
            destination,
            &image.path,
            &upload,
            cancelled,
            &mut |elapsed| {
                progress(ImageProgress::new(
                    ImageStage::Uploading,
                    None,
                    Some(image.expected),
                    elapsed.as_millis().try_into().unwrap_or(u64::MAX),
                ))
            },
        )
        .await?;
        if cancelled.load(Ordering::Acquire) {
            return Err(unavailable(
                "remote image preparation was cancelled before publication",
            ));
        }
        progress(ImageProgress::new(
            ImageStage::Verifying,
            Some(image.expected),
            Some(image.expected),
            0,
        ))?;
        publish_image(destination, &image, &upload).await
    }
    .await;
    if let Err(error) = result {
        // A lost response or cancelled stream leaves no cleanup witness. Retry
        // removal of this invocation's nonce only; retain the original refusal.
        let script = staging::remove(&upload, image.windows());
        let _cleanup = ssh(
            destination,
            if image.windows() {
                script
            } else {
                staging::sh(&script)
            },
        )
        .await;
        return Err(error);
    }
    progress(ImageProgress::new(
        ImageStage::Ready,
        Some(image.expected),
        Some(image.expected),
        0,
    ))?;
    Ok(image.prepared())
}

fn cleanup_incomplete() -> se_types::SeError {
    unavailable(
        "native image verified, but its owned upload cleanup is incomplete; retry setup with the original machine name",
    )
}

async fn cached_image(destination: &str, image: &Image) -> Result<bool> {
    let command = if image.windows() {
        image_commands::cached_windows(&image.directory(), &image.remote(), &image.digest)
    } else {
        image_commands::cached(
            &image.directory(),
            &image.remote(),
            &image.digest,
            image.apple(),
        )
    };
    let outcome = ssh(destination, command).await?;
    let (cached, detail) = (outcome.success, &outcome.stdout);
    if !image_commands::starts_with_marker(detail, image_commands::CACHE_PREPARED) {
        return Err(cache_refusal(detail).unwrap_or_else(unsafe_cache));
    }
    Ok(cached)
}

async fn publish_image(destination: &str, image: &Image, upload: &str) -> Result<()> {
    let command = if image.windows() {
        image_commands::publish_windows(upload, &image.remote(), &image.digest)
    } else {
        image_commands::publish(upload, &image.remote(), &image.digest, image.apple())
    };
    let outcome = ssh(destination, command).await?;
    let (verified, detail) = (outcome.success, &outcome.stdout);
    if verified {
        return Ok(());
    }
    if image.windows() {
        let text = String::from_utf8_lossy(detail);
        // Only a destination collision can be resolved by verifying the incumbent;
        // move-failed means the upload could not be moved into place.
        if windows_publish_path(&text, "move-failed").is_some() {
            return Err(windows_publish_refusal(&text, &image.remote()));
        }
    }
    if image_commands::has_marker(detail, image_commands::CLEANUP_FAILED)
        && !image_commands::has_marker(detail, image_commands::VERIFY_FAILED)
    {
        return Err(cleanup_incomplete());
    }
    Err(verification_error(detail))
}

fn windows_publish_path<'a>(detail: &'a str, reason: &str) -> Option<&'a str> {
    let prefix = format!("image-publish-refused:{reason}:");
    detail
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .filter(|path| !path.is_empty())
}

fn windows_publish_refusal(detail: &str, expected: &str) -> se_types::SeError {
    let path = terminal::line(windows_publish_path(detail, "move-failed").unwrap_or(expected));
    se_types::SeError::new(se_types::Detail::ListenerUnavailable(
        se_types::details::ListenerUnavailable {
            subject: "remote runtime image publication".into(),
            reason: format!("could not publish the staged runtime image at {path}"),
            next_step: "Check access, free disk space, and file locks at the destination, then retry pairing. Preserve any existing image.".into(),
        },
    ))
}

fn unsafe_cache() -> se_types::SeError {
    unavailable(
        "remote runtime cache ownership or permissions refused; preserve unsafe paths and restore an account-owned directory without foreign write access",
    )
}

/// A refused prepare names the failing check and the destination path on a
/// fixed marker line; anything else stays the general unsafe-cache refusal.
/// foreign-owner carries a trailing owner field on both platforms (uid on
/// Unix, SID on Windows); group-or-other permission refusals carry a mode.
/// Paths are positional and may contain colons (Windows drive letters), so
/// only the single trailing extra splits off.
pub(crate) fn cache_refusal(detail: &[u8]) -> Option<se_types::SeError> {
    let line = detail
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"image-cache-refused:"))?;
    // Windows producers end lines with CRLF; drop the carriage return
    // before the positional split, or the trailing field keeps it.
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = String::from_utf8_lossy(line);
    let fields: Vec<&str> = text.split(':').collect();
    let reason = fields.first().copied()?;
    // The path is positional but colon-bearing (Windows drive letters);
    // only reasons with an extra field split off the last component.
    let (path_fields, extra) = if matches!(
        reason,
        "foreign-owner" | "group-or-other-writable" | "group-or-other-accessible"
    ) {
        if fields.len() < 3 {
            return None;
        }
        (&fields[1..fields.len() - 1], Some(fields.last().copied()?))
    } else {
        (&fields[1..], None)
    };
    let path = path_fields.join(":");
    if path.is_empty() {
        return None;
    }
    let path = terminal::line(&path);
    let (reason_text, step) = match (reason, extra.map(terminal::line)) {
        ("create-failed", _) => (
            format!("could not create the runtime directory {path}"),
            "check that the destination account can write the parent directory and that disk space is available".to_owned(),
        ),
        ("harden-failed", _) => (
            format!("could not secure the permissions on the runtime directory {path}"),
            format!("verify that the destination account can change the permissions on {path}"),
        ),
        ("mode-confirm", _) => (
            format!("the runtime directory {path} was created without the required mode 700 and could not be corrected"),
            format!("use chmod 700 to secure {path} on the destination"),
        ),
        ("symlink", _) => (
            format!("the runtime path {path} is a symlink"),
            format!("replace {path} with a real account-owned directory created by `mkdir -m 700`"),
        ),
        ("stat-failed", _) => (
            format!("the runtime path {path} could not be inspected"),
            format!("verify that {path} exists as a directory readable by the destination account"),
        ),
        ("foreign-owner", Some(owner)) => (
            format!("the runtime path {path} is owned by account {owner} instead of the destination account"),
            format!("restore {path} to the destination account (chown on Unix, take ownership on Windows), or remove it if it is not in use"),
        ),
        ("group-or-other-writable", Some(mode)) => (
            format!("the runtime path {path} has mode {mode}, which permits group or other writes"),
            if path == "." {
                "remove group and other write permissions from the destination home directory".to_owned()
            } else {
                format!("use chmod 700 to secure {path} on the destination")
            },
        ),
        ("group-or-other-accessible", Some(mode)) => (
            format!("the runtime path {path} has mode {mode}, which permits group or other access"),
            format!("use chmod 700 to secure {path} on the destination"),
        ),
        ("allow-acl", _) if path == "." => (
            "the destination home directory has an access control entry that grants write access".to_owned(),
            "review the destination home directory's access control list and remove its write-granting entries".to_owned(),
        ),
        ("allow-acl", _) => (
            format!("the runtime path {path} has an access control entry that grants permissions"),
            format!("review the access control list for {path} on the destination, remove its allow entries"),
        ),
        ("unsafe-path", _) => (
            format!("the runtime path {path} is not a plain directory"),
            format!("replace {path} with a real account-owned directory"),
        ),
        ("foreign-write-access", _) => (
            format!("the runtime path {path} grants write access to an account outside the destination account, root, and administrators"),
            format!("remove the foreign write entries from {path}"),
        ),
        _ => return None,
    };
    let next_step = format!("{step}, then retry with the original machine name");
    Some(se_types::SeError::new(
        se_types::Detail::ListenerUnavailable(se_types::details::ListenerUnavailable {
            subject: "remote runtime cache".into(),
            reason: reason_text,
            next_step,
        }),
    ))
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "test setup and assertions retain the failing fs operation"
)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn listener_detail(error: &se_types::SeError) -> &se_types::details::ListenerUnavailable {
        match error.body.detail() {
            se_types::Detail::ListenerUnavailable(detail) => detail,
            other => panic!("expected listener-unavailable detail, got {other:?}"),
        }
    }

    #[test]
    fn cache_refusal_parses_unix_windows_crlf_unicode_and_controls() {
        let r = cache_refusal(
            b"image-cache-refused:group-or-other-writable:/home/u/.stateengine-runtime:775\n",
        )
        .expect("marker");
        let d = listener_detail(&r);
        assert!(
            d.reason.contains("/home/u/.stateengine-runtime")
                && d.reason.contains("775")
                && d.reason.contains("group or other writes")
                && d.next_step.contains("chmod 700")
        );

        let r = cache_refusal(
            b"image-cache-refused:foreign-owner:/home/u/.stateengine-runtime/abc:1003\n",
        )
        .expect("marker");
        let d = listener_detail(&r);
        assert!(
            d.reason.contains("1003")
                && d.reason.contains("/home/u/.stateengine-runtime/abc")
                && d.next_step.contains("chown")
                && d.next_step.contains("take ownership")
        );

        let r = cache_refusal(b"image-cache-refused:foreign-owner:C:\\Users\\sample\\.stateengine-runtime:S-1-5-21-1234-5678-9012-1001\r\n").expect("win");
        let d = listener_detail(&r);
        assert!(
            d.reason.contains("C:\\Users\\sample\\.stateengine-runtime")
                && d.reason.contains("S-1-5-21-1234-5678-9012-1001")
                && d.next_step.contains("take ownership")
        );

        let r = cache_refusal(
            b"image-cache-refused:group-or-other-writable:.stateengine-runtime:775\r\n",
        )
        .expect("crlf");
        let d = listener_detail(&r);
        assert!(d.reason.contains(".stateengine-runtime") && d.reason.contains("775"));

        let path = r"C:\Users\sample 雪\.stateengine-runtime";
        let r = cache_refusal(format!("image-cache-refused:harden-failed:{path}\r\n").as_bytes())
            .expect("unicode");
        assert!(
            listener_detail(&r).reason.contains(path)
                && listener_detail(&r).next_step.contains(path)
        );

        let marker = format!("image-publish-refused:move-failed:{path}\r\n");
        assert!(windows_publish_path(&marker, "incumbent").is_none());
        let pub_refusal = windows_publish_refusal(&marker, "fallback");
        assert!(
            listener_detail(&pub_refusal).reason.contains(path)
                && listener_detail(&pub_refusal)
                    .next_step
                    .contains("file locks")
        );
        assert_eq!(
            windows_publish_path(
                &format!("image-publish-refused:incumbent:{path}\r\n"),
                "incumbent"
            ),
            Some(path)
        );

        let controls = "\x1b]0;title\x07\x1b[31m\u{009b}\u{009d}\u{202e}\u{2069}\u{061c}";
        let err = cache_refusal(
            format!("image-cache-refused:foreign-owner:/fixture/{controls}:account{controls}")
                .as_bytes(),
        )
        .expect("ctrl");
        let pub_err = windows_publish_refusal(
            &format!("image-publish-refused:move-failed:/fixture/{controls}"),
            "fallback",
        );
        for e in [&err, &pub_err] {
            let d = listener_detail(e);
            assert!(d.reason.contains("/fixture/") && d.reason.contains(r"\u{202e}"));
            for c in [
                '\x1b', '\x07', '\u{009b}', '\u{009d}', '\u{202e}', '\u{2069}', '\u{061c}',
            ] {
                assert!(!d.reason.contains(c) && !d.next_step.contains(c), "{d:?}");
            }
        }
        for bad in [
            &b""[..],
            b"some other failure\n",
            b"image-cache-refused:\n",
            b"image-cache-refused:unknown-reason:/home/u/.x\n",
        ] {
            assert!(cache_refusal(bad).is_none());
        }
    }

    #[test]
    fn prepare_scripts_create_explicitly_and_name_refusals() {
        let unix = staging::prepare_unix(".stateengine-runtime/abc", false);
        assert!(unix.contains("mkdir -m 700") && !unix.contains("umask 077 && mkdir"));
        // The mode confirm compares the stat string, never an octal
        // literal in test(): 0700 parses as decimal 700 in sh and bash,
        // which would chmod an already-correct directory.
        assert!(unix.contains("test \"$cm\" != 700") && !unix.contains("-ne 0700"));
        assert!(
            unix.contains("image-cache-refused:create-failed:")
                && unix.contains("image-cache-refused:group-or-other-writable:")
        );
        let apple = staging::prepare_unix(".stateengine-runtime/abc", true);
        assert!(
            apple.contains("mkdir -m 700")
                && apple.contains("stat -f")
                && apple.contains("test \"$cm\" != 700")
        );
        // Unbraced $name before a colon is a drive-qualified reference in
        // PowerShell; the emitted script must stay in the braced form.
        let windows = staging::prepare_windows_body(".stateengine-runtime/abc");
        assert!(
            windows.contains("image-cache-refused:")
                && windows.contains("${reason}:${p}")
                && !windows.contains("$reason:")
        );
        assert!(windows.contains("Refuse 'foreign-owner' $p $o") && !windows.contains("throw '"));
    }

    #[cfg(unix)]
    fn run_prepare(home: &std::path::Path) -> std::process::Output {
        let script =
            staging::prepare_unix(".stateengine-runtime/deadbeef", cfg!(target_os = "macos"));
        std::process::Command::new("bash")
            .arg("-c")
            .arg(format!("cd {} && {}", home.display(), script))
            .output()
            .expect("run prepare script")
    }

    #[cfg(unix)]
    #[test]
    fn prepare_creates_tight_directories_under_group_writable_umask() {
        let root = std::env::temp_dir().join(format!("se-381-prepare-{}", std::process::id()));
        let home = root.join("home");
        std::fs::create_dir_all(&home).expect("test home");
        // The script checks the home directory itself; 755 passes the mode
        // gate regardless of this process's ambient umask.
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).expect("home mode");
        let script =
            staging::prepare_unix(".stateengine-runtime/deadbeef", cfg!(target_os = "macos"));
        let output = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!("cd {} && umask 002 && {}", home.display(), script))
            .output()
            .expect("run prepare script");
        assert!(output.status.success(), "prepare failed: {output:?}");
        for dir in [".stateengine-runtime", ".stateengine-runtime/deadbeef"] {
            assert_eq!(
                std::fs::metadata(home.join(dir))
                    .expect("created dir")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700,
                "{dir} must be 700"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn prepare_refusal_names_the_group_writable_directory() {
        let root =
            std::env::temp_dir().join(format!("se-381-prepare-refusal-{}", std::process::id()));
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".stateengine-runtime")).expect("precreate");
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).expect("home mode");
        // Mode 775: what an ambient umask 002 leaves behind.
        std::fs::set_permissions(
            home.join(".stateengine-runtime"),
            std::fs::Permissions::from_mode(0o775),
        )
        .expect("mode");
        let output = run_prepare(&home);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            !output.status.success()
                && stdout.contains(
                    "image-cache-refused:group-or-other-writable:.stateengine-runtime:775"
                ),
            "stdout: {stdout}"
        );
    }

    #[test]
    fn staged_upload_and_windows_staging_get_explicit_modes() {
        // publish still fixes the staged file before the atomic link.
        let publish = staging::publish_unix("u.upload", ".stateengine-runtime/abc");
        assert!(
            publish.contains("chmod 700 u.upload")
                && publish.contains("link u.upload .stateengine-runtime/abc")
        );
        // Publication must act on the exact destination path. A bare `ln` links
        // INSIDE an incumbent directory and succeeds; `ln -T` is GNU-only, so a
        // per-platform split leaves a check-then-link race. `link(1)` calls link(2)
        // on the exact path on both platforms and refuses any incumbent atomically.
        assert!(
            !publish.contains("ln ")
                && !publish.contains("test -e")
                && publish.contains("image-publish-refused:link-failed")
        );
        // Windows: the staged file and product-created directories carry an
        // explicit trusted-principal ACL instead of an inherited one.
        let windows = staging::prepare_windows_body(".stateengine-runtime/abc");
        for needle in [
            "SetAccessRuleProtection",
            "ContainerInherit,ObjectInherit",
            "FileSystemAccessRule([Security.Principal.SecurityIdentifier]$sid",
            "Refuse 'harden-failed'",
        ] {
            assert!(windows.contains(needle));
        }
        assert!(!windows.contains("$reason:"));
    }

    #[test]
    fn publish_bundle_hashes_the_upload_once_and_keeps_the_incumbent_proof()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let command =
            image_commands::publish("u.upload", ".stateengine-runtime/abc", "deadbeef", false);
        let encoded = command
            .rsplit_once(" sh '")
            .and_then(|(_, w)| w.strip_suffix('\''))
            .ok_or("encoded publication script missing")?;
        let bundle = String::from_utf8(STANDARD.decode(encoded)?)?;
        // The upload is hash-verified once; a winning link takes the identity
        // check; only a losing publisher re-hashes the incumbent.
        assert_eq!(bundle.matches("sha256sum").count(), 2, "bundle:\n{bundle}");
        // link(1) acts on the exact destination and refuses any incumbent
        // atomically; the refusal names the destination before exiting.
        assert!(bundle.contains("if (chmod 700 u.upload && link u.upload .stateengine-runtime/abc || { printf \"image-publish-refused:link-failed:%s\\n\" .stateengine-runtime/abc; exit 1; }); then"));
        assert!(
            bundle.contains("else\n(test ! -L .stateengine-runtime/abc")
                && bundle.contains("image-verification-failed")
                && bundle.contains("image-cleanup-failed")
        );
        Ok(())
    }
}
