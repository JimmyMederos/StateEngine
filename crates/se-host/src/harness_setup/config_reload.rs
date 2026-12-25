//! Thread-safe live configuration cache with blocking on-disk reload detection.
use crate::runtime::CustodyExecutor;
use se_config::config_policy::ConfigFile;
use se_core::scope;
use se_types::{Detail, Result, SeError, details};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, RwLock},
    time::{Duration, SystemTime},
};

pub(crate) const CONFIG_LIMIT: usize = 1024 * 1024;
/// Files modified within this window are re-hashed to avoid missing rapid
/// same-length edits on filesystems with coarse mtime granularity.
const MTIME_SETTLE_WINDOW: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Eq, PartialEq)]
struct DiskFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    sha256: [u8; 32],
}

#[derive(Default)]
struct LiveConfigState {
    current: Option<ConfigFile>,
    file: Option<PathBuf>,
    disk: Option<DiskFingerprint>,
}

#[derive(Clone, Default)]
pub(crate) struct LiveConfig {
    state: Arc<RwLock<LiveConfigState>>,
    write_lock: Arc<Mutex<()>>,
}

impl LiveConfig {
    pub(crate) fn set(&self, configuration: ConfigFile, file: Option<PathBuf>) -> Result<()> {
        configuration.validate()?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?;
        guard.current = Some(configuration);
        guard.file = file;
        guard.disk = None;
        Ok(())
    }

    pub(crate) fn replace(&self, configuration: ConfigFile) -> Result<()> {
        configuration.validate()?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?;
        guard.current = Some(configuration);
        guard.disk = None;
        Ok(())
    }

    /// Record a configuration that this host just published to `path` on disk.
    /// Must only be called on a blocking thread while holding `lock_write()`.
    pub(crate) fn replace_published(
        &self,
        configuration: ConfigFile,
        path: PathBuf,
        bytes: &[u8],
    ) -> Result<()> {
        configuration.validate()?;
        let modified = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok());
        let sha256: [u8; 32] = Sha256::digest(bytes).into();
        let mut guard = self
            .state
            .write()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?;
        guard.current = Some(configuration);
        guard.file = Some(path);
        guard.disk = Some(DiskFingerprint {
            len: bytes.len() as u64,
            modified,
            sha256,
        });
        Ok(())
    }

    /// Refresh `config.toml` from disk if changed, then run `action` while
    /// holding the live-config read lock so concurrent reloads serialize with
    /// policy verification and nonblocking writer enqueue. Blocking threads only.
    pub(crate) fn with_fresh_read_lock<T>(
        &self,
        state_dir: &Path,
        custody: Option<&dyn CustodyExecutor>,
        fallback: &ConfigFile,
        action: impl FnOnce(&ConfigFile) -> Result<T>,
    ) -> Result<T> {
        let _ = self.refresh_from_disk(state_dir, custody)?;
        let guard = self
            .state
            .read()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?;
        action(guard.current.as_ref().unwrap_or(fallback))
    }

    /// Pure non-blocking snapshot of the latest validated in-memory config.
    pub(crate) fn snapshot(&self) -> Result<Option<ConfigFile>> {
        Ok(self
            .state
            .read()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?
            .current
            .clone())
    }

    pub(crate) fn file(&self) -> Result<Option<PathBuf>> {
        Ok(self
            .state
            .read()
            .map_err(|_| {
                scope::unreadable("host configuration", "live config path lock is poisoned")
            })?
            .file
            .clone())
    }

    #[cfg(feature = "listener")]
    pub(crate) fn snapshot_with_file(&self) -> Result<(Option<ConfigFile>, Option<PathBuf>)> {
        let guard = self
            .state
            .read()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?;
        Ok((guard.current.clone(), guard.file.clone()))
    }

    pub(crate) fn lock_write(&self) -> Result<MutexGuard<'_, ()>> {
        self.write_lock.lock().map_err(|_| {
            scope::unreadable("harness configuration", "config write lock is poisoned")
        })
    }

    /// Check `config.toml` on disk and reload if it changed.
    /// Must ONLY be called from blocking threads (never Tokio async workers).
    /// On parse/validation/I/O errors, keeps the last valid in-memory config
    /// intact (so fixing the file recovers without restart) and returns an
    /// honest diagnostic for the failing request.
    pub(crate) fn refresh_from_disk(
        &self,
        state_dir: &Path,
        custody: Option<&dyn CustodyExecutor>,
    ) -> Result<Option<ConfigFile>> {
        let (current, configured_file, disk) = {
            let guard = self.state.read().map_err(|_| {
                scope::unreadable("host configuration", "live config lock is poisoned")
            })?;
            (
                guard.current.clone(),
                guard.file.clone(),
                guard.disk.clone(),
            )
        };
        let default_path = state_dir.join("config.toml");
        let (path, explicit_file) = match configured_file {
            Some(path) => (path, true),
            // Embedded hosts configured purely in memory (no config file bound)
            // keep their in-memory configuration rather than adopting disk files.
            None if current.is_some() => return Ok(current),
            None => (default_path.clone(), false),
        };
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return self.handle_absent(&path, &default_path, explicit_file, current, custody);
            }
            Err(error) => return Err(unreadable(&path, error)),
        };
        let observed_modified = meta.modified().ok();
        if let Some(fp) = &disk
            && current.is_some()
            && fp.len == meta.len()
            && fp.modified == observed_modified
            && observed_modified.is_some_and(is_settled)
        {
            return Ok(current);
        }
        let _write_guard = self.lock_write()?;
        let (bytes, fresh_modified) = match read_config_bounded(&path, CONFIG_LIMIT) {
            Ok(result) => result,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return self.handle_absent(&path, &default_path, explicit_file, current, custody);
            }
            Err(error) => return Err(unreadable(&path, error)),
        };
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let fresh_fp = DiskFingerprint {
            len: bytes.len() as u64,
            modified: fresh_modified,
            sha256,
        };
        {
            let mut guard = self.state.write().map_err(|_| {
                scope::unreadable("host configuration", "live config lock is poisoned")
            })?;
            if guard
                .disk
                .as_ref()
                .is_some_and(|existing| existing.sha256 == sha256)
                && guard.current.is_some()
            {
                guard.disk = Some(fresh_fp);
                return Ok(guard.current.clone());
            }
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| SeError::invalid("configuration", "UTF-8 TOML"))?;
        let parsed: ConfigFile = toml::from_str(text).map_err(|error| {
            let offset = error.span().map(|span| span.start);
            se_config::parse_diagnostic::format_config_parse_error(
                &path.display().to_string(),
                text,
                offset,
                error.message(),
            )
            .with_cause(error)
        })?;
        parsed.validate()?;
        if let Some(custody) = custody {
            custody.reload_configuration(parsed.clone())?;
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?;
        guard.current = Some(parsed.clone());
        guard.file = Some(path);
        guard.disk = Some(fresh_fp);
        Ok(Some(parsed))
    }

    fn handle_absent(
        &self,
        path: &Path,
        default_path: &Path,
        explicit_file: bool,
        current: Option<ConfigFile>,
        custody: Option<&dyn CustodyExecutor>,
    ) -> Result<Option<ConfigFile>> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(unreadable(
                    path,
                    std::io::Error::new(
                        ErrorKind::NotFound,
                        "configuration path is a dangling symlink",
                    ),
                ));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(unreadable(path, error)),
        }
        if !explicit_file {
            return Ok(current);
        }
        if path != default_path {
            return Err(unreadable(
                path,
                std::io::Error::new(ErrorKind::NotFound, "selected configuration file is absent"),
            ));
        }
        let default_cfg = ConfigFile::default();
        if let Some(custody) = custody {
            custody.reload_configuration(default_cfg.clone())?;
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| scope::unreadable("host configuration", "live config lock is poisoned"))?;
        guard.current = Some(default_cfg.clone());
        guard.file = None;
        guard.disk = None;
        Ok(Some(default_cfg))
    }
}

fn is_settled(modified: SystemTime) -> bool {
    SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age >= MTIME_SETTLE_WINDOW)
}

fn unreadable(path: &Path, error: std::io::Error) -> SeError {
    SeError::new(Detail::SourceUnreadable(details::SourceUnreadable {
        subject: format!("configuration file {}", path.display()),
        reason: error.to_string(),
        next_step: "Restore read access or fix the selected config.toml file and retry.".into(),
    }))
    .with_cause(error)
}

/// Read a bounded regular config file, following symlinks and accepting any
/// link count to match startup `config::load`, while capturing `modified` from
/// the same open file handle before reading so concurrent same-length edits
/// cannot pair an old hash with a newer timestamp.
fn read_config_bounded(
    path: &Path,
    limit: usize,
) -> std::io::Result<(Vec<u8>, Option<SystemTime>)> {
    let pre = std::fs::metadata(path)?;
    if !pre.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let modified = meta.modified().ok();
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "{} exceeds the {limit}-byte configuration ceiling",
                path.display()
            ),
        ));
    }
    Ok((bytes, modified))
}

#[cfg(test)]
mod policy_fence_tests {
    use super::*;
    use se_config::config_policy::{DelegationAllowEntry, Preset, Profile, Provider};

    #[test]
    fn with_fresh_read_lock_refuses_on_disk_policy_revocation_before_enqueue() -> Result<()> {
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir_path =
            std::env::temp_dir().join(format!("se-policy-fence-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir_path).map_err(|e| scope::unreadable("tempdir", &e.to_string()))?;
        let dir = Guard(dir_path);
        let config_path = dir.0.join("config.toml");
        let mut initial = ConfigFile::default();
        initial
            .profiles
            .insert("worker".into(), Profile::for_preset(Preset::Default));
        initial.delegation.remote_allow.push(DelegationAllowEntry {
            provider: Provider::Claude,
            harness: None,
            profile: "worker".into(),
        });
        let encoded = toml::to_string_pretty(&initial)
            .map_err(|e| scope::unreadable("config encode", &e.to_string()))?;
        std::fs::write(&config_path, encoded)
            .map_err(|e| scope::unreadable("config write", &e.to_string()))?;
        let live = LiveConfig::default();
        live.set(initial.clone(), Some(config_path.clone()))?;

        // Simulate concurrent on-disk revocation of remote_allow and max_preset before enqueue.
        let mut revoked = initial.clone();
        revoked.delegation.remote_allow.clear();
        revoked.delegation.max_preset = Some(Preset::Locked);
        let revoked_toml = toml::to_string_pretty(&revoked)
            .map_err(|e| scope::unreadable("config encode", &e.to_string()))?;
        std::fs::write(&config_path, revoked_toml)
            .map_err(|e| scope::unreadable("config write", &e.to_string()))?;

        let mut enqueued = false;
        let res = live.with_fresh_read_lock(&dir.0, None, &initial, |cfg| {
            cfg.require_delegation_allowed(Provider::Claude, None, "worker", true)?;
            cfg.require_within_max_preset(Preset::Default, "agent.launch")?;
            enqueued = true;
            Ok(())
        });
        assert!(res.is_err(), "revoked on-disk policy must refuse at fence");
        assert!(
            !enqueued,
            "enqueue callback must not execute after revocation"
        );
        Ok(())
    }
}
