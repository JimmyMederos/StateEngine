//! The private per-login custody record of a shared Codex server: written
//! whole at every launch checkpoint, read back strictly, removed once retired.
use super::*;
use std::io::{Read, Write};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub version: u16,
    pub login: NativePath,
    pub checkpoint: Checkpoint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_sandbox: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_socket: Option<NativePath>,
}

impl LaunchCoordinator {
    pub(super) fn codex_checkpoint(&self, kind: CheckpointKind) -> Result<Checkpoint> {
        let (lifecycle, publication) = match &kind {
            CheckpointKind::Reservation(v) => {
                (v.lifecycle.clone(), RootPublication::NoChildCreated)
            }
            CheckpointKind::Scope(v) => (
                v.reservation.lifecycle.clone(),
                RootPublication::Unpublished,
            ),
            CheckpointKind::Root(v) => (
                v.scope.reservation.lifecycle.clone(),
                RootPublication::Identified,
            ),
            CheckpointKind::Process(v) => (v.lifecycle.clone(), RootPublication::Identified),
            CheckpointKind::Exit { witness, .. } => (
                witness.lifecycle.clone(),
                match witness.root {
                    se_proc::RootWitness::NoChildCreated => RootPublication::NoChildCreated,
                    se_proc::RootWitness::UnpublishedScope
                    | se_proc::RootWitness::PinnedUnpublished { .. } => {
                        RootPublication::Unpublished
                    }
                    se_proc::RootWitness::Identified { .. } => RootPublication::Identified,
                },
            ),
            _ => {
                return Err(error(
                    "Codex shared server checkpoint",
                    "a native reservation, scope, root, process or exit is required",
                ));
            }
        };
        Ok(Checkpoint {
            format_version: 1,
            lifecycle,
            // The server belongs to the person whose login it serves.
            principal: CheckpointPrincipal::Human(self.human.clone()),
            session: None,
            root_identity: publication,
            checkpoint: kind,
        })
    }

    pub(super) async fn read_codex_record(
        &self,
        path: &Path,
        deadline: &Deadline,
    ) -> Result<Option<Record>> {
        let path = path.to_owned();
        let lease = self.capability_admission.lease()?;
        let directory = self.options.home.join("codex-servers");
        self.store
            .pool
            .run_owned(deadline, move || {
                read_record(&lease.files.0, &directory, &path)
            })
            .await
    }

    /// Write the record whole and in place of the previous one.
    pub(super) async fn save_codex_record(
        &self,
        path: &Path,
        record: &Record,
        deadline: &Deadline,
    ) -> Result<()> {
        let lease = self.capability_admission.lease()?;
        let bytes = serde_json::to_vec(record).map_err(|e| error("Codex server record", e))?;
        let path = path.to_owned();
        self.store
            .pool
            .run_owned(deadline, move || {
                let directory = path
                    .parent()
                    .ok_or_else(|| error("Codex server record", "a parent directory"))?;
                let files = &lease.files.0;
                files
                    .prepare_directory(directory)
                    .map_err(|e| error("Codex server record directory", e))?;
                // An existing record is replaced against the exact bytes read
                // back here; a first record is published without replacing.
                if let Some(mut current) = files
                    .owned_file(&path)
                    .map_err(|e| error("Codex server record", e))?
                {
                    let expected = current
                        .sha256()
                        .map_err(|e| error("Codex server record", e))?;
                    return current
                        .replace(expected, &bytes)
                        .map_err(|e| error("Codex server record", e));
                }
                let mut staging = files
                    .create_staging(directory)
                    .map_err(|e| error("Codex server record", e))?;
                // Publication flushes the staged data before moving its name.
                staging
                    .file
                    .write_all(&bytes)
                    .map_err(|e| error("Codex server record", e))?;
                drop(staging.file);
                files
                    .publish_no_replace(&staging.path, &path)
                    .map_err(|e| error("Codex server record", e))
            })
            .await
    }
}

pub(super) fn checkpoint_source(checkpoint: &Checkpoint) -> Result<CheckpointSource> {
    Ok(match &checkpoint.checkpoint {
        CheckpointKind::Reservation(v) => CheckpointSource::Reservation(v.clone()),
        CheckpointKind::Scope(v) => CheckpointSource::Scope(v.clone()),
        CheckpointKind::Root(v) => CheckpointSource::Root(v.clone()),
        CheckpointKind::Process(v) => CheckpointSource::Process(v.clone()),
        _ => return Err(error("Codex shared server", "an unretired checkpoint")),
    })
}

pub(super) fn remove_record(files: &se_proc::NativeStateFiles, path: &Path) -> Result<()> {
    if let Some(mut owned) = files
        .owned_file(path)
        .map_err(|e| refusal(path, &e.to_string()))?
    {
        let digest = owned.sha256().map_err(|e| refusal(path, &e.to_string()))?;
        owned
            .remove(digest)
            .map_err(|e| refusal(path, &e.to_string()))?;
    }
    Ok(())
}

pub(super) fn refusal(path: &Path, reason: &str) -> se_types::SeError {
    crate::codex_rpc::incompatible(
        &format!("{reason} ({})", path.display()),
        "Stop every Codex agent, make sure no StateEngine-started Codex app-server is still running, then remove that record and relaunch.",
    )
}

/// Where the record for one login lives: named by that login's digest.
pub(super) fn record_path(directory: &Path, login: &Path) -> PathBuf {
    let name = se_types::hex_lower(&Sha256::digest(login.as_os_str().as_encoded_bytes()));
    directory.join(format!("{name}.json"))
}

impl LaunchCoordinator {
    pub(super) fn codex_record(&self, login: &Path) -> PathBuf {
        record_path(&self.options.home.join("codex-servers"), login)
    }

    /// Every record under the state home, whichever login each names.
    pub(super) async fn codex_records(&self, deadline: &Deadline) -> Result<Vec<PathBuf>> {
        let lease = self.capability_admission.lease()?;
        let directory = self.options.home.join("codex-servers");
        self.store
            .pool
            .run_owned(deadline, move || list_records(&lease.files.0, &directory))
            .await
    }
}

/// Read one record strictly: a protected regular file opened without following
/// links, read within its size bound, decodable, valid custody, and named by
/// its own login. Absent is `None`; anything unreadable refuses.
fn read_record(
    root: &se_proc::NativeStateFiles,
    directory: &Path,
    path: &Path,
) -> Result<Option<Record>> {
    match root
        .child_directory(directory)
        .map_err(|e| unreadable(path, &e.to_string()))?
    {
        Some(files) => read_record_in(&files, directory, path),
        None => Ok(None),
    }
}

fn read_record_in(
    files: &se_proc::NativeStateFiles,
    directory: &Path,
    path: &Path,
) -> Result<Option<Record>> {
    let file = match files.readback(path) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(None),
        Err(e) => {
            return Err(unreadable(
                path,
                &format!("the record is unreadable: {e:?}"),
            ));
        }
    };
    let mut bytes = Vec::new();
    std::io::Read::take(file, RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(path, &format!("the record is unreadable: {e}")))?;
    if bytes.len() > RECORD_BYTES {
        return Err(unreadable(path, "the record exceeds its size bound"));
    }
    let record: Record = serde_json::from_slice(&bytes)
        .map_err(|e| unreadable(path, &format!("the record is unreadable: {e}")))?;
    se_proc::encode_checkpoint(&record.checkpoint)
        .map_err(|e| unreadable(path, &format!("the record's custody is invalid: {e:?}")))?;
    // A record is checked against its own login, never against the
    // login this process's environment happens to select.
    let login = record.login.to_local().ok();
    if record.version != RECORD_VERSION
        || login
            .as_deref()
            .map(|login| record_path(directory, login))
            .as_deref()
            != Some(path)
    {
        return Err(unreadable(
            path,
            "the record's version or login does not match its file",
        ));
    }
    Ok(Some(record))
}

/// The protected records directory, opened without following its name;
/// `None` when it was never created.
fn open_directory(directory: &Path) -> Result<Option<se_proc::NativeStateFiles>> {
    match std::fs::symlink_metadata(directory) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(unreadable(
                directory,
                &format!("the records cannot be listed: {e}"),
            ));
        }
        Ok(_) => {}
    }
    se_proc::NativeStateFiles::open(directory)
        .map(Some)
        .map_err(|e| {
            unreadable(
                directory,
                &format!("the records directory is unsafe: {e:?}"),
            )
        })
}

/// What the records directory holds: each login's record, the scratch
/// directory its server was given, and the runtime's own unpublished
/// staging, replacement and directory-creation siblings, which hold no
/// published custody. Anything else is preserved and refuses.
fn list_records(root: &se_proc::NativeStateFiles, directory: &Path) -> Result<Vec<PathBuf>> {
    match root
        .child_directory(directory)
        .map_err(|e| unreadable(directory, &e.to_string()))?
    {
        Some(files) => paths_in(&files, directory),
        None => Ok(Vec::new()),
    }
}

fn listed(directory: &Path) -> Result<Option<(se_proc::NativeStateFiles, Vec<PathBuf>)>> {
    let Some(files) = open_directory(directory)? else {
        return Ok(None);
    };
    let paths = paths_in(&files, directory)?;
    Ok(Some((files, paths)))
}

fn paths_in(files: &se_proc::NativeStateFiles, directory: &Path) -> Result<Vec<PathBuf>> {
    // Names come from the held, verified directory, never a second lookup of
    // its pathname, so an empty listing is that directory's own.
    let names = files
        .list_names(directory)
        .map_err(|e| unreadable(directory, &format!("the records cannot be listed: {e:?}")))?;
    let mut paths = Vec::new();
    for path in names {
        let name = path.file_name().unwrap_or_default();
        let digest = |extension: &str| {
            name.to_str()
                .and_then(|name| name.strip_suffix(extension))
                .is_some_and(|stem| {
                    stem.len() == 64
                        && stem
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
        };
        let sibling = digest(".tmp")
            || se_proc::NativeStateFiles::is_directory_artifact(name)
            || se_proc::NativeStateFiles::is_recovery_artifact(name);
        // The entry's own type: a link is never followed to what it names.
        let kind = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata.file_type(),
            // A writer's own sibling may be gone once it finishes. A listed
            // record that vanished refuses; the caller reads the directory again.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && sibling => continue,
            Err(e) => {
                return Err(unreadable(
                    &path,
                    &format!("the entry cannot be inspected: {e}"),
                ));
            }
        };
        if kind.is_file() && digest(".json") {
            paths.push(path);
        } else if !(kind.is_dir()
            && (digest(".tmp") || se_proc::NativeStateFiles::is_directory_artifact(name))
            || kind.is_file() && se_proc::NativeStateFiles::is_recovery_artifact(name))
        {
            return Err(unreadable(
                &path,
                "an unrecognized entry is beside the records",
            ));
        }
    }
    Ok(paths)
}

/// A record that cannot be read is unreadable custody, wherever it is read.
fn unreadable(path: &Path, reason: &str) -> se_types::SeError {
    se_core::scope::unreadable_with(
        "Codex shared server record",
        &format!("{reason} ({})", path.display()),
        "Stop every Codex agent, make sure no StateEngine-started Codex app-server is still running, then move that entry out of the records directory and relaunch.",
    )
}

/// The custody of every shared Codex server recorded under `home`, for the
/// owner ancestry inventory. A listed record that is unreadable or no longer
/// there refuses, and the caller reads the directory again.
pub(crate) fn owner_checkpoints(home: &Path) -> Result<Vec<Checkpoint>> {
    let directory = home.join("codex-servers");
    let Some((files, paths)) = listed(&directory)? else {
        return Ok(Vec::new());
    };
    let mut checkpoints = Vec::new();
    for path in paths {
        let record = read_record_in(&files, &directory, &path)?
            .ok_or_else(|| unreadable(&path, "the listed record is no longer there"))?;
        checkpoints.push(record.checkpoint);
    }
    Ok(checkpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Check = std::result::Result<(), Box<dyn std::error::Error>>;
    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn records(home: &Path) -> std::result::Result<PathBuf, Box<dyn std::error::Error>> {
        let directory = home.join("codex-servers");
        se_proc::NativeStateFiles::create(&directory)?;
        Ok(directory)
    }

    fn refusal_reason(home: &Path) -> std::result::Result<String, Box<dyn std::error::Error>> {
        let refused = owner_checkpoints(home)
            .err()
            .ok_or("the records directory was admitted")?;
        if refused.body.code() != se_types::Code::SourceUnreadable {
            return Err(format!("unexpected refusal class: {refused:?}").into());
        }
        Ok(format!("{refused:?}"))
    }

    /// Hold back the first post-authorization poll until this exact child
    /// is a zombie. The only durable record then names the pre-exec root.
    #[cfg(target_os = "linux")]
    #[test]
    fn codex_exit_before_image_keeps_root_for_shutdown_without_a_server_slot() -> Check {
        use crate::runtime::test_support::{
            Fixture, bound, coordinator_options, prepared_host, release_host, seed,
        };
        let f = Fixture::new()?;
        seed(&f)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let host = rt.block_on(prepared_host(&f, &rt))?;
        let coordinator = rt.block_on(LaunchCoordinator::open(
            &host,
            coordinator_options()?,
            &bound()?,
        ))?;
        let path = coordinator.codex_record(&f.home);
        let server = ServerLaunch {
            executable: std::fs::canonicalize("/bin/false")?,
            prefix: Vec::new(),
            environment: Vec::new(),
            windows_sandbox: None,
        };
        let deadline = bound()?;
        let (owner, mut record, ticket) = rt.block_on(coordinator.begin_codex_server(
            &f.home,
            &f.home.join("control/socket"),
            &path,
            server,
            &deadline,
        ))?;
        let native = &coordinator.native;
        let root = loop {
            deadline.remaining()?;
            match native.poll_launch(&ticket).map_err(|e| format!("{e:?}"))? {
                LaunchProgress::AwaitingExecCommit(root) => break *root,
                LaunchProgress::Pending => std::thread::sleep(Duration::from_millis(1)),
                LaunchProgress::Started(_) => return Err("exec preceded authorization".into()),
                LaunchProgress::Failed(failure) => {
                    return Err(format!("{:?}", failure.error).into());
                }
            }
        };
        let child = root.pre_exec.clone();
        record.checkpoint = coordinator.codex_checkpoint(CheckpointKind::Root(root))?;
        rt.block_on(coordinator.save_codex_record(&path, &record, &deadline))?;
        native
            .authorize_exec(&ticket)
            .map_err(|e| format!("{e:?}"))?;
        loop {
            deadline.remaining()?;
            match se_proc::read_process_until(child.machine.clone(), child.pid, deadline.at())
                .map_err(|e| format!("{e:?}"))?
            {
                se_proc::ProcessRead::ExitedRecord { boot, start, .. } => {
                    assert_eq!((boot, start), (child.boot, child.start));
                    break;
                }
                se_proc::ProcessRead::Present(_) => std::thread::sleep(Duration::from_millis(1)),
                se_proc::ProcessRead::Absent { .. } => return Err("lost retained child".into()),
            }
        }
        let failure = rt
            .block_on(coordinator.finish_codex_launch(&path, record, ticket, &deadline))
            .err()
            .ok_or("unobserved image reported started")?;
        drop(owner);
        let saved = rt
            .block_on(coordinator.read_codex_record(&path, &deadline))?
            .ok_or("lost root checkpoint")?;
        assert!(
            matches!(saved.checkpoint.checkpoint, CheckpointKind::Root(root) if root.pre_exec.pid == child.pid)
        );
        assert!(coordinator.codex_server.slot.try_lock()?.is_empty());
        let drain = rt.block_on(coordinator.shutdown(&bound()?))?;
        assert!(drain.complete, "{:?}", drain.pending);
        assert!(
            rt.block_on(coordinator.codex_records(&bound()?))?
                .is_empty()
        );
        drop(coordinator);
        rt.block_on(release_host(&f, host))?;
        assert_eq!(
            failure.code(),
            se_types::Code::ProviderIncompatible,
            "{failure}"
        );
        assert!(
            failure
                .body
                .message()
                .contains("exited before opening its control socket")
        );
        Ok(())
    }

    #[test]
    fn scratch_and_staging_beside_the_records_are_not_custody() -> Check {
        let home = crate::test_directory::private_directory()?;
        assert!(owner_checkpoints(&home)?.is_empty());
        let directory = records(&home)?;
        se_proc::NativeStateFiles::create(&directory.join(format!("{DIGEST}.tmp")))?;
        std::fs::write(directory.join(format!(".se-stage-{}", &DIGEST[..32])), b"x")?;
        for staging in [".se-private-file-", ".se-dir-cleanup-", ".se-dir-stage-"] {
            std::fs::create_dir(directory.join(format!("{staging}{}", &DIGEST[..32])))?;
        }
        assert!(owner_checkpoints(&home)?.is_empty());
        std::fs::write(directory.join("notes.txt"), b"x")?;
        assert!(refusal_reason(&home)?.contains("unrecognized entry"));
        home.finish(Ok(()))
    }

    #[test]
    fn an_oversized_record_refuses() -> Check {
        let home = crate::test_directory::private_directory()?;
        let path = records(&home)?.join(format!("{DIGEST}.json"));
        std::fs::write(&path, vec![b' '; RECORD_BYTES + 1])?;
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        assert!(refusal_reason(&home)?.contains("size bound"));
        home.finish(Ok(()))
    }

    #[cfg(unix)]
    #[test]
    fn links_and_fifos_among_the_records_refuse_without_blocking() -> Check {
        let home = crate::test_directory::private_directory()?;
        let directory = records(&home)?;
        let record = directory.join(format!("{DIGEST}.json"));
        std::os::unix::fs::symlink(home.join("missing"), &record)?;
        refusal_reason(&home)?;
        std::fs::remove_file(&record)?;
        let made = std::process::Command::new("mkfifo").arg(&record).status()?;
        assert!(made.success());
        refusal_reason(&home)?;
        std::fs::remove_file(&record)?;
        let elsewhere = home.join("elsewhere");
        se_proc::NativeStateFiles::create(&elsewhere)?;
        std::fs::remove_dir(&directory)?;
        std::os::unix::fs::symlink(&elsewhere, &directory)?;
        refusal_reason(&home)?;
        home.finish(Ok(()))
    }
}
