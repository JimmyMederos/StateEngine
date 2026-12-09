//! Durable handoff for sources that cannot be replaced by SQLite itself.
use super::{receipt::receipt_snapshot, *};
use serde::{Deserialize, Serialize};

const MARKER: &str = ".se-restore-pending.json";
const MARKER_LIMIT: u64 = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cutover {
    event: EventId,
    target: StoreId,
    incarnation: u64,
    candidate_name: String,
    candidate_sha256: [u8; 32],
    originals: [Option<[u8; 32]>; SIDECARS.len()],
}

pub(super) fn install(
    files: &dyn StateFiles,
    home: &Path,
    staged: &Path,
    recovery: RecordId,
    originals: [Option<[u8; 32]>; SIDECARS.len()],
    receipt: &RestoreReceipt,
    deadline: Instant,
) -> StoreResult<()> {
    let folder = home.join("preserved");
    let candidate_name = format!(
        ".se-stage-{}",
        uuid::Uuid::from_bytes(*recovery.as_bytes()).simple()
    );
    let candidate = folder.join(&candidate_name);
    // Publish privately first to sync the closed candidate and its directory.
    files.publish_no_replace(staged, &candidate)?;
    let candidate_sha256 = hash(files, &candidate, deadline)?
        .ok_or_else(|| restore_failed("the prepared restore candidate is absent"))?;
    let marker = Cutover {
        event: receipt.event.clone(),
        target: receipt.target.clone(),
        incarnation: receipt.target_incarnation,
        candidate_name,
        candidate_sha256,
        originals,
    };
    let bytes = serde_json::to_vec(&marker).map_err(invalid)?;
    let path = home.join(MARKER);
    files.replace_owned(&path, None, &bytes)?;
    marker.finish(files, home, &candidate, deadline)?;
    // Retiring the marker also syncs the live database's parent directory.
    files.remove_owned(&path, Sha256::digest(&bytes).into())
}

pub(super) fn resume(
    options: &StoreOptions,
    files: &dyn StateFiles,
    backup: &BackupGeneration,
    target: &StoreId,
    request: &RequestIdentity,
    admission: &Admission,
    deadline: Instant,
) -> StoreResult<Option<RestoreReceipt>> {
    let home = &options.state_directory;
    let folder = home.join("preserved");
    let path = home.join(MARKER);
    let Some(file) = present(files, &path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MARKER_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(invalid)?;
    if bytes.len() as u64 > MARKER_LIMIT {
        return Err(restore_failed(
            "the pending restore marker exceeds its size limit",
        ));
    }
    let marker: Cutover = serde_json::from_slice(&bytes).map_err(invalid)?;
    let candidate = marker.candidate(&folder)?;
    let live = home.join("state.db");
    let live_hash = hash(files, &live, deadline)?;
    if live_hash.is_some() && live_hash != marker.originals[0] && marker.published(options)? {
        // Publication consumes the candidate. If an interrupted native publish
        // left both names, retire only the verified staging copy.
        if hash(files, &candidate, deadline)?.is_some() {
            files.remove_owned(&candidate, marker.candidate_sha256)?;
        }
        files.remove_owned(&path, Sha256::digest(&bytes).into())?;
        return Ok(None);
    }

    marker.check_candidate(files, &candidate, deadline)?;
    let (db, info) = receipt_snapshot(&candidate, options.busy_timeout)?;
    let receipt = receipt_on(&db, &info, request, admission)?.ok_or_else(|| {
        restore_failed("another restore is pending; retry it with its original request key")
    })?;
    require_target(&receipt, backup, target)?;
    if receipt.event != marker.event
        || info.id != marker.target
        || info.incarnation != marker.incarnation
    {
        return Err(restore_failed(
            "the pending restore candidate and marker disagree",
        ));
    }
    db.close().map_err(|(_, error)| sql(error))?;
    marker.finish(files, home, &candidate, deadline)?;
    files.remove_owned(&path, Sha256::digest(&bytes).into())?;
    Ok(Some(receipt))
}

fn hash(files: &dyn StateFiles, path: &Path, deadline: Instant) -> StoreResult<Option<[u8; 32]>> {
    present(files, path)?
        .map(|file| digest(file, deadline).map(|(_, hash)| hash))
        .transpose()
}

impl Cutover {
    fn candidate(&self, folder: &Path) -> StoreResult<PathBuf> {
        let valid = self
            .candidate_name
            .strip_prefix(".se-stage-")
            .is_some_and(|nonce| {
                nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
        if !valid {
            return Err(restore_failed(
                "the pending restore has an invalid candidate name",
            ));
        }
        Ok(folder.join(&self.candidate_name))
    }

    fn published(&self, options: &StoreOptions) -> StoreResult<bool> {
        let mut reader = SqliteReader::with_slots(options, Default::default())?;
        reader.bind_identity()?;
        let Some((db, info)) = live_snapshot(&reader)? else {
            return Ok(false);
        };
        if info.id != self.target || info.incarnation != self.incarnation {
            return Ok(false);
        }
        let event = identity::key(&db, "event", self.event.as_str(), &[0], false)?;
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE event_id=? AND project_id IS NULL AND kind='recovery.recorded')",
            [event],
            |row| row.get(0),
        )
        .map_err(sql)
    }

    fn check_candidate(
        &self,
        files: &dyn StateFiles,
        candidate: &Path,
        deadline: Instant,
    ) -> StoreResult<()> {
        if hash(files, candidate, deadline)? != Some(self.candidate_sha256) {
            return Err(restore_failed(
                "the pending restore candidate is absent or changed",
            ));
        }
        Ok(())
    }

    fn finish(
        &self,
        files: &dyn StateFiles,
        home: &Path,
        candidate: &Path,
        deadline: Instant,
    ) -> StoreResult<()> {
        self.check_candidate(files, candidate, deadline)?;
        let mut retiring = Vec::new();
        for (suffix, expected) in SIDECARS.into_iter().zip(self.originals) {
            let path = home.join(format!("state.db{suffix}"));
            if let Some(found) = hash(files, &path, deadline)? {
                if Some(found) != expected {
                    return Err(restore_failed(format!(
                        "the live restore artifact {} changed after preservation",
                        path.display()
                    )));
                }
                retiring.push((path, found));
            }
        }
        // Retire the main name first so a retry cannot open the old SQLite
        // database and alter sidecars while the cutover is pending. The
        // durable marker records exactly which sidecars can still be retired.
        for (path, hash) in retiring {
            check(deadline)?;
            files.remove_owned(&path, hash)?;
        }
        files.publish_no_replace(candidate, &home.join("state.db"))
    }
}
