//! Naming the newest automatic backup of one store, without reading its bytes.
use super::*;

/// The newest backup of `store` whose file still exists. Digests are not checked.
pub(crate) fn newest_existing(
    home: &Path,
    store: &StoreId,
) -> StoreResult<Option<std::path::PathBuf>> {
    let unreadable = |e: se_proc::StateFileError| fail(StoreErrorCode::Unreadable, e.to_string());
    let root = home.join("backups");
    let files = se_proc::NativeStateFiles::open(home).map_err(unreadable)?;
    let (owner, mut entries) = listed_generations(&files, &root)?;
    if owner.is_some_and(|owner| owner != *store) || entries.iter().any(|e| e.store != *store) {
        return Err(backup_err("the backup index belongs to another store"));
    }
    // Publication appends, and this sort keeps that order between two backups
    // of the same position, so the last entry is always the newest.
    entries.sort_by_key(|e| (e.incarnation, e.through));
    for entry in entries.iter().rev() {
        let path = entry.generation(&root)?.path;
        if files.inspect_metadata(&path).map_err(unreadable)?.is_some() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Check = Result<(), Box<dyn std::error::Error>>;

    /// Removed with its owner, once every handle to it is closed.
    struct Home(std::path::PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let removed = std::fs::remove_dir_all(&self.0);
            if std::thread::panicking() {
                eprintln!("test home cleanup while panicking: {removed:?}");
            } else {
                assert!(
                    removed.is_ok(),
                    "a handle to the home stays open: {removed:?}"
                );
            }
        }
    }

    fn entry(store: &StoreId, serial: u8, through: u64) -> StoreResult<Entry> {
        let id = RecordId::from_parts(1_700_000_000_000 + u64::from(serial), [serial; 10])?;
        Ok(Entry {
            id,
            store: store.clone(),
            incarnation: 1,
            schema: connection::SCHEMA,
            application: connection::APP,
            through,
            bytes: 1,
            sha256: [serial; 32],
            file: filename(id),
            validated: true,
        })
    }

    #[test]
    fn the_last_published_of_two_equal_positions_is_the_newest() -> Check {
        let mut random = [0; 16];
        se_proc::fill_entropy(&mut random)?;
        let name = format!("se-newest-{}", se_types::hex_lower(&random));
        let owner = Home(std::env::temp_dir().join(name));
        let home = &owner.0;
        let root = home.join("backups");
        // Windows keeps a folder while a handle to it is open.
        se_proc::NativeStateFiles::create(home)?.prepare_directory(&root)?;
        let store = StoreId::from_parts(1_700_000_000_000, [7; 10])?;
        // Neither the time in the name nor the position tells these two apart.
        for (first, second, newest) in [
            ((2, 7), (1, 7), 1),
            ((1, 7), (2, 7), 2),
            ((1, 9), (2, 7), 1),
        ] {
            let generations = vec![
                entry(&store, first.0, first.1)?,
                entry(&store, second.0, second.1)?,
            ];
            for (serial, entry) in [first.0, second.0].into_iter().zip(&generations) {
                assert_eq!(entry.sha256, [serial; 32]);
                write_private(&root.join(&entry.file), b"x")?;
            }
            let index = Index {
                version: 1,
                store: store.clone(),
                generations,
            };
            write_private(&root.join(INDEX), &serde_json::to_vec(&index)?)?;
            let expected = root.join(entry(&store, newest, 7)?.file);
            assert_eq!(newest_existing(home, &store)?, Some(expected.clone()));
            std::fs::remove_file(&expected)?;
            let other = newest_existing(home, &store)?.ok_or("the other backup is hidden")?;
            assert_ne!(other, expected);
        }
        Ok(())
    }

    fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        std::fs::write(path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}
