//! The project test commands a headless launch's preset may allow, detected
//! from repository markers and root test files at the launch folder.
use se_config::{
    config_policy::TestCommands,
    permission_preset::{is_python_test_file, test_markers},
};
use std::{collections::BTreeSet, path::Path};

fn is_existing_file(path: &Path) -> se_types::Result<bool> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(meta.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(se_core::scope::unreadable(
            "project test command markers",
            &error.to_string(),
        )),
    }
}

/// An unreadable marker or directory refuses rather than reading as absent.
pub fn test_commands(root: &Path) -> se_types::Result<TestCommands> {
    let mut present = BTreeSet::new();
    for marker in test_markers() {
        let found = root.join(marker).try_exists().map_err(|error| {
            se_core::scope::unreadable("project test command markers", &error.to_string())
        })?;
        if found {
            present.insert(marker.to_owned());
        }
    }
    match std::fs::read_dir(root) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|error| {
                    se_core::scope::unreadable("project test command markers", &error.to_string())
                })?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if is_python_test_file(name) && is_existing_file(&entry.path())? {
                    present.insert(name.to_owned());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(se_core::scope::unreadable(
                "project test command markers",
                &error.to_string(),
            ));
        }
    }
    Ok(TestCommands::detect_entries(
        present.iter().map(String::as_str),
    ))
}
