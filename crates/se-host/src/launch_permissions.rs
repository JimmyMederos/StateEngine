//! The project test commands a headless launch's preset may allow, detected
//! from repository markers at the launch folder.
use se_config::{config_policy::TestCommands, permission_preset::test_markers};
use std::{collections::BTreeSet, path::Path};

/// An unreadable marker refuses rather than reading as absent.
pub fn test_commands(root: &Path) -> se_types::Result<TestCommands> {
    let mut present = BTreeSet::new();
    for marker in test_markers() {
        let found = root.join(marker).try_exists().map_err(|error| {
            se_core::scope::unreadable("project test command markers", &error.to_string())
        })?;
        if found {
            present.insert(marker);
        }
    }
    Ok(TestCommands::detect(|marker| present.contains(marker)))
}
