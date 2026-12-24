//! Resolve installed package data without shell shims, installation or credential reads.
use se_core::harness_selection::catalog::NodePackage;
use se_types::{Result, SeError};
use std::path::{Path, PathBuf};
#[cfg(feature = "listener")]
pub(crate) mod config_reload;
#[cfg(feature = "listener")]
pub(crate) mod delegate_prep;
#[cfg(feature = "listener")]
pub(crate) mod launch_policy;
pub mod listing;
pub mod live;
#[cfg(feature = "listener")]
pub(crate) mod preset;
#[cfg(feature = "listener")]
pub(crate) mod publish;

fn unreadable(error: impl std::fmt::Display) -> SeError {
    se_core::scope::unreadable("installed harness package", &error.to_string())
}

/// Installed package metadata supplies its bin entry; no shim source is executed.
/// Only the installation the resolved executable belongs to is searched.
pub fn node_entrypoint(package: &NodePackage, executable: &Path) -> Result<PathBuf> {
    let root = installed_root(package, executable)?;
    let manifest = root.join("package.json");
    let bytes = se_proc::file_access::read_bounded_regular_file(&manifest, 65536)
        .map_err(|error| unreadable(format!("{}: {error}", manifest.display())))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(unreadable)?;
    if value.get("name").and_then(serde_json::Value::as_str) != Some(package.name.as_str()) {
        return Err(unreadable(
            "installed package name differs from the selected harness",
        ));
    }
    let bin = value
        .get("bin")
        .and_then(|v| v.get(&package.bin).or_else(|| v.as_str().map(|_| v)))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| unreadable("installed package has no selected bin entry"))?;
    let relative = Path::new(bin);
    if relative.is_absolute()
        || relative.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::RootDir
            )
        })
    {
        return Err(unreadable(
            "package bin entry is not a relative file inside the package",
        ));
    }
    let selected = se_proc::canonicalize_path(root.join(relative)).map_err(unreadable)?;
    let root = se_proc::canonicalize_path(root).map_err(unreadable)?;
    if !selected.starts_with(&root) || !std::fs::metadata(&selected).map_err(unreadable)?.is_file()
    {
        return Err(unreadable(
            "package bin entry escapes the installed package or is not a file",
        ));
    }
    se_proc::file_access::with_readable_regular_file(&selected, |_| Ok(())).map_err(unreadable)?;
    Ok(selected)
}

/// The package directory of the installation the package's own command comes
/// from: the first PATH directory holding it, as a shell would choose, or the
/// runtime's directory when no command is on PATH. A command that resolves into
/// the package (a symlink, as npm, Bun and Yarn create outside Windows) names it
/// directly. Otherwise every layout of that one installation is checked:
/// exactly one holding the package is selected, none is not found, and more
/// than one refuses as ambiguous instead of picking by name order.
fn installed_root(package: &NodePackage, executable: &Path) -> Result<PathBuf> {
    let command = command_on_path(&package.bin);
    if let Some(command) = &command
        && let Ok(resolved) = se_proc::canonicalize_path(command)
    {
        let package_dir = Path::new("node_modules").join(&package.name);
        if let Some(root) = resolved.ancestors().find(|p| p.ends_with(&package_dir)) {
            return Ok(root.to_path_buf());
        }
    }
    let directory = command
        .as_deref()
        .unwrap_or(executable)
        .parent()
        .ok_or_else(|| unreadable("the installed command has no directory"))?;
    let searched =
        se_harness::provider_image::package_roots::global_package_roots(directory, &package.name)
            .map_err(unreadable)?;
    let mut holding = Vec::new();
    for root in &searched {
        if se_harness::provider_image::package_roots::holds_package_manifest(root)
            .map_err(unreadable)?
        {
            let canonical = se_proc::canonicalize_path(root).map_err(unreadable)?;
            if !holding.contains(&canonical) {
                holding.push(canonical);
            }
        }
    }
    match holding.as_slice() {
        [root] => Ok(root.clone()),
        [] => Err(SeError::new(se_types::Detail::ProviderCliNotFound(
            se_types::details::ProviderCliNotFound {
                provider: package.name.clone(),
                searched: searched.iter().map(|p| p.display().to_string()).collect(),
            },
        ))),
        several => Err(unreadable(format!(
            "several global installs beside {} hold {}: {}; remove the extra installs, then retry",
            directory.display(),
            package.name,
            several
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// The first absolute PATH entry holding a runnable copy of the package's
/// command, as a shell chooses: a regular file (through any symlink) that is
/// executable outside Windows, or on Windows its `.exe`, `.cmd`, `.bat` or
/// `.ps1` shim. A directory, broken link or non-executable file of that name,
/// and an entry that cannot be read, are passed over.
fn command_on_path(bin: &str) -> Option<PathBuf> {
    command_in(&std::env::var_os("PATH")?, bin)
}

fn command_in(search_path: &std::ffi::OsStr, bin: &str) -> Option<PathBuf> {
    let names: Vec<String> = if cfg!(windows) {
        ["exe", "cmd", "bat", "ps1"]
            .iter()
            .map(|extension| format!("{bin}.{extension}"))
            .collect()
    } else {
        vec![bin.to_owned()]
    };
    std::env::split_paths(search_path)
        .filter(|directory| directory.is_absolute())
        .find_map(|directory| {
            names
                .iter()
                .map(|name| directory.join(name))
                .find(|candidate| runnable(candidate))
        })
}

/// A regular file the caller may execute with its effective identity, as the
/// operating system decides: owner, group and other classes, and ACLs.
fn runnable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
        && se_proc::file_access::require_executable_access(path).is_ok()
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    /// Execute permission for another class does not make a file runnable for
    /// its owner; the search moves on to a copy the caller can execute.
    #[test]
    fn execute_bit_for_another_class_falls_through() -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!(
            "se-command-in-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let (first, second) = (base.join("first"), base.join("second"));
        for (directory, mode) in [(&first, 0o001), (&second, 0o755)] {
            std::fs::create_dir_all(directory)?;
            let command = directory.join("tool");
            std::fs::write(&command, b"#!/bin/sh\n")?;
            std::fs::set_permissions(&command, std::fs::Permissions::from_mode(mode))?;
        }
        let search = std::env::join_paths([&first, &second])?;
        let found = super::command_in(&search, "tool");
        // A superuser may execute any file with an execute bit; the selection
        // still follows the operating system's effective answer.
        let owner_may_run =
            se_proc::file_access::require_executable_access(&first.join("tool")).is_ok();
        std::fs::remove_dir_all(&base)?;
        let expected = if owner_may_run { first } else { second };
        assert_eq!(found, Some(expected.join("tool")));
        Ok(())
    }
}
