//! Follow an installation's active-version pointer to the versioned images it
//! names. The `<prefix>/bin` entries are shims and are never pinned or run; an
//! unreadable, malformed or disagreeing pointer refuses instead of falling back.
use super::{incompatible, is_commit, read_bounded, unreadable};
use se_types::Result;
use serde_json::Value;
use std::path::{Path, PathBuf};

const STATE_SCHEMA: &str = "install.state.v1";

/// The selected CLI after pointer resolution, and its installation provenance.
pub(super) struct Located {
    pub cli: PathBuf,
    /// The engine version a versioned installation must declare in its
    /// release manifest: the pointer's current, or the `versions/<id>` named
    /// by a directly selected CLI. None for a standalone or development folder.
    pub version: Option<String>,
}

/// Resolve `cli` through `<prefix>/state.json` and `<prefix>/current` when its
/// directory is `<prefix>/bin` of a versioned installation; else canonicalize.
/// A link to a shim is followed before deciding, so it cannot skip the pointer.
pub(super) fn locate(cli: &Path) -> Result<Located> {
    let given = admitted(cli)?;
    if let Some(located) = through_pointer(&given)? {
        return Ok(located);
    }
    // A typed version path keeps its provenance even if a link inside it
    // points elsewhere: that redirection refuses instead of dropping it.
    if let Some(version) = version_directory(&given) {
        let (Some(name), Some(prefix)) = (given.file_name(), given.ancestors().nth(4)) else {
            return Err(incompatible("CLI image has no package directory"));
        };
        let bin = version_bin(&canonical(prefix)?, &version)?;
        return Ok(Located {
            cli: inside(&bin, name)?,
            version: Some(version),
        });
    }
    let cli = canonical(&given)?;
    if let Some(located) = through_pointer(&cli)? {
        return Ok(located);
    }
    let version = version_directory(&cli);
    Ok(Located { cli, version })
}

/// The absolute spelling every layout decision reads. `.` adds nothing and is
/// dropped; `..` could spell a versioned or shim path that its layout checks
/// never see, so it refuses rather than being resolved through links.
fn admitted(cli: &Path) -> Result<PathBuf> {
    use std::path::Component;
    // Windows absolute() collapses `..` lexically, so inspect the typed path too.
    let parent = |path: &Path| path.components().any(|c| c == Component::ParentDir);
    let given = std::path::absolute(cli).map_err(|e| unreadable("Grapt native image", e))?;
    if parent(cli) || parent(&given) {
        return Err(incompatible(
            "Grapt native image path must not contain parent-directory (`..`) segments; pass the direct executable path",
        ));
    }
    Ok(given
        .components()
        .filter(|c| *c != Component::CurDir)
        .collect())
}

/// The `<id>` of a CLI at `<prefix>/versions/<id>/bin/<name>`.
fn version_directory(cli: &Path) -> Option<String> {
    let bin = cli
        .parent()
        .filter(|bin| bin.file_name() == Some("bin".as_ref()))?;
    let id = bin.parent()?;
    let versions = id
        .parent()
        .filter(|v| v.file_name() == Some("versions".as_ref()))?;
    versions.parent()?;
    id.file_name()?
        .to_str()
        .filter(|id| is_commit(id))
        .map(str::to_owned)
}

fn through_pointer(cli: &Path) -> Result<Option<Located>> {
    let Some((prefix, name)) = pointer_prefix(cli)? else {
        return Ok(None);
    };
    let (bin, current) = resolve(&prefix)?;
    Ok(Some(Located {
        cli: inside(&bin, &name)?,
        version: Some(current),
    }))
}

/// The canonical `name` directly inside `bin`; any redirection refuses.
fn inside(bin: &Path, name: &std::ffi::OsStr) -> Result<PathBuf> {
    let cli = canonical(&bin.join(name))?;
    if cli.parent() != Some(bin) || !same_name(cli.file_name(), name) {
        return Err(incompatible(
            "the active Grapt version directory redirects outside its installation",
        ));
    }
    Ok(cli)
}

/// Windows names are case-insensitive, so a typed `Grapt.exe` names `grapt.exe`.
fn same_name(found: Option<&std::ffi::OsStr>, typed: &std::ffi::OsStr) -> bool {
    if cfg!(windows) {
        found
            .and_then(|f| f.to_str())
            .zip(typed.to_str())
            .is_some_and(|(found, typed)| found.eq_ignore_ascii_case(typed))
    } else {
        found == Some(typed)
    }
}

fn canonical(path: &Path) -> Result<PathBuf> {
    se_proc::canonicalize_path(path).map_err(|e| unreadable("Grapt native image", e))
}

fn pointer_prefix(cli: &Path) -> Result<Option<(PathBuf, std::ffi::OsString)>> {
    let (Some(name), Some(bin)) = (cli.file_name(), cli.parent()) else {
        return Ok(None);
    };
    let Some(prefix) = bin
        .parent()
        .filter(|_| bin.file_name() == Some("bin".as_ref()))
    else {
        return Ok(None);
    };
    // A versions directory keeps the prefix versioned after its pointer files
    // vanish, so missing state.json and current refuse instead of running the shim.
    if !["state.json", "current", "versions"]
        .into_iter()
        .map(|name| present(&prefix.join(name)))
        .collect::<Result<Vec<_>>>()?
        .contains(&true)
    {
        return Ok(None);
    }
    Ok(Some((canonical(prefix)?, name.to_owned())))
}

/// Absence is the only state that means "no pointer"; any other failure refuses.
pub(super) fn present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(unreadable("Grapt active-version pointer", error)),
    }
}

fn resolve(prefix: &Path) -> Result<(PathBuf, String)> {
    let current = read_state(&prefix.join("state.json"))?;
    check_current(&prefix.join("current"), &current)?;
    Ok((version_bin(prefix, &current)?, current))
}

/// `<prefix>/versions/<id>/bin`, each component a real directory without links.
fn version_bin(prefix: &Path, id: &str) -> Result<PathBuf> {
    let mut directory = prefix.to_owned();
    for component in ["versions", id, "bin"] {
        directory.push(component);
        real_directory(&directory)?;
    }
    Ok(directory)
}

fn read_state(path: &Path) -> Result<String> {
    let bytes = read_bounded("Grapt installation state.json", path, 64 * 1024)?
        .ok_or_else(|| incompatible("the Grapt installation state.json is absent"))?;
    let state: Value = serde_json::from_slice(&bytes)
        .map_err(|e| unreadable("Grapt installation state.json", e))?;
    let malformed = || incompatible("the Grapt installation state.json is malformed");
    let fields = state.as_object().ok_or_else(malformed)?;
    if fields.len() != 3
        || !se_types::Provider::Grapt
            .owns_schema(fields.get("schema").and_then(Value::as_str), STATE_SCHEMA)
        || !fields
            .get("previous")
            .is_some_and(|v| v.is_null() || v.as_str().is_some_and(is_commit))
    {
        return Err(malformed());
    }
    fields
        .get("current")
        .and_then(Value::as_str)
        .filter(|v| is_commit(v))
        .map(str::to_owned)
        .ok_or_else(malformed)
}

#[cfg(unix)]
fn check_current(path: &Path, current: &str) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| unreadable("Grapt installation pointer file current", e))?;
    let target = meta
        .file_type()
        .is_symlink()
        .then(|| std::fs::read_link(path))
        .transpose()
        .map_err(|e| unreadable("Grapt installation pointer file current", e))?;
    let expected = format!("versions/{current}");
    if target.as_deref().map(Path::as_os_str) != Some(expected.as_ref()) {
        return Err(incompatible(
            "the Grapt installation pointer file current disagrees with state.json",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn check_current(path: &Path, current: &str) -> Result<()> {
    // The pin refuses reparse points, extra hard links and non-regular files.
    let bytes = read_bounded("Grapt installation pointer file current", path, 64)?
        .ok_or_else(|| incompatible("the Grapt installation pointer file current is absent"))?;
    if bytes != format!("{current}\n").into_bytes() {
        return Err(incompatible(
            "the Grapt installation pointer file current disagrees with state.json",
        ));
    }
    Ok(())
}

fn real_directory(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| unreadable("Grapt active version directory", e))?;
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    #[cfg(not(windows))]
    let reparse = false;
    if !meta.is_dir() || meta.file_type().is_symlink() || reparse {
        return Err(incompatible(
            "the active Grapt version must be a real directory without links",
        ));
    }
    Ok(())
}
