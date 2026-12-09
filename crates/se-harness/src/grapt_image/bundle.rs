//! Discover the native provider from this executable's physical package before
//! consulting PATH. An unreadable declared bundle never becomes no bundle.
//! A manifest declares either the separate CLI and server images or one
//! unified image that every compatibility name copies byte for byte.
use super::{Images, incompatible, is_commit, read_bounded, unreadable};
use se_types::Result;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The names a unified bundle installs, each an independent copy of `grapt`.
const UNIFIED_NAMES: [&str; 4] = ["grapt", "grapt-server", "secode", "secode-server"];
/// The exact binaries and entry points a unified manifest declares.
const UNIFIED_BINARIES: [&str; 2] = ["grapt", "grapt-migrate"];

pub fn discover() -> Result<Option<PathBuf>> {
    let executable = std::env::current_exe().map_err(|e| unreadable("Grapt bundle lookup", e))?;
    let parent = executable
        .parent()
        .ok_or_else(|| incompatible("host executable has no package directory"))?;
    let mut roots = vec![parent.to_owned()];
    if parent.file_name().is_some_and(|name| name == "stateengine")
        && let Some(root) = parent.parent()
    {
        roots.push(root.to_owned());
    }
    for root in roots {
        let Some(manifest) = read(&root)? else {
            continue;
        };
        let cli = root.join(native(if unified(&manifest) {
            "grapt"
        } else {
            "secode"
        }));
        let mut images = Images::open(&cli)?;
        check(&mut images, &manifest)?;
        images.validate()?;
        return Ok(Some(images.cli));
    }
    Ok(None)
}
pub(super) fn verify(images: &mut Images) -> Result<()> {
    let parent = images
        .cli
        .parent()
        .ok_or_else(|| incompatible("selected CLI has no package directory"))?;
    let installed = images.installed().map(str::to_owned);
    if let Some(manifest) = read_for(parent, installed.as_deref())? {
        check(images, &manifest)?;
    }
    Ok(())
}
/// A versioned installation must carry its manifest; elsewhere it is optional.
pub(super) fn read_for(root: &Path, installed: Option<&str>) -> Result<Option<Value>> {
    let manifest = read(root)?;
    if manifest.is_none() && installed.is_some() {
        return Err(incompatible(
            "a versioned Grapt installation has no release-manifest.json beside its images",
        ));
    }
    Ok(manifest)
}
/// The platform file name of one bundle binary.
pub(super) fn native(binary: &str) -> String {
    if cfg!(windows) {
        format!("{binary}.exe")
    } else {
        binary.to_owned()
    }
}
pub(super) fn unified(manifest: &Value) -> bool {
    manifest["binaries"].get(native("grapt")).is_some()
}
pub(super) fn check(images: &mut Images, manifest: &Value) -> Result<()> {
    // A separate-image manifest may predate engine_version; its source names it.
    let declared = manifest["engine_version"]
        .as_str()
        .or_else(|| manifest["binaries"][native("secode")]["source_commit"].as_str());
    if let Some(installed) = images.installed()
        && declared != Some(installed)
    {
        return Err(incompatible(
            "the active Grapt version differs from its release manifest",
        ));
    }
    if unified(manifest) {
        unified_entries(images, manifest)
    } else {
        entries(images, manifest)
    }
}
fn entries(images: &Images, manifest: &Value) -> Result<()> {
    let binaries = manifest["binaries"]
        .as_object()
        .ok_or_else(|| incompatible("bundle native-image inventory is absent"))?;
    let cli = binaries
        .get(&native("secode"))
        .ok_or_else(|| incompatible("bundle CLI entry is absent"))?;
    let server = binaries
        .get(&native("secode-server"))
        .ok_or_else(|| incompatible("bundle server entry is absent"))?;
    images.require_entry(false, cli)?;
    images.require_entry(true, server)?;
    let commit = cli["source_commit"]
        .as_str()
        .filter(|v| is_commit(v))
        .ok_or_else(|| incompatible("bundle CLI source identity is absent or malformed"))?;
    if server["source_commit"] != commit
        || cli["target"] != manifest["target"]
        || server["target"] != manifest["target"]
    {
        return Err(incompatible(
            "bundle native images do not share the declared source and target",
        ));
    }
    Ok(())
}
fn unified_entries(images: &mut Images, manifest: &Value) -> Result<()> {
    let engine = manifest["engine_version"]
        .as_str()
        .filter(|v| is_commit(v))
        .ok_or_else(|| incompatible("unified bundle engine version is absent or malformed"))?;
    let binaries = manifest["binaries"]
        .as_object()
        .ok_or_else(|| incompatible("bundle native-image inventory is absent"))?;
    let declared = UNIFIED_BINARIES.map(native);
    if binaries.len() != declared.len() || !declared.iter().all(|k| binaries.contains_key(k)) {
        return Err(incompatible(
            "a unified bundle must declare exactly its grapt and grapt-migrate images",
        ));
    }
    let (sha256, bytes) = unified_entry(manifest, binaries, engine, "grapt")?;
    let migrate = unified_entry(manifest, binaries, engine, "grapt-migrate")?;
    unified_declarations(manifest)?;
    let cli_name = images.cli.file_name().and_then(|n| n.to_str());
    if cli_name != Some(native("grapt").as_str()) && cli_name != Some(native("secode").as_str()) {
        return Err(incompatible(
            "a unified bundle CLI must be its grapt or secode image",
        ));
    }
    let directory = images
        .cli
        .parent()
        .ok_or_else(|| incompatible("selected CLI has no package directory"))?
        .to_owned();
    let expected = UNIFIED_NAMES
        .iter()
        .map(|name| (*name, &sha256, bytes))
        .chain([("grapt-migrate", &migrate.0, migrate.1)]);
    for (name, sha256, bytes) in expected {
        let (digest, size) = images.alias_identity(&directory.join(native(name)))?;
        if se_types::hex_lower(&digest) != *sha256 || size != bytes {
            return Err(incompatible(format!(
                "unified bundle image {name} differs from its declared hash or size"
            )));
        }
    }
    Ok(())
}
/// One unified entry's declared hash and size, after its engine and target agree.
fn unified_entry(
    manifest: &Value,
    binaries: &serde_json::Map<String, Value>,
    engine: &str,
    name: &str,
) -> Result<(String, u64)> {
    let entry = binaries
        .get(&native(name))
        .ok_or_else(|| incompatible(format!("unified bundle entry {name} is absent")))?;
    let sha256 = entry["sha256"]
        .as_str()
        .filter(|v| v.len() == 64 && is_lower_hex(v));
    let bin = entry
        .get("bin")
        .is_none_or(|bin| bin.as_str() == Some(name));
    match (sha256, entry["bytes"].as_u64()) {
        (Some(sha256), Some(bytes))
            if bin
                && manifest["target"].is_string()
                && entry["target"] == manifest["target"]
                && entry["source_commit"].as_str() == Some(engine) =>
        {
            Ok((sha256.to_owned(), bytes))
        }
        _ => Err(incompatible(format!(
            "unified bundle entry {name} differs from the declared engine and target"
        ))),
    }
}
fn unified_declarations(manifest: &Value) -> Result<()> {
    let points: Option<Vec<&str>> = manifest["entry_points"]
        .as_array()
        .and_then(|points| points.iter().map(Value::as_str).collect());
    let expected = UNIFIED_BINARIES.map(native);
    if !points.is_some_and(|points| {
        points.len() == expected.len()
            && expected.iter().all(|name| points.contains(&name.as_str()))
    }) {
        return Err(incompatible(
            "unified bundle entry points must be exactly grapt and grapt-migrate",
        ));
    }
    let aliases = manifest["compat_aliases"].as_object();
    let target = native("grapt");
    if !aliases.is_some_and(|aliases| {
        aliases.len() == 3
            && ["grapt-server", "secode-server", "secode"]
                .iter()
                .all(|alias| aliases.get(&native(alias)).and_then(Value::as_str) == Some(&target))
    }) {
        return Err(incompatible(
            "unified bundle compatibility aliases are not exactly the three grapt copies",
        ));
    }
    if !manifest["compat_aliases_removal"]
        .as_str()
        .is_some_and(|v| !v.is_empty() && v.len() <= 1024)
    {
        return Err(incompatible(
            "unified bundle compatibility alias removal notice is absent or oversized",
        ));
    }
    Ok(())
}
fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub(super) fn read(root: &Path) -> Result<Option<Value>> {
    let path = root.join("release-manifest.json");
    let Some(bytes) = read_bounded("Grapt bundle manifest", &path, 2 * 1024 * 1024)? else {
        return Ok(None);
    };
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|e| unreadable("Grapt bundle manifest", e))?;
    if !se_types::Provider::Grapt.owns_schema(value["schema"].as_str(), "release.package.v1") {
        return Err(incompatible("bundle manifest schema is unsupported"));
    }
    Ok(Some(value))
}
