//! Package launchers are scripts on Windows. Resolve the provider's packaged
//! native image so version probes and owned launches use the same executable.
use se_types::Provider;
use std::{
    fs, io,
    io::Read,
    path::{Component, Path, PathBuf},
};

enum PackageImage {
    Vendor,
    DeclaredBin,
    OpenCodePlatform,
    GrokPlatform,
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn first_native_image(
    candidates: impl IntoIterator<Item = PathBuf>,
) -> io::Result<Option<PathBuf>> {
    for candidate in candidates {
        if native_image(&candidate)? {
            #[cfg(windows)]
            let candidate = se_proc::canonicalize_path(&candidate)?;
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn file(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn native_image(path: &Path) -> io::Result<bool> {
    if !file(path)? {
        return Ok(false);
    }
    let mut header = [0; 2];
    let native = se_proc::file_access::with_readable_regular_file(path, |input| {
        match input.read_exact(&mut header) {
            Ok(()) => Ok(header == *b"MZ"),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => Err(error),
        }
    })?;
    if !native
        && path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return Err(invalid(format!(
            "{} has no native Windows image header",
            path.display()
        )));
    }
    #[cfg(windows)]
    if native {
        se_proc::file_access::require_executable_access(path)?;
    }
    Ok(native)
}

pub(crate) fn resolve(path: &Path, provider: Option<Provider>) -> io::Result<Option<PathBuf>> {
    resolve_package(path, provider).map(|value| value.map(|(image, _)| image))
}

pub(crate) fn resolve_package(
    path: &Path,
    provider: Option<Provider>,
) -> io::Result<Option<(PathBuf, Option<PathBuf>)>> {
    if path.extension().is_none() {
        let candidate = path.with_extension("exe");
        if native_image(&candidate)? {
            return Ok(Some((candidate, None)));
        }
    }
    if native_image(path)? {
        return Ok(Some((path.to_path_buf(), None)));
    }
    let Some(stem) = path.file_stem() else {
        return Ok(None);
    };
    if provider == Some(Provider::Acp) && stem.eq_ignore_ascii_case("muse") {
        return Ok(muse_launcher_image(path)?.map(|image| (image, None)));
    }
    let (command, packages, title, layout): (&str, &[&str], &str, PackageImage) = match provider {
        Some(Provider::Codex) if stem.eq_ignore_ascii_case("codex") => {
            ("codex", &["@openai/codex"], "Codex", PackageImage::Vendor)
        }
        Some(Provider::Claude) if stem.eq_ignore_ascii_case("claude") => (
            "claude",
            &["@anthropic-ai/claude-code"],
            "Claude",
            PackageImage::DeclaredBin,
        ),
        Some(Provider::Acp) if stem.eq_ignore_ascii_case("opencode") => (
            "opencode",
            &["@opencode/cli", "opencode-ai"],
            "OpenCode",
            PackageImage::OpenCodePlatform,
        ),
        Some(Provider::Acp) if stem.eq_ignore_ascii_case("grok") => (
            "grok",
            &["@xai-official/grok"],
            "Grok",
            PackageImage::GrokPlatform,
        ),
        _ => return Ok(None),
    };
    let mut launcher = file(path)?;
    if path.extension().is_none() {
        for extension in ["cmd", "bat", "ps1"] {
            launcher |= file(&path.with_extension(extension))?;
        }
    }
    let Some(prefix) = launcher.then(|| path.parent()).flatten() else {
        return Ok(None);
    };
    for &package_name in packages {
        let Some(package) = super::package_roots::unique_installed_root(prefix, package_name)?
        else {
            continue;
        };
        let manifest = package.join("package.json");
        let bytes = se_proc::file_access::read_bounded_regular_file(&manifest, 65536)?;
        let metadata: serde_json::Value = serde_json::from_slice(&bytes).map_err(invalid)?;
        if metadata.get("name").and_then(serde_json::Value::as_str) != Some(package_name) {
            return Err(invalid(format!("{title} package identity differs")));
        }
        let image = match layout {
            PackageImage::Vendor => codex_image(&package)?,
            PackageImage::DeclaredBin => declared_image(&package, command, &metadata)?,
            PackageImage::OpenCodePlatform => {
                opencode_image(&package, package_name, command, &metadata)?
            }
            PackageImage::GrokPlatform => grok_image(&package, command, &metadata)?,
        };
        if let Some(image) = image {
            return Ok(Some((image, Some(package))));
        }
    }
    Ok(None)
}

fn declared_image(
    package: &Path,
    command: &str,
    metadata: &serde_json::Value,
) -> io::Result<Option<PathBuf>> {
    let Some(entry) = metadata
        .get("bin")
        .and_then(|bin| bin.as_str().or_else(|| bin.get(command)?.as_str()))
    else {
        return Ok(None);
    };
    let entry = Path::new(entry);
    if entry.components().any(|component| {
        matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        )
    }) {
        return Err(invalid(
            "installed provider command must be relative to its package",
        ));
    }
    if !entry
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return Ok(None);
    }
    contained_native_image(package, entry)
}

fn codex_image(package: &Path) -> io::Result<Option<PathBuf>> {
    let (platform, target) = if cfg!(target_arch = "x86_64") {
        ("codex-win32-x64", "x86_64-pc-windows-msvc")
    } else if cfg!(target_arch = "aarch64") {
        ("codex-win32-arm64", "aarch64-pc-windows-msvc")
    } else {
        return Ok(None);
    };
    let tail = format!("{target}/bin/codex.exe");
    let vendors = [
        Some(package.join(format!("node_modules/@openai/{platform}/vendor"))),
        package
            .parent()
            .map(|scope| scope.join(platform).join("vendor")),
        Some(package.join("vendor")),
    ];
    first_native_image(vendors.into_iter().flatten().map(|v| v.join(&tail)))
}

fn opencode_image(
    package: &Path,
    package_name: &str,
    command: &str,
    metadata: &serde_json::Value,
) -> io::Result<Option<PathBuf>> {
    if let Some(image) = declared_image(package, command, metadata)? {
        return Ok(Some(image));
    }
    let suffixes: &[&str] = if cfg!(target_arch = "x86_64") {
        &["windows-x64", "windows-x64-baseline"]
    } else if cfg!(target_arch = "aarch64") {
        &["windows-arm64"]
    } else {
        return Ok(None);
    };
    let (nested, prefix) = if package_name == "@opencode/cli" {
        (package.join("node_modules/@opencode"), "cli")
    } else {
        (package.join("node_modules"), "opencode")
    };
    let bases = [Some(nested), package.parent().map(Path::to_path_buf)];
    first_native_image(bases.into_iter().flatten().flat_map(|base| {
        suffixes
            .iter()
            .map(move |suffix| base.join(format!("{prefix}-{suffix}/bin/opencode.exe")))
    }))
}

fn grok_image(
    package: &Path,
    command: &str,
    metadata: &serde_json::Value,
) -> io::Result<Option<PathBuf>> {
    grok_image_with_homes(
        package,
        command,
        metadata,
        std::env::var_os("GROK_HOME"),
        std::env::var_os("USERPROFILE"),
    )
}

fn contained_native_image(root: &Path, relative: &Path) -> io::Result<Option<PathBuf>> {
    let canonical_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let image = match fs::canonicalize(canonical_root.join(relative)) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !image.starts_with(&canonical_root) {
        return Err(invalid("installed provider command escapes its directory"));
    }
    if native_image(&image)? {
        #[cfg(windows)]
        let image = se_proc::canonicalize_path(&image)?;
        return Ok(Some(image));
    }
    Ok(None)
}

pub(crate) fn grok_image_with_homes(
    package: &Path,
    command: &str,
    metadata: &serde_json::Value,
    grok_home: Option<std::ffi::OsString>,
    user_profile: Option<std::ffi::OsString>,
) -> io::Result<Option<PathBuf>> {
    if let Some(image) = declared_image(package, command, metadata)? {
        return Ok(Some(image));
    }
    let platform = if cfg!(target_arch = "x86_64") {
        "grok-win32-x64"
    } else if cfg!(target_arch = "aarch64") {
        "grok-win32-arm64"
    } else {
        return Ok(None);
    };
    for base in [
        Some(package.join("node_modules/@xai-official")),
        package.parent().map(Path::to_path_buf),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(image) =
            contained_native_image(&base.join(platform), Path::new("bin/grok.exe"))?
        {
            return Ok(Some(image));
        }
    }
    if let Some(bin_dir) = grok_canonical_bin_dir(grok_home, user_profile) {
        return contained_native_image(&bin_dir, Path::new("grok.exe"));
    }
    Ok(None)
}

/// Canonical `bin` directory written by `@xai-official/grok`'s postinstall
/// script on Windows (`$GROK_HOME/bin`, else `$USERPROFILE/.grok/bin`).
/// Non-absolute paths are ignored; an explicit non-empty `GROK_HOME` never falls
/// back to `USERPROFILE`.
fn grok_canonical_bin_dir(
    grok_home: Option<std::ffi::OsString>,
    user_profile: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(home) = grok_home.filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(home);
        return dir.is_absolute().then(|| dir.join("bin"));
    }
    let profile = user_profile.filter(|v| !v.is_empty())?;
    let dir = PathBuf::from(profile);
    dir.is_absolute().then(|| dir.join(".grok/bin"))
}

fn muse_launcher_image(path: &Path) -> io::Result<Option<PathBuf>> {
    let valid_ext = path.extension().is_none_or(|ext| {
        ext.eq_ignore_ascii_case("cmd")
            || ext.eq_ignore_ascii_case("bat")
            || ext.eq_ignore_ascii_case("ps1")
    });
    if !valid_ext {
        return Ok(None);
    }
    let mut launcher = file(path)?;
    if path.extension().is_none() {
        for extension in ["cmd", "bat", "ps1"] {
            launcher |= file(&path.with_extension(extension))?;
        }
    }
    let Some(prefix) = launcher.then(|| path.parent()).flatten() else {
        return Ok(None);
    };
    muse_image(prefix)
}

fn muse_image(prefix: &Path) -> io::Result<Option<PathBuf>> {
    let canonical_prefix = match fs::canonicalize(prefix) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let canonical_version = match fs::canonicalize(canonical_prefix.join(".muse-version")) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !canonical_version.starts_with(&canonical_prefix) {
        return Err(invalid("Muse version file escapes its directory"));
    }
    let bytes = se_proc::file_access::read_bounded_regular_file(&canonical_version, 128)?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| invalid("Muse version file is not valid UTF-8"))?;
    let version = text.trim();
    if !is_valid_muse_version(version) {
        return Err(invalid("Muse version file contains an invalid version"));
    }
    contained_native_image(
        &canonical_prefix,
        Path::new(&format!("muse-bin-{version}.exe")),
    )
}

fn is_ascii_digits(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
}

/// Match Muse Code's launcher version grammar: `^[0-9]+\.[0-9]+\.[0-9]+-R[0-9]+(\.[0-9]+)?$`.
fn is_valid_muse_version(version: &str) -> bool {
    let Some((semver, release)) = version.split_once("-R") else {
        return false;
    };
    let mut nums = semver.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (nums.next(), nums.next(), nums.next(), nums.next())
    else {
        return false;
    };
    if !is_ascii_digits(major) || !is_ascii_digits(minor) || !is_ascii_digits(patch) {
        return false;
    }
    match release.split_once('.') {
        Some((rev, sub)) => is_ascii_digits(rev) && is_ascii_digits(sub),
        None => is_ascii_digits(release),
    }
}
