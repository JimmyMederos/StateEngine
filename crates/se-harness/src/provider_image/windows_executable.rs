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
    CopilotPlatform,
    ClinePlatform,
    DroidPlatform,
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

pub(crate) struct ResolvedImage {
    pub(crate) executable: PathBuf,
    pub(crate) package: Option<PathBuf>,
    setup_command: Option<PathBuf>,
    #[cfg(windows)]
    pub(crate) custody: Option<se_proc::NativeExecutableInvocation>,
}

impl ResolvedImage {
    fn direct(executable: PathBuf) -> Self {
        Self {
            executable,
            package: None,
            setup_command: None,
            #[cfg(windows)]
            custody: None,
        }
    }
}

pub(crate) fn resolve(path: &Path, provider: Option<Provider>) -> io::Result<Option<PathBuf>> {
    resolve_package(path, provider).map(|value| value.map(|(image, _)| image))
}

/// Command path to persist during setup: validates the active native image now,
/// while retaining a self-updating launcher path (such as Muse's `muse.cmd`) so
/// future provider self-updates resolve the new binary without manual edits.
pub(crate) fn resolve_for_setup(
    path: &Path,
    provider: Option<Provider>,
) -> io::Result<Option<PathBuf>> {
    resolve_image(path, provider)
        .map(|value| value.map(|found| found.setup_command.unwrap_or(found.executable)))
}

pub(crate) fn resolve_package(
    path: &Path,
    provider: Option<Provider>,
) -> io::Result<Option<(PathBuf, Option<PathBuf>)>> {
    #[cfg(windows)]
    let found = resolve_launch(path, provider)?;
    #[cfg(not(windows))]
    let found = resolve_image(path, provider)?;
    Ok(found.map(|found| (found.executable, found.package)))
}

#[cfg(windows)]
pub(crate) fn resolve_launch(
    path: &Path,
    provider: Option<Provider>,
) -> io::Result<Option<ResolvedImage>> {
    resolve_image(path, provider)
}

fn canonicalize_existing(path: &Path) -> io::Result<Option<PathBuf>> {
    match fs::canonicalize(path) {
        Ok(resolved) => Ok(Some(resolved)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn launcher_file(path: &Path, require_script_ext: bool) -> io::Result<Option<PathBuf>> {
    if let Some(ext) = path.extension() {
        if require_script_ext
            && !ext.eq_ignore_ascii_case("cmd")
            && !ext.eq_ignore_ascii_case("bat")
            && !ext.eq_ignore_ascii_case("ps1")
        {
            return Ok(None);
        }
        return Ok(file(path)?.then(|| path.to_path_buf()));
    }
    if file(path)? {
        return Ok(Some(path.to_path_buf()));
    }
    for extension in ["cmd", "bat", "ps1"] {
        let candidate = path.with_extension(extension);
        if file(&candidate)? {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn resolve_image(path: &Path, provider: Option<Provider>) -> io::Result<Option<ResolvedImage>> {
    if path.extension().is_none() {
        let candidate = path.with_extension("exe");
        if native_image(&candidate)? {
            return Ok(Some(ResolvedImage::direct(candidate)));
        }
    }
    if native_image(path)? {
        return Ok(Some(ResolvedImage::direct(path.to_path_buf())));
    }
    let Some(stem) = path.file_stem() else {
        return Ok(None);
    };
    if provider == Some(Provider::Acp) && stem.eq_ignore_ascii_case("muse") {
        return muse_launcher_image(path);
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
        Some(Provider::Acp) if stem.eq_ignore_ascii_case("copilot") => (
            "copilot",
            &["@github/copilot"],
            "Copilot",
            PackageImage::CopilotPlatform,
        ),
        Some(Provider::Acp) if stem.eq_ignore_ascii_case("cline") => {
            ("cline", &["cline"], "Cline", PackageImage::ClinePlatform)
        }
        Some(Provider::Acp) if stem.eq_ignore_ascii_case("droid") => (
            "droid",
            &["droid", "@factory/cli"],
            "Factory Droid",
            PackageImage::DroidPlatform,
        ),
        _ => return Ok(None),
    };
    let Some(launcher) = launcher_file(path, false)? else {
        return Ok(None);
    };
    let Some(prefix) = launcher.parent() else {
        return Ok(None);
    };
    resolve_packaged_image(prefix, command, packages, title, layout)
}

fn resolve_packaged_image(
    prefix: &Path,
    command: &str,
    packages: &[&str],
    title: &str,
    layout: PackageImage,
) -> io::Result<Option<ResolvedImage>> {
    let mut resolved: Option<ResolvedImage> = None;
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
            PackageImage::CopilotPlatform => copilot_image(&package, command, &metadata)?,
            PackageImage::ClinePlatform => cline_image(&package, command, &metadata)?,
            PackageImage::DroidPlatform => droid_image(&package, command, &metadata)?,
        };
        if let Some(executable) = image {
            if let Some(existing) = &resolved {
                if existing.executable != executable {
                    return Err(invalid(format!(
                        "{title} installation is ambiguous across multiple packages ({} and {})",
                        existing.executable.display(),
                        executable.display()
                    )));
                }
            } else {
                resolved = Some(ResolvedImage {
                    executable,
                    package: Some(package),
                    setup_command: None,
                    #[cfg(windows)]
                    custody: None,
                });
            }
        }
    }
    Ok(resolved)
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

fn platform_package_image(
    package: &Path,
    scope: &str,
    win_x64: &str,
    win_arm64: &str,
    relative: &Path,
) -> io::Result<Option<PathBuf>> {
    let platform = if cfg!(target_arch = "x86_64") {
        win_x64
    } else if cfg!(target_arch = "aarch64") {
        win_arm64
    } else {
        return Ok(None);
    };
    let hoisted = package.parent().map(|parent| {
        if parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(scope))
        {
            parent.to_path_buf()
        } else {
            parent.join(scope)
        }
    });
    for base in [Some(package.join(format!("node_modules/{scope}"))), hoisted]
        .into_iter()
        .flatten()
    {
        if let Some(image) = contained_native_image(&base.join(platform), relative)? {
            return Ok(Some(image));
        }
    }
    Ok(None)
}

fn copilot_image(
    package: &Path,
    command: &str,
    metadata: &serde_json::Value,
) -> io::Result<Option<PathBuf>> {
    if let Some(image) = declared_image(package, command, metadata)? {
        return Ok(Some(image));
    }
    platform_package_image(
        package,
        "@github",
        "copilot-win32-x64",
        "copilot-win32-arm64",
        Path::new("copilot.exe"),
    )
}

fn cline_image(
    package: &Path,
    command: &str,
    metadata: &serde_json::Value,
) -> io::Result<Option<PathBuf>> {
    if let Some(image) = declared_image(package, command, metadata)? {
        return Ok(Some(image));
    }
    platform_package_image(
        package,
        "@cline",
        "cli-windows-x64",
        "cli-windows-arm64",
        Path::new("bin/cline.exe"),
    )
}

fn droid_image(
    package: &Path,
    command: &str,
    metadata: &serde_json::Value,
) -> io::Result<Option<PathBuf>> {
    if let Some(image) = declared_image(package, command, metadata)? {
        return Ok(Some(image));
    }
    platform_package_image(
        package,
        "@factory",
        "cli-win32-x64",
        "cli-win32-arm64",
        Path::new("bin/droid.exe"),
    )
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
    let Some(canonical_root) = canonicalize_existing(root)? else {
        return Ok(None);
    };
    let Some(image) = canonicalize_existing(&canonical_root.join(relative))? else {
        return Ok(None);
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
    if let Some(image) = platform_package_image(
        package,
        "@xai-official",
        "grok-win32-x64",
        "grok-win32-arm64",
        Path::new("bin/grok.exe"),
    )? {
        return Ok(Some(image));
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

fn muse_launcher_image(path: &Path) -> io::Result<Option<ResolvedImage>> {
    let Some(launcher) = launcher_file(path, true)? else {
        return Ok(None);
    };
    let setup_command = match se_proc::canonicalize_path(&launcher) {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(prefix) = setup_command.parent() else {
        return Ok(None);
    };
    let Some((executable, _custody)) = muse_image(prefix)? else {
        return Ok(None);
    };
    Ok(Some(ResolvedImage {
        executable,
        package: None,
        setup_command: Some(setup_command),
        #[cfg(windows)]
        custody: _custody,
    }))
}

#[cfg(windows)]
type MuseImage = (PathBuf, Option<se_proc::NativeExecutableInvocation>);
#[cfg(not(windows))]
type MuseImage = (PathBuf, ());

fn muse_image(canonical_prefix: &Path) -> io::Result<Option<MuseImage>> {
    let root = match se_proc::NativeSourceRoot::open(canonical_prefix) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let version_path = canonical_prefix.join(".muse-version");
    let bad_version = |detail: &str| {
        invalid(format!(
            "{} {detail}; run `muse` once or reinstall Muse Code",
            version_path.display()
        ))
    };
    let Some(read_result) =
        se_proc::file_access::read_retained_in_root(&root, ".muse-version", |file| {
            if file.opened_revision().size > 128 {
                return Ok(Err("exceeds the 128-byte Muse version limit"));
            }
            let mut bytes = Vec::new();
            file.take(129).read_to_end(&mut bytes)?;
            if bytes.len() > 128 {
                return Ok(Err("exceeds the 128-byte Muse version limit"));
            }
            Ok(Ok(bytes))
        })
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "{} could not be read ({error}); run `muse` once or reinstall Muse Code",
                    version_path.display()
                ),
            )
        })?
    else {
        return Ok(None);
    };
    let bytes = read_result.map_err(bad_version)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad_version("is not valid UTF-8"))?;
    let version = text.strip_prefix('\u{feff}').unwrap_or(text).trim();
    if !is_valid_muse_version(version) {
        return Err(bad_version("contains an invalid Muse version"));
    }
    let binary_name = format!("muse-bin-{version}.exe");
    let image = canonical_prefix.join(&binary_name);
    se_proc::file_access::read_retained_in_root(&root, &binary_name, |file| {
        let mut header = [0; 2];
        let native = match file.read_exact(&mut header) {
            Ok(()) => header == *b"MZ",
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => false,
            Err(error) => return Err(error),
        };
        if !native {
            return Err(invalid(format!(
                "{} has no native Windows image header",
                image.display()
            )));
        }
        #[cfg(windows)]
        {
            se_proc::file_access::require_executable_access(&image)?;
            let canonical = se_proc::canonicalize_path(&image)?;
            let pin = se_proc::NativeExecutablePin::open(&canonical)
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("Muse executable disappeared during validation"))?;
            if !pin.revision()?.same_object(&file.opened_revision()) {
                return Err(io::Error::other(
                    "Muse executable identity changed during validation",
                ));
            }
            let custody = pin.prepare().map_err(io::Error::other)?;
            Ok((canonical, Some(custody)))
        }
        #[cfg(not(windows))]
        Ok((image.clone(), ()))
    })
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
