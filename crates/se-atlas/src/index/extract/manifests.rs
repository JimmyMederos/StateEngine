//! Workspace manifest parsers (`go.mod` and `Cargo.toml`) for import resolution.
//!
//! Parsing stays bounded, dependency-free, and panic-free: only the `module`
//! directive from `go.mod` and `[package]` / `[lib]` names & library path from
//! `Cargo.toml` are read.

const MAX_MANIFEST_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CargoCrate {
    /// Rust identifier used in `use <ident>::...` (`-` normalized to `_`).
    pub ident: String,
    /// Root-relative directory containing the crate's library root (with trailing `/`, or empty).
    pub src_dir: String,
    /// Root-relative path of the crate's library root file (e.g. `crates/se-core/src/lib.rs`).
    pub lib_path: String,
}

pub(crate) fn is_manifest(path: &str) -> bool {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    matches!(leaf, "go.mod" | "Cargo.toml")
}

/// Extract the Go module import path declared by `go.mod`.
pub(crate) fn parse_go_mod(bytes: &[u8]) -> Option<String> {
    let body = &bytes[..bytes.len().min(MAX_MANIFEST_BYTES)];
    let text = String::from_utf8_lossy(body);
    for line in text.lines() {
        let trimmed = strip_go_comment(line).trim();
        let Some(rest) = trimmed.strip_prefix("module") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let raw = rest.trim();
        let unquoted = strip_matching_quotes(raw, '"')
            .or_else(|| strip_matching_quotes(raw, '`'))
            .unwrap_or(raw);
        let module = unquoted.trim_end_matches('/');
        if !module.is_empty() {
            return Some(module.to_owned());
        }
    }
    None
}

/// Extract a Rust crate's import identifier and library root from `Cargo.toml`.
pub(crate) fn parse_cargo_toml(manifest_path: &str, bytes: &[u8]) -> Option<CargoCrate> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Package,
        Lib,
    }

    let body = &bytes[..bytes.len().min(MAX_MANIFEST_BYTES)];
    let text = String::from_utf8_lossy(body);
    let mut section = Section::Other;
    let mut package_name: Option<String> = None;
    let mut lib_name: Option<String> = None;
    let mut lib_rel: Option<String> = None;

    for line in text.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = if trimmed.starts_with("[[") {
                Section::Other
            } else {
                match trimmed[1..trimmed.len() - 1].trim() {
                    "package" => Section::Package,
                    "lib" => Section::Lib,
                    _ => Section::Other,
                }
            };
            continue;
        }
        if section == Section::Other {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        let Some(parsed) = parse_toml_string(value.trim()) else {
            continue;
        };
        match (section, key.trim()) {
            (Section::Package, "name") => package_name = Some(parsed),
            (Section::Lib, "name") => lib_name = Some(parsed),
            (Section::Lib, "path") => lib_rel = Some(parsed),
            _ => {}
        }
    }

    let raw_name = lib_name.or(package_name)?;
    if raw_name.is_empty() {
        return None;
    }
    let ident = raw_name.replace('-', "_");
    let dir = dir_of(manifest_path);
    let rel = lib_rel
        .as_deref()
        .unwrap_or("src/lib.rs")
        .replace('\\', "/");
    let lib_path = normalize(&format!("{dir}{rel}"))?;
    let src_dir = dir_of(&lib_path).to_owned();
    Some(CargoCrate {
        ident,
        src_dir,
        lib_path,
    })
}

/// Canonical BLAKE3 digest of all parsed Cargo and Go manifest mappings.
pub(crate) fn digest(
    manifest_crates: &std::collections::HashMap<String, CargoCrate>,
    go_modules: &std::collections::HashMap<String, (String, String)>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let mut crates: Vec<(&str, &CargoCrate)> = manifest_crates
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    crates.sort_unstable_by_key(|(k, _)| *k);
    for (path, entry) in crates {
        hasher.update(b"cargo\0");
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.ident.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.src_dir.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.lib_path.as_bytes());
        hasher.update(b"\0");
    }
    let mut mods: Vec<(&str, &str, &str)> = go_modules
        .iter()
        .map(|(k, (m, d))| (k.as_str(), m.as_str(), d.as_str()))
        .collect();
    mods.sort_unstable();
    for (path, module, dir) in mods {
        hasher.update(b"gomod\0");
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(module.as_bytes());
        hasher.update(b"\0");
        hasher.update(dir.as_bytes());
        hasher.update(b"\0");
    }
    *hasher.finalize().as_bytes()
}

fn strip_go_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' && q == b'"' {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            }
            None => {
                if matches!(b, b'"' | b'`') {
                    quote = Some(b);
                } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                    return &line[..i];
                }
            }
        }
        i += 1;
    }
    line
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' && q == b'"' {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            }
            None => {
                if matches!(b, b'"' | b'\'') {
                    quote = Some(b);
                } else if b == b'#' {
                    return &line[..i];
                }
            }
        }
        i += 1;
    }
    line
}

fn strip_matching_quotes(text: &str, quote: char) -> Option<&str> {
    text.strip_prefix(quote)?.strip_suffix(quote)
}

fn parse_toml_string(value: &str) -> Option<String> {
    if let Some(inner) = strip_matching_quotes(value, '\'') {
        return (!inner.contains('\'')).then(|| inner.to_owned());
    }
    let inner = strip_matching_quotes(value, '"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '/' => out.push('/'),
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn dir_of(path: &str) -> &str {
    path.rfind('/').map_or("", |at| &path[..=at])
}

fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}
