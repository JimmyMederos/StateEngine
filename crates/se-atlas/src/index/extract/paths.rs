//! Root-relative path arithmetic shared by everything that turns an import
//! into the file it means.

/// Directory part of a path, with a trailing slash, or empty at the root.
pub(super) fn dir_of(path: &str) -> &str {
    path.rfind('/').map_or("", |at| &path[..=at])
}

/// Its folder, its name up to the last dot, and its ending.
pub(super) fn split_path(path: &str) -> (&str, &str, &str) {
    let (dir, name) = path.split_at(dir_of(path).len());
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    (dir, stem, ext)
}

pub(super) fn parent_dir(dir: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    trimmed
        .rfind('/')
        .map_or(String::new(), |at| trimmed[..=at].to_owned())
}

/// The directory holding a Rust file's child modules.
pub(super) fn module_dir(from: &str) -> String {
    let dir = dir_of(from);
    let name = &from[dir.len()..];
    let stem = name.strip_suffix(".rs").unwrap_or(name);
    if matches!(stem, "lib" | "main" | "mod") || holds_targets(dir) {
        dir.to_owned()
    } else {
        format!("{dir}{stem}/")
    }
}

/// Whether every Rust file right in `dir` is the root of a crate of its own:
/// a test, benchmark, example or program.
fn holds_targets(dir: &str) -> bool {
    let (above, folder) = split_folder(dir);
    match folder {
        "bin" => split_folder(above).1 == "src",
        folder => TARGETS.contains(&folder) && !format!("/{above}").contains("/src/"),
    }
}

const TARGETS: [&str; 3] = ["tests", "benches", "examples"];

/// The last folder of `dir` and what stands before it.
fn split_folder(dir: &str) -> (&str, &str) {
    let above = dir_of(dir.trim_end_matches('/'));
    (above, dir[above.len()..].trim_end_matches('/'))
}

pub(super) fn crate_root(from: &str) -> Option<String> {
    if from.starts_with("src/") {
        return Some("src/".to_owned());
    }
    if let Some(at) = from.rfind("/src/") {
        return Some(from[..at + 5].to_owned());
    }
    // The files beside a test, benchmark or example belong to it.
    let mut dir = dir_of(from);
    while !dir.is_empty() {
        let (above, folder) = split_folder(dir);
        if TARGETS.contains(&folder) {
            return Some(dir.to_owned());
        }
        dir = above;
    }
    None
}

/// Resolve `.` and `..` segments; `None` when the path leaves the root.
pub(super) fn normalize(path: &str) -> Option<String> {
    joined("", path).filter(|path| !path.is_empty())
}

/// `path` as written in `folder`, from the root; one that starts with a slash
/// is already. `None` when it leaves the repository; the root itself is "".
pub(super) fn joined(folder: &str, path: &str) -> Option<String> {
    let folder = if path.starts_with('/') { "" } else { folder };
    let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}
