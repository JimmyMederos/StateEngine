//! Root-relative path arithmetic shared by everything that turns an import
//! into the file it means.

/// Directory part of a path, with a trailing slash, or empty at the root.
pub(super) fn dir_of(path: &str) -> &str {
    path.rfind('/').map_or("", |at| &path[..=at])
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
    if matches!(stem, "lib" | "main" | "mod") {
        dir.to_owned()
    } else {
        format!("{dir}{stem}/")
    }
}

pub(super) fn crate_root(from: &str) -> Option<String> {
    if from.starts_with("src/") {
        return Some("src/".to_owned());
    }
    from.rfind("/src/").map(|at| from[..at + 5].to_owned())
}

/// Resolve `.` and `..` segments; `None` when the path leaves the root.
pub(super) fn normalize(path: &str) -> Option<String> {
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
