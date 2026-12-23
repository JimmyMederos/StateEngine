//! The file each Rust `mod name;` keeps its code in. A row in the import table
//! is all that is left when links are worked out again, so its spelling says
//! what the source does: `mod name`, with ` in folder` for the inline modules
//! around it and ` = file` for a `#[path = "file"]`.
use super::paths::{dir_of, module_dir, normalize};

const MAX_ATTRIBUTES: usize = 32;

/// A `mod` item: where its keyword stands, its name, and whether it is `pub`.
pub(super) struct Item<'t> {
    pub at: usize,
    pub name: &'t str,
    pub public: bool,
    /// Where its `{` stands, for a module written in place.
    pub open: Option<usize>,
}

/// The spelling of every `mod name;` among `items`, in order.
pub(super) fn spellings(text: &str, masked: &str, items: &[Item<'_>]) -> Vec<(String, bool)> {
    let bytes = masked.as_bytes();
    let mut out = Vec::new();
    // Folders of the inline modules around, with the depth each opened at.
    let mut around: Vec<(String, i32)> = Vec::new();
    let (mut read, mut depth) = (0, 0);
    for item in items {
        let until = item.open.unwrap_or(item.at);
        for byte in bytes.get(read..until).unwrap_or_default() {
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    while around.last().is_some_and(|(_, opened)| *opened >= depth) {
                        around.pop();
                    }
                }
                _ => {}
            }
        }
        read = until.max(read);
        let (paths, always) = paths_above(text, masked, item.at);
        if item.open.is_some() {
            let folder = match paths.first() {
                Some(path) if always => path.replace('\\', "/"),
                _ => bare(item.name).to_owned(),
            };
            around.push((folder, depth));
            continue;
        }
        let folders: Vec<&str> = around.iter().map(|(folder, _)| folder.as_str()).collect();
        let mut spelling = format!("mod {}", item.name);
        if !folders.is_empty() {
            spelling.push_str(" in ");
            spelling.push_str(&folders.join("/"));
        }
        out.extend(paths.iter().map(|path| {
            let path = path.replace('\\', "/");
            (format!("{spelling} = {path}"), item.public)
        }));
        if !always {
            out.push((spelling, item.public));
        }
    }
    out
}

/// What the `#[path = ".."]`s on the item at `at` say, and whether one of
/// them holds on every platform.
fn paths_above<'t>(text: &'t str, masked: &str, at: usize) -> (Vec<&'t str>, bool) {
    let (mut out, mut always) = (Vec::new(), false);
    let bytes = masked.as_bytes();
    // Past `pub` or `pub(in path)`, to the end of the last attribute.
    let mut end = masked.get(..at).map_or(0, |before| {
        before.rfind([';', '{', '}', ']']).map_or(0, |at| at + 1)
    });
    for _ in 0..MAX_ATTRIBUTES {
        let Some(open) = attribute(bytes, end) else {
            break;
        };
        let inside = masked.get(open..end).unwrap_or_default();
        if let Some(path) = path_value(text, inside, open) {
            let conditional = inside.trim_start_matches(['#', '[', ' ']);
            always |= !conditional.starts_with("cfg_attr");
            out.insert(0, path);
        }
        end = masked
            .get(..open)
            .map_or(0, |before| before.trim_end().len());
    }
    (out, always)
}

/// Where the attribute that ends at `end` starts.
fn attribute(bytes: &[u8], end: usize) -> Option<usize> {
    let mut depth = 0;
    for at in (0..end).rev() {
        match bytes.get(at)? {
            b']' => depth += 1,
            b'[' => {
                depth -= 1;
                if depth == 0 {
                    let start = at.checked_sub(1)?;
                    return (bytes.get(start) == Some(&b'#')).then_some(start);
                }
            }
            _ if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

/// The text of `path = ".."` in an attribute that starts at `start`.
fn path_value<'t>(text: &'t str, attribute: &str, start: usize) -> Option<&'t str> {
    let ident = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    for (at, _) in attribute.match_indices("path") {
        let before = attribute.get(..at)?;
        if before.as_bytes().last().is_some_and(ident) {
            continue;
        }
        let rest = attribute.get(at + 4..)?;
        let Some(value) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = value.trim_start();
        let open = start + attribute.len() - value.len();
        let length = value.strip_prefix('"')?.find('"')?;
        return text.get(open + 1..open + 1 + length);
    }
    None
}

/// `mod r#type;` is kept in `type.rs`.
fn bare(name: &str) -> &str {
    name.strip_prefix("r#").unwrap_or(name)
}

/// The name a `mod` spelling declares.
pub(crate) fn declared_name(spelling: &str) -> Option<&str> {
    spelling.strip_prefix("mod ")?.split(' ').next()
}

/// Where the file of a `mod` spelled as above may be, the likeliest first.
pub(super) fn places(from: &str, spelling: &str) -> Vec<String> {
    let Some(name) = declared_name(spelling) else {
        return Vec::new();
    };
    let rest = &spelling[4 + name.len()..];
    let (inside, file) = match rest.split_once(" = ") {
        Some((inside, file)) => (inside, Some(file)),
        None => (rest, None),
    };
    let folder = inside.strip_prefix(" in ");
    let beside = dir_of(from);
    let files = match file {
        Some(file) => vec![file.to_owned()],
        None => {
            let name = bare(name);
            vec![format!("{name}.rs"), format!("{name}/mod.rs")]
        }
    };
    let mut bases = vec![module_dir(from), beside.to_owned()];
    if file.is_some() && folder.is_none() {
        bases.remove(0);
    }
    let mut out = Vec::new();
    // Every other file keeps its modules in a folder of its own name. One
    // mounted by a `#[path]`, or a target a manifest names, keeps them beside
    // it, and nothing in the file says so.
    for base in bases {
        for file in &files {
            let place = match folder {
                Some(folder) => format!("{base}{folder}/{file}"),
                None => format!("{base}{file}"),
            };
            if let Some(place) = normalize(&place)
                && !out.contains(&place)
            {
                out.push(place);
            }
        }
    }
    out
}
