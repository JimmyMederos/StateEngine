//! Deterministic fuzz-style invariants for `trusted_path::resolve`, the open
//! seam that admits trusted symlinked ancestors before SQLite's no-follow
//! open. Seeded paths walk a tree of relative, absolute, chained, looping,
//! dangling and file links with `.`, `..`, doubled separators, NULs, BiDi,
//! Windows-shaped and over-long names. A relative path comes back unchanged.
//! On Unix an absolute path resolves to a dot-free path whose ancestors are
//! real directories, resolving again changes nothing, and the result names
//! the same file the kernel finds for the input; a refusal matches a path the
//! kernel cannot walk either. Elsewhere the documented contract is identity.
use se_native_path::trusted_path::resolve;
use std::path::Path;

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// SplitMix64: a fixed seed replays the exact same paths on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Tree entries and links a generated path walks through, with dot segments.
const TREE: &[&str] = &[
    "a",
    "b",
    "c",
    "file.txt",
    "db.sqlite",
    "missing",
    "la",
    "lb",
    "abs",
    "up",
    "chain1",
    "loop1",
    "dangle",
    "flink",
    "back",
    ".",
    "..",
];

/// Names hostile to path parsers on some platform.
const HOSTILE: &[&str] = &[
    "x\u{0}y",
    "\u{202e}evil",
    "\u{430}",
    "C:foo",
    "\\\\?\\C:\\x",
    "\\\\.\\pipe\\x",
    "\\\\server\\share",
    "back\\slash",
];

fn components(rng: &mut Rng) -> String {
    let mut out = String::new();
    for index in 0..rng.below(6) {
        if index > 0 {
            out.push_str(rng.pick(&["/", "//", "/./"]));
        }
        match rng.below(40) {
            0 => out.push_str(&"n".repeat(255)),
            1..=4 => out.push_str(rng.pick(HOSTILE)),
            _ => out.push_str(rng.pick(TREE)),
        }
    }
    out
}

/// Relative paths, including Windows-shaped ones, are the caller's to keep.
#[test]
fn relative_paths_come_back_unchanged() -> Check {
    let mut rng = Rng(0x5EED_9A70_0000_0001);
    for case in 0..3000 {
        let raw = match rng.below(4) {
            0 => format!(
                "{}{}",
                rng.pick(&["C:", "\\\\?\\", "\\\\.\\", "..\\", ".\\"]),
                components(&mut rng)
            ),
            _ => components(&mut rng),
        };
        let path = Path::new(&raw);
        if path.is_absolute() {
            continue;
        }
        let resolved = resolve(path)?;
        if resolved != path {
            return Err(format!("case {case}: {raw:?} became {}", resolved.display()).into());
        }
    }
    Ok(())
}

/// Off Unix the walk rule does not apply: every path is returned as given.
#[cfg(not(unix))]
#[test]
fn every_path_comes_back_unchanged_off_unix() -> Check {
    let mut rng = Rng(0x5EED_9A70_0000_0002);
    let roots = [
        "C:\\",
        "\\\\?\\C:\\",
        "\\\\?\\UNC\\server\\share\\",
        "\\\\.\\",
        "\\\\server\\share\\",
        "\\",
    ];
    for case in 0..3000 {
        let raw = format!("{}{}", rng.pick(&roots), components(&mut rng));
        let resolved = resolve(Path::new(&raw))?;
        if resolved != Path::new(&raw) {
            return Err(format!("case {case}: {raw:?} became {}", resolved.display()).into());
        }
    }
    Ok(())
}

#[cfg(unix)]
mod unix {
    use super::{Check, Path, Rng, components, resolve};
    use std::{
        os::unix::fs::MetadataExt,
        path::{Component, PathBuf},
    };

    /// A tree of directories and the current user's own links, removed on drop.
    pub struct Tree(pub PathBuf);

    impl Drop for Tree {
        fn drop(&mut self) {
            if let Err(error) = std::fs::remove_dir_all(&self.0) {
                eprintln!("left {}: {error}", self.0.display());
            }
        }
    }

    impl Tree {
        pub fn new() -> Check<Self> {
            let root = std::env::temp_dir().join(format!(
                "se-trusted-path-fuzz-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
            ));
            std::fs::create_dir(&root)?;
            let tree = Self(root.clone());
            std::fs::create_dir_all(root.join("a/b/c"))?;
            std::fs::write(root.join("a/file.txt"), b"")?;
            std::fs::write(root.join("a/b/c/db.sqlite"), b"")?;
            let absolute = root.join("a/b");
            for (link, target) in [
                ("la", Path::new("a")),
                ("a/lb", Path::new("b")),
                ("abs", absolute.as_path()),
                ("up", Path::new("a/b/..")),
                ("chain1", Path::new("chain2")),
                ("chain2", Path::new("chain3")),
                ("chain3", Path::new("a")),
                ("loop1", Path::new("loop2")),
                ("loop2", Path::new("loop1")),
                ("dangle", Path::new("missing")),
                ("a/flink", Path::new("file.txt")),
                ("a/b/back", Path::new("../..")),
            ] {
                std::os::unix::fs::symlink(target, root.join(link))?;
            }
            Ok(tree)
        }
    }

    /// The file a no-follow lookup of `path` names, or that it names none.
    fn identity(path: &Path) -> Option<(u64, u64)> {
        std::fs::symlink_metadata(path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()))
    }

    /// The resolved path's contract, given the input the kernel would walk.
    fn check_resolved(input: &Path, out: &Path, names_a_directory: bool) -> Result<(), String> {
        if !out.is_absolute()
            || out
                .components()
                .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
        {
            return Err(format!("not an absolute dot-free path: {}", out.display()));
        }
        for ancestor in out.ancestors().skip(1) {
            let real_dir = std::fs::symlink_metadata(ancestor)
                .is_ok_and(|meta| meta.is_dir() && !meta.file_type().is_symlink());
            if !real_dir {
                return Err(format!(
                    "ancestor {} is not a real directory",
                    ancestor.display()
                ));
            }
        }
        match resolve(out) {
            Ok(again) if again == out => {}
            other => return Err(format!("resolving again gave {other:?}")),
        }
        // `Path` strips trailing `/` and `/.`, so the resolver normalizes the
        // final component without following a final symlink or enforcing
        // ENOTDIR on a regular file. Check each case independently instead of
        // skipping all trailing-slash inputs:
        // - Without trailing `/` or `/.`, `out` must match the kernel's no-follow lookup.
        // - With trailing `/` or `/.`, if `out` is a real directory, `identity(input)`
        //   must still match `identity(out)`; if `out` is missing or a regular file,
        //   the kernel lookup of `input` must not resolve to a real entry (`None`);
        //   only when `out` itself is a symlink does the kernel follow it on `input`.
        if !names_a_directory {
            if identity(input) != identity(out) {
                return Err(format!(
                    "names {:?}, the kernel finds {:?}",
                    identity(out),
                    identity(input)
                ));
            }
        } else {
            match std::fs::symlink_metadata(out) {
                Ok(meta) if meta.file_type().is_symlink() => {}
                Ok(meta) if meta.is_dir() => {
                    if identity(input) != identity(out) {
                        return Err(format!(
                            "dir {:?} resolved to {:?} with mismatched identity",
                            input, out
                        ));
                    }
                }
                Ok(_) | Err(_) => {
                    if identity(input).is_some() {
                        return Err(format!(
                            "non-dir/missing {} unexpectedly resolved as directory via {}",
                            out.display(),
                            input.display()
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn absolute_paths_resolve_to_the_file_the_kernel_finds() -> Check {
        let tree = Tree::new()?;
        let base = tree.0.display().to_string();
        let mut rng = Rng(0x5EED_9A70_0000_0003);
        let (mut resolved, mut changed, mut refused) = (0, 0, 0);
        for case in 0..2500 {
            let mut raw = format!("{base}/{}", components(&mut rng));
            if rng.below(8) == 0 {
                raw.push('/');
            }
            let names_a_directory = raw.ends_with('/') || raw.ends_with("/.");
            let input = Path::new(&raw);
            match resolve(input) {
                Ok(out) => {
                    check_resolved(input, &out, names_a_directory)
                        .map_err(|why| format!("case {case}: {raw:?}: {why}"))?;
                    resolved += 1;
                    changed += usize::from(out != input);
                }
                Err(_) if identity(input).is_none() => refused += 1,
                Err(error) => {
                    return Err(format!(
                        "case {case}: {raw:?} refused ({error}) yet the kernel walks it"
                    )
                    .into());
                }
            }
        }
        assert!(
            resolved > 800 && changed > 100 && refused > 300,
            "{resolved} resolved ({changed} changed), {refused} refused"
        );
        Ok(())
    }
}
