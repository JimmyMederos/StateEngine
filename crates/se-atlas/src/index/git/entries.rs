//! Git's own list of tracked files: a bounded reader for `.git/index`.
//!
//! Versions 2, 3 and 4 are read, with SHA-1 or SHA-256 object ids. Only names
//! and modes are kept, packed into one buffer, because the walk asks just two
//! questions: is this file tracked, and is anything below this folder tracked.
//! A shape this reader does not know is an error that says so, never a short
//! list.
use std::ops::Range;

const HEADER: usize = 12;
/// Bytes of an entry before its object id, and where its mode sits in them.
const STAT_BYTES: usize = 40;
const MODE_AT: usize = 24;
const FLAG_EXTENDED: u16 = 1 << 14;
const FLAG_STAGE: u16 = 0b11 << 12;
const FLAG_SKIP_WORKTREE: u16 = 1 << 14;
/// SHA-1 and SHA-256 object id lengths.
const OID_BYTES: [usize; 2] = [20, 32];

/// What a tracked name stands for in the working tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackedKind {
    File,
    Link,
    /// Another repository, whose files its own index lists.
    Submodule,
    /// Sparse checkout keeps this name out of the working tree.
    Sparse,
}

/// The names one index tracks, in Git's byte order.
#[derive(Debug, Default)]
pub struct Tracked {
    names: Vec<u8>,
    entries: Vec<(u32, TrackedKind)>,
}

/// Why an index could not be read as a list of names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// Part of the list lives in another file (`core.splitIndex`).
    Split,
    /// A version or a required extension this reader does not know.
    Unsupported,
    Damaged,
}

impl Unread {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Split => "Git's index is split across files (core.splitIndex)",
            Self::Unsupported => "Git's index uses a format Atlas does not read",
            Self::Damaged => "Git's index could not be read",
        }
    }
}

impl Tracked {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn range(&self, at: usize) -> Range<usize> {
        let end = self.entries.get(at).map_or(0, |(end, _)| *end as usize);
        let start = at
            .checked_sub(1)
            .and_then(|before| self.entries.get(before))
            .map_or(0, |(end, _)| *end as usize);
        start..end
    }

    fn name(&self, at: usize) -> &[u8] {
        self.names.get(self.range(at)).unwrap_or_default()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], TrackedKind)> {
        (0..self.entries.len()).map(|at| (self.name(at), self.entries[at].1))
    }

    /// The first position whose name is not below `name`.
    fn lower_bound(&self, name: &[u8]) -> usize {
        let (mut low, mut high) = (0, self.entries.len());
        while low < high {
            let middle = low + (high - low) / 2;
            if self.name(middle) < name {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    pub fn kind(&self, path: &str) -> Option<TrackedKind> {
        let at = self.lower_bound(path.as_bytes());
        (at < self.entries.len() && self.name(at) == path.as_bytes()).then(|| self.entries[at].1)
    }

    /// Whether anything below the folder `path` is tracked.
    pub fn holds_below(&self, path: &str) -> bool {
        let folder = [path.as_bytes(), b"/"].concat();
        let at = self.lower_bound(&folder);
        at < self.entries.len() && self.name(at).starts_with(&folder)
    }

    /// The names that start with `prefix`, without it.
    pub fn below(self, prefix: &str) -> Result<Self, Unread> {
        if prefix.is_empty() {
            return Ok(self);
        }
        let mut out = Self::default();
        for (name, kind) in self.iter().skip(self.lower_bound(prefix.as_bytes())) {
            let Some(name) = name.strip_prefix(prefix.as_bytes()) else {
                break;
            };
            out.push(name, kind)?;
        }
        Ok(out)
    }

    fn push(&mut self, name: &[u8], kind: TrackedKind) -> Result<(), Unread> {
        self.names.extend_from_slice(name);
        let end = u32::try_from(self.names.len()).map_err(|_| Unread::Unsupported)?;
        self.entries.push((end, kind));
        Ok(())
    }
}

/// Read a whole index file. The object id length is not stored in it, so
/// the one under which every entry and extension lines up is used.
pub fn parse(bytes: &[u8]) -> Result<Tracked, Unread> {
    let mut failure = Unread::Damaged;
    for oid in OID_BYTES {
        match parse_with(bytes, oid) {
            Ok(tracked) => return Ok(tracked),
            Err(Unread::Damaged) => {}
            Err(known) => failure = known,
        }
    }
    Err(failure)
}

fn parse_with(bytes: &[u8], oid: usize) -> Result<Tracked, Unread> {
    if bytes.get(..4) != Some(b"DIRC") {
        return Err(Unread::Damaged);
    }
    let version = be32(bytes, 4)?;
    if !(2..=4).contains(&version) {
        return Err(Unread::Unsupported);
    }
    let count = be32(bytes, 8)? as usize;
    // Every entry takes more bytes than this, so a false count reserves little.
    let mut tracked = Tracked {
        names: Vec::new(),
        entries: Vec::with_capacity(count.min(bytes.len() / STAT_BYTES)),
    };
    let mut at = HEADER;
    let mut name: Vec<u8> = Vec::new();
    let mut nameless = false;
    for _ in 0..count {
        let entry = Entry::read(bytes, at, oid, version, &mut name)?;
        at = entry.end;
        if name.is_empty() {
            // It stands in for one listed in the other half of a split index.
            nameless = true;
            continue;
        }
        let repeated = tracked
            .len()
            .checked_sub(1)
            .map(|last| tracked.name(last).cmp(name.as_slice()));
        match repeated {
            // A conflicted name appears once per side.
            Some(std::cmp::Ordering::Equal) if entry.staged => {}
            Some(std::cmp::Ordering::Less) | None => tracked.push(&name, entry.kind)?,
            Some(_) => return Err(Unread::Damaged),
        }
    }
    extensions(bytes, at, oid)?;
    if nameless {
        return Err(Unread::Damaged);
    }
    Ok(tracked)
}

struct Entry {
    kind: TrackedKind,
    staged: bool,
    end: usize,
}

impl Entry {
    /// Read the entry at `start`, leaving its name in `name`, which holds the
    /// previous entry's name on the way in (version 4 stores only the change).
    fn read(
        bytes: &[u8],
        start: usize,
        oid: usize,
        version: u32,
        name: &mut Vec<u8>,
    ) -> Result<Self, Unread> {
        let mode = be32(bytes, start + MODE_AT)?;
        let mut at = start + STAT_BYTES + oid;
        let flags = be16(bytes, at)?;
        at += 2;
        let mut sparse = false;
        if flags & FLAG_EXTENDED != 0 {
            if version < 3 {
                return Err(Unread::Damaged);
            }
            sparse = be16(bytes, at)? & FLAG_SKIP_WORKTREE != 0;
            at += 2;
        }
        if version == 4 {
            let dropped = offset(bytes, &mut at)?;
            let kept = name.len().checked_sub(dropped).ok_or(Unread::Damaged)?;
            name.truncate(kept);
        } else {
            name.clear();
        }
        let rest = bytes.get(at..).ok_or(Unread::Damaged)?;
        let length = rest.iter().position(|b| *b == 0).ok_or(Unread::Damaged)?;
        name.extend_from_slice(&rest[..length]);
        at += length;
        let end = if version == 4 {
            at + 1
        } else {
            // One to eight NULs round the entry up to a multiple of eight.
            start + (at - start + 8) / 8 * 8
        };
        let padding = bytes.get(at..end).ok_or(Unread::Damaged)?;
        let long = flags & 0xfff == 0xfff;
        let stated = usize::from(flags & 0xfff);
        if padding.iter().any(|b| *b != 0) || (!long && stated != name.len()) {
            return Err(Unread::Damaged);
        }
        let kind = match mode >> 12 {
            _ if sparse => TrackedKind::Sparse,
            0o10 => TrackedKind::File,
            0o12 => TrackedKind::Link,
            0o16 => TrackedKind::Submodule,
            // A sparse index stands one folder in for all its files.
            0o04 => TrackedKind::Sparse,
            _ => return Err(Unread::Damaged),
        };
        Ok(Self {
            kind,
            staged: flags & FLAG_STAGE != 0,
            end,
        })
    }
}

/// Check that extensions fill the rest of the file up to its checksum. Git
/// marks an extension a reader must understand with a lowercase first letter.
fn extensions(bytes: &[u8], mut at: usize, oid: usize) -> Result<(), Unread> {
    let checksum = bytes.len().checked_sub(oid).ok_or(Unread::Damaged)?;
    while at < checksum {
        let signature = bytes.get(at..at + 4).ok_or(Unread::Damaged)?;
        let size = be32(bytes, at + 4)? as usize;
        let body = bytes
            .get(at + 8..checksum)
            .and_then(|rest| rest.get(..size));
        let body = body.ok_or(Unread::Damaged)?;
        match signature {
            // An all-zero base means nothing is stored elsewhere.
            b"link" if body.iter().take(oid).any(|b| *b != 0) => return Err(Unread::Split),
            b"link" | b"sdir" => {}
            [first, ..] if first.is_ascii_uppercase() => {}
            [first, ..] if first.is_ascii_lowercase() => return Err(Unread::Unsupported),
            _ => return Err(Unread::Damaged),
        }
        at += 8 + size;
    }
    if at == checksum {
        Ok(())
    } else {
        Err(Unread::Damaged)
    }
}

/// Git's variable-length offset: seven bits per byte, high bits first, one
/// added at each continuation so every value has a single spelling.
fn offset(bytes: &[u8], at: &mut usize) -> Result<usize, Unread> {
    let mut value = 0usize;
    for index in 0.. {
        let byte = *bytes.get(*at).ok_or(Unread::Damaged)?;
        *at += 1;
        let base = if index == 0 { 0 } else { value + 1 };
        value = base
            .checked_mul(128)
            .and_then(|high| high.checked_add(usize::from(byte & 0x7f)))
            .ok_or(Unread::Damaged)?;
        if byte & 0x80 == 0 {
            break;
        }
    }
    Ok(value)
}

fn be32(bytes: &[u8], at: usize) -> Result<u32, Unread> {
    bytes
        .get(at..at + 4)
        .and_then(|raw| raw.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(Unread::Damaged)
}

fn be16(bytes: &[u8], at: usize) -> Result<u16, Unread> {
    bytes
        .get(at..at + 2)
        .and_then(|raw| raw.try_into().ok())
        .map(u16::from_be_bytes)
        .ok_or(Unread::Damaged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, mode: u32, extended: Option<u16>, oid: usize) -> Vec<u8> {
        let mut out = vec![0u8; STAT_BYTES + oid];
        out[MODE_AT..MODE_AT + 4].copy_from_slice(&mode.to_be_bytes());
        let flags = name.len() as u16 | extended.map_or(0, |_| FLAG_EXTENDED);
        out.extend(flags.to_be_bytes());
        out.extend(extended.into_iter().flat_map(u16::to_be_bytes));
        out.extend(name.as_bytes());
        out.resize((out.len() + 8) / 8 * 8, 0);
        out
    }

    fn index(version: u32, entries: &[Vec<u8>], extensions: &[u8], oid: usize) -> Vec<u8> {
        let mut out = b"DIRC".to_vec();
        out.extend(version.to_be_bytes());
        out.extend((entries.len() as u32).to_be_bytes());
        out.extend(entries.concat());
        out.extend(extensions);
        out.resize(out.len() + oid, 7);
        out
    }

    #[test]
    fn both_object_formats_give_names_kinds_and_folders() {
        for oid in OID_BYTES {
            let bytes = index(
                3,
                &[
                    entry("build/keep.rs", 0o100_644, None, oid),
                    entry("lib", 0o160_000, None, oid),
                    entry("link", 0o120_000, None, oid),
                    entry("sparse/a.rs", 0o100_644, Some(FLAG_SKIP_WORKTREE), oid),
                ],
                b"TREE\0\0\0\x02ab",
                oid,
            );
            let tracked = parse(&bytes).unwrap_or_default();
            assert_eq!(tracked.len(), 4, "object ids of {oid} bytes");
            assert_eq!(tracked.kind("build/keep.rs"), Some(TrackedKind::File));
            assert_eq!(tracked.kind("lib"), Some(TrackedKind::Submodule));
            assert_eq!(tracked.kind("link"), Some(TrackedKind::Link));
            assert_eq!(tracked.kind("sparse/a.rs"), Some(TrackedKind::Sparse));
            assert_eq!(tracked.kind("build"), None);
            assert!(tracked.holds_below("build") && !tracked.holds_below("buil"));
            assert!(!tracked.holds_below("lib") && !tracked.holds_below("zzz"));
        }
    }

    #[test]
    fn a_list_kept_elsewhere_or_cut_short_is_never_a_short_list() {
        let one = [entry("a.rs", 0o100_644, None, 20)];
        let split = [b"link\0\0\0\x14".as_slice(), &[9; 20]].concat();
        assert_eq!(
            parse(&index(2, &one, &split, 20)).err(),
            Some(Unread::Split)
        );
        let unknown = index(2, &one, b"zzzz\0\0\0\0", 20);
        assert_eq!(parse(&unknown).err(), Some(Unread::Unsupported));
        let whole = index(2, &one, &[], 20);
        for cut in 0..whole.len() {
            assert!(parse(&whole[..cut]).is_err(), "cut at {cut}");
        }
        assert_eq!(parse(&whole).map(|t| t.len()), Ok(1));
    }
}
