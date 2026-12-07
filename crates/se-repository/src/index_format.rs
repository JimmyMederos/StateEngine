//! Read-only parser for Git's binary `.git/index` (v2/v3/v4) and `TREE` cache.
//!
//! Unsupported fast-scan features fall back to libgit2. Validate and bound
//! v4 path expansion first, including for entries the fast scan cannot use.
use std::ops::Range;

pub(super) const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;

const INVALID_V4: &str = "Git index v4 has an invalid layout or checksum";
const V4_PATH_LIMIT: &str = "expanded Git index v4 paths exceed the supported memory bound";

#[derive(Clone, Copy)]
pub(super) struct Timestamp {
    pub(super) sec: u32,
    pub(super) nsec: u32,
}

pub(super) struct IndexEntry {
    pub(super) ctime: Timestamp,
    pub(super) mtime: Timestamp,
    #[cfg(unix)]
    pub(super) dev: u32,
    #[cfg(unix)]
    pub(super) ino: u32,
    #[cfg(unix)]
    pub(super) uid: u32,
    #[cfg(unix)]
    pub(super) gid: u32,
    #[cfg(unix)]
    pub(super) mode: u32,
    pub(super) file_size: u32,
    path_range: Range<usize>,
}

pub(super) struct ParsedIndex {
    pub(super) entries: Vec<IndexEntry>,
    v4_arena: Option<Vec<u8>>,
    pub(super) root_tree_oid: Option<[u8; 20]>,
}

impl ParsedIndex {
    pub(super) fn path<'a>(&'a self, raw: &'a [u8], entry: &IndexEntry) -> Option<&'a str> {
        let bytes = self
            .v4_arena
            .as_deref()
            .unwrap_or(raw)
            .get(entry.path_range.clone())?;
        std::str::from_utf8(bytes).ok()
    }
}

pub(super) fn is_v4(header: &[u8]) -> bool {
    header.starts_with(b"DIRC\0\0\0\x04")
}

pub(super) fn parse_index(bytes: &[u8]) -> Result<Option<ParsedIndex>, &'static str> {
    parse_index_with_limit(bytes, MAX_INDEX_BYTES)
}

fn parse_index_with_limit(
    bytes: &[u8],
    path_limit: usize,
) -> Result<Option<ParsedIndex>, &'static str> {
    if is_v4(bytes) {
        parse_known_index(bytes, 4, path_limit)
    } else if let Some(version @ (2 | 3)) = read_u32(bytes, 4) {
        Ok(parse_known_index(bytes, version, path_limit).ok().flatten())
    } else {
        Ok(None)
    }
}

fn parse_known_index(
    bytes: &[u8],
    version: u32,
    path_limit: usize,
) -> Result<Option<ParsedIndex>, &'static str> {
    if bytes.len() < 32 || &bytes[0..4] != b"DIRC" {
        return Err(INVALID_V4);
    }
    let count = read_u32(bytes, 8).ok_or(INVALID_V4)? as usize;
    let body_end = bytes.len() - 20;
    let trailer = &bytes[body_end..];
    // Git writes an all-zero 20-byte trailer when index.skipHash=true
    // (e.g. feature.manyFiles=true); verify only nonzero trailers.
    if trailer != [0u8; 20]
        && <sha1::Sha1 as sha1::Digest>::digest(&bytes[..body_end]).as_slice() != trailer
    {
        return Err(INVALID_V4);
    }
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(count.min(65_536));
    let mut paths = V4Paths {
        arena: Vec::new(),
        previous: 0..0,
        limit: path_limit,
    };
    let mut supported = true;

    for _ in 0..count {
        let entry_start = pos;
        let body = &bytes[..body_end];
        let (mut entry, entry_supported) =
            entry_fields(body, version, &mut pos).ok_or(INVALID_V4)?;
        entry.path_range = if version == 4 {
            paths.decode(body, &mut pos)?
        } else if entry_supported {
            parse_v2_path(bytes, body_end, entry_start, &mut pos).ok_or(INVALID_V4)?
        } else {
            return Ok(None);
        };
        supported &=
            entry_supported && (version != 4 || valid_path(&paths.arena[entry.path_range.clone()]));
        if supported {
            entries.push(entry);
        }
    }

    let root_tree_oid = parse_root_tree_oid(bytes, pos, body_end, count);
    Ok(supported.then_some(ParsedIndex {
        entries,
        v4_arena: (version == 4).then_some(paths.arena),
        root_tree_oid,
    }))
}

fn entry_fields(bytes: &[u8], version: u32, pos: &mut usize) -> Option<(IndexEntry, bool)> {
    let entry_start = *pos;
    let end = entry_start.checked_add(62)?;
    bytes.get(entry_start..end)?;
    let ctime = Timestamp {
        sec: read_u32(bytes, entry_start)?,
        nsec: read_u32(bytes, entry_start + 4)?,
    };
    let mtime = Timestamp {
        sec: read_u32(bytes, entry_start + 8)?,
        nsec: read_u32(bytes, entry_start + 12)?,
    };
    #[cfg(unix)]
    let dev = read_u32(bytes, entry_start + 16)?;
    #[cfg(unix)]
    let ino = read_u32(bytes, entry_start + 20)?;
    let mode = read_u32(bytes, entry_start + 24)?;
    #[cfg(unix)]
    let uid = read_u32(bytes, entry_start + 28)?;
    #[cfg(unix)]
    let gid = read_u32(bytes, entry_start + 32)?;
    let file_size = read_u32(bytes, entry_start + 36)?;
    let flags = read_u16(bytes, entry_start + 60)?;
    *pos = end;

    // Unmerged, assume-unchanged, or non-regular entries need the full scan.
    let mut supported = (flags & 0xb000) == 0 && (mode & 0o170000) == 0o100000;
    if (flags & 0x4000) != 0 {
        if version < 3 {
            return None;
        }
        let ext_flags = read_u16(bytes, *pos)?;
        *pos += 2;
        supported &= (ext_flags & 0x6000) == 0;
    }

    Some((
        IndexEntry {
            ctime,
            mtime,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
            #[cfg(unix)]
            uid,
            #[cfg(unix)]
            gid,
            #[cfg(unix)]
            mode,
            file_size,
            path_range: 0..0,
        },
        supported,
    ))
}

fn parse_v2_path(
    bytes: &[u8],
    body_end: usize,
    entry_start: usize,
    pos: &mut usize,
) -> Option<Range<usize>> {
    let nul = bytes[*pos..body_end].iter().position(|&b| b == 0)?;
    let path_start = *pos;
    let path_end = *pos + nul;
    *pos = path_end + 1;
    let pad = (8 - ((*pos - entry_start) % 8)) % 8;
    *pos = pos.checked_add(pad)?;
    (*pos <= body_end && valid_path(&bytes[path_start..path_end])).then_some(path_start..path_end)
}

struct V4Paths {
    arena: Vec<u8>,
    previous: Range<usize>,
    limit: usize,
}

impl V4Paths {
    fn decode(&mut self, body: &[u8], pos: &mut usize) -> Result<Range<usize>, &'static str> {
        let strip = read_strip_len(body, pos, self.previous.len()).ok_or(INVALID_V4)?;
        let rest = body.get(*pos..).ok_or(INVALID_V4)?;
        let nul = rest.iter().position(|&b| b == 0).ok_or(INVALID_V4)?;
        *pos += nul + 1;
        let keep = self.previous.len().checked_sub(strip).ok_or(INVALID_V4)?;
        let start = self.arena.len();
        let end = start
            .checked_add(keep)
            .and_then(|n| n.checked_add(nul))
            .filter(|&n| n <= self.limit)
            .ok_or(V4_PATH_LIMIT)?;
        if end > self.arena.capacity() {
            let capacity = end
                .max(self.arena.capacity().saturating_mul(2))
                .min(self.limit);
            self.arena
                .try_reserve_exact(capacity - start)
                .map_err(|_| "cannot allocate bounded Git index v4 paths")?;
        }
        self.arena
            .extend_from_within(self.previous.start..self.previous.end - strip);
        self.arena.extend_from_slice(&rest[..nul]);
        self.previous = start..end;
        Ok(start..end)
    }
}

fn read_strip_len(body: &[u8], pos: &mut usize, previous_len: usize) -> Option<usize> {
    let mut strip = 0usize;
    loop {
        let byte = *body.get(*pos)?;
        *pos += 1;
        strip = strip
            .checked_mul(128)?
            .checked_add(usize::from(byte & 0x7f))?;
        if strip > previous_len {
            return None;
        }
        if (byte & 0x80) == 0 {
            return Some(strip);
        }
        strip = strip.checked_add(1)?;
    }
}

fn valid_path(raw: &[u8]) -> bool {
    std::str::from_utf8(raw)
        .is_ok_and(|path| !path.is_empty() && !path.contains('\\') && !path.starts_with('/'))
}

fn parse_root_tree_oid(
    bytes: &[u8],
    mut pos: usize,
    body_end: usize,
    count: usize,
) -> Option<[u8; 20]> {
    while pos + 8 <= body_end {
        let sig = &bytes[pos..pos + 4];
        let ext_len = read_u32(bytes, pos + 4)? as usize;
        pos += 8;
        let ext = bytes.get(pos..body_end)?.get(..ext_len)?;
        if sig == b"TREE" {
            let rest = ext.strip_prefix(&[0])?;
            let sp = rest.iter().position(|&b| b == b' ')?;
            let entry_count = std::str::from_utf8(&rest[..sp]).ok()?.parse::<i64>().ok()?;
            if entry_count != count as i64 {
                return None;
            }
            let nl = rest[sp + 1..].iter().position(|&b| b == b'\n')?;
            let oid_start = sp + 1 + nl + 1;
            return rest.get(oid_start..)?.get(..20)?.try_into().ok();
        }
        pos += ext_len;
    }
    None
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_prefix_expansion_charges_the_whole_path() -> Result<(), &'static str> {
        let mut bytes = b"DIRC\0\0\0\x04\0\0\0\x03".to_vec();
        let paths = [b"src/library/a.rs".as_slice(), b"b.rs", b"c.rs"];
        for (i, suffix) in paths.into_iter().enumerate() {
            let mut entry = [0; 62];
            entry[24..28].copy_from_slice(&0o100644u32.to_be_bytes());
            entry[60..62].copy_from_slice(&16u16.to_be_bytes());
            bytes.extend_from_slice(&entry);
            bytes.push(if i == 0 { 0 } else { 4 });
            bytes.extend_from_slice(suffix);
            bytes.push(0);
        }
        bytes.extend_from_slice(&[0; 20]);

        let parsed = parse_index_with_limit(&bytes, 48)?.ok_or("v4 index did not parse")?;
        let paths: Vec<_> = parsed
            .entries
            .iter()
            .map(|entry| parsed.path(&bytes, entry))
            .collect();
        assert_eq!(
            paths,
            [
                Some("src/library/a.rs"),
                Some("src/library/b.rs"),
                Some("src/library/c.rs")
            ]
        );
        assert_eq!(
            parse_index_with_limit(&bytes, 47).err(),
            Some(V4_PATH_LIMIT)
        );

        // An entry outside the fast path still counts toward the limit.
        bytes[12 + 60] |= 0x80;
        assert!(parse_index_with_limit(&bytes, 48)?.is_none());
        assert_eq!(
            parse_index_with_limit(&bytes, 47).err(),
            Some(V4_PATH_LIMIT)
        );
        Ok(())
    }
}
