//! The coverage answer: one line that says it all, then every file and folder
//! that is not indexed in full, by reason.
use super::{escape, footer, pages::available};
use crate::errors::{AtlasResult, capacity};
use se_types::{Read, code::*};

/// Names of one reason shown on one line, when a line each would say no more.
const NAMES_PER_LINE: usize = 6;

pub fn coverage(answer: &Answer<Read<RepoCoverage>>, max: usize) -> AtlasResult<String> {
    let mut output = String::new();
    match available(&answer.data) {
        Ok(found) => body(found, &mut output),
        Err(text) => output.push_str(&text),
    }
    output.push_str(&footer(&answer.index));
    if output.len() > max {
        return Err(capacity(
            "Atlas compact coverage bytes",
            output.len() as u64,
            max as u64,
        ));
    }
    Ok(output)
}

fn body(found: &RepoCoverage, output: &mut String) {
    let against = if found.checked_with_git {
        "a fresh walk and Git's own list"
    } else {
        "a fresh walk of the folder"
    };
    output.push_str(&format!(
        "Indexed {} of {} files in full ({}), counted against {against}\n",
        grouped(found.indexed),
        grouped(found.files),
        percent(found),
    ));
    for note in &found.notes {
        output.push_str(&format!("[not certain: {}]\n", escape(note)));
    }
    let (gaps, rest): (Vec<_>, Vec<_>) = found
        .groups
        .iter()
        .partition(|group| group.why.is_gap() || group.files > 0);
    for group in gaps {
        output.push_str(&format!("# {} · {}\n", heading(group.why), count(group)));
        for name in &group.names {
            output.push_str(&format!("{}{}\n", escape(&name.path), size(name)));
        }
        match (group.names.is_empty(), group.more) {
            (_, 0) => {}
            (true, more) => output.push_str(&format!("[{} not named]\n", grouped(more))),
            (false, more) => output.push_str(&format!("[+{} more]\n", grouped(more))),
        }
    }
    if !rest.is_empty() {
        output.push_str("# nothing more to index\n");
    }
    for group in rest {
        let names: Vec<_> = group
            .names
            .iter()
            .take(NAMES_PER_LINE)
            .map(|name| format!("{}{}", escape(&name.path), size(name)))
            .collect();
        let hidden = group.more + group.names.len().saturating_sub(NAMES_PER_LINE) as u64;
        let more = match (names.is_empty(), hidden) {
            (_, 0) => String::new(),
            (true, _) => "not named".to_owned(),
            (false, hidden) => format!(", +{} more", grouped(hidden)),
        };
        output.push_str(&format!(
            "{} · {}: {}{more}\n",
            heading(group.why),
            grouped(group.names.len() as u64 + group.more),
            names.join(", "),
        ));
    }
}

/// How much is indexed. Only a full index reads 100%.
fn percent(found: &RepoCoverage) -> String {
    if found.full {
        return "100%".to_owned();
    }
    let tenths = (u128::from(found.indexed) * 1_000)
        .checked_div(u128::from(found.files))
        .unwrap_or(0)
        .min(999);
    format!("{}.{}%", tenths / 10, tenths % 10)
}

fn count(group: &CoverageGroup) -> String {
    let folders = group.names.iter().filter(|name| name.path.ends_with('/'));
    match (group.files, folders.count()) {
        (0, _) => "files unknown".to_owned(),
        (1, _) => "1 file".to_owned(),
        (files, _) => format!("{} files", grouped(files)),
    }
}

fn size(name: &CoverageName) -> String {
    match (name.bytes, name.indexed_bytes) {
        (None, _) => String::new(),
        (Some(bytes), None) => format!(" ({})", scaled(bytes)),
        (Some(bytes), Some(read)) => {
            format!(" (first {} of {} indexed)", scaled(read), scaled(bytes))
        }
    }
}

fn scaled(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut tenths = u128::from(bytes) * 10 / 1024;
    let mut unit = 0;
    while tenths >= 10_240 && unit + 1 < UNITS.len() {
        tenths /= 1024;
        unit += 1;
    }
    let name = UNITS.get(unit).copied().unwrap_or("TiB");
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

/// `12,345`.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn heading(why: CoverageGap) -> &'static str {
    match why {
        CoverageGap::NotIndexed => "not in the index yet",
        CoverageGap::Cut => "indexed in part",
        CoverageGap::LongWords => "indexed except inside very long unbroken text",
        CoverageGap::Private => "private, never opened",
        CoverageGap::Unnameable => "names Atlas cannot carry on every platform",
        CoverageGap::Unreadable => "folders that could not be listed",
        CoverageGap::TooDeep => "folders nested too deeply",
        CoverageGap::RulesTooLarge => "below an ignore file over 1 MiB",
        CoverageGap::AtlasIgnored => "left out by .atlasignore",
        CoverageGap::NoOutline => "searchable, symbols not listed",
        CoverageGap::Binary => "not text, found by path",
        CoverageGap::Link => "links, found by path, not followed",
        CoverageGap::Missing => "tracked by Git, not in the folder",
        CoverageGap::Submodule => "submodules not checked out",
        CoverageGap::PrivateIgnored => "private and ignored by Git, never opened",
        CoverageGap::BuildOutput => "untracked dependency or build output",
        CoverageGap::GitIgnored => "ignored by Git",
        CoverageGap::Special => "sockets, pipes and devices",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(files: u64, indexed: u64, full: bool) -> RepoCoverage {
        RepoCoverage {
            files,
            indexed,
            full,
            checked_with_git: true,
            notes: Vec::new(),
            groups: Vec::new(),
        }
    }

    #[test]
    fn a_hundred_percent_is_never_rounded_up_to() {
        assert_eq!(percent(&found(2_396, 2_396, true)), "100%");
        assert_eq!(percent(&found(100_000, 99_999, false)), "99.9%");
        assert_eq!(percent(&found(10, 10, false)), "99.9%");
        assert_eq!(percent(&found(0, 0, false)), "0.0%");
    }

    #[test]
    fn withheld_names_are_said_to_be_missing() {
        let mut found = found(3, 2, false);
        found.groups = [CoverageGap::Private, CoverageGap::GitIgnored]
            .map(|why| CoverageGroup {
                why,
                files: u64::from(why.is_gap()),
                names: vec![CoverageName {
                    path: "client.txt".to_owned(),
                    bytes: None,
                    indexed_bytes: None,
                }],
                more: 1,
            })
            .into();
        found.withhold_names(CoverageGap::is_kept_out);
        let mut text = String::new();
        body(&found, &mut text);
        assert_eq!(
            text.split_once('\n').map(|(_, rest)| rest),
            Some(
                "# private, never opened · 1 file\n\
                 [2 not named]\n\
                 # nothing more to index\n\
                 ignored by Git · 2: not named\n"
            )
        );
    }

    #[test]
    fn every_gap_is_named_with_its_reason() {
        let mut found = found(1_002, 1_000, false);
        let name = |path: &str, bytes, indexed_bytes| CoverageName {
            path: path.to_owned(),
            bytes,
            indexed_bytes,
        };
        found.groups = vec![
            CoverageGroup {
                why: CoverageGap::Cut,
                files: 1,
                names: vec![name("dump.sql", Some(40 << 20), Some(32 << 20))],
                more: 0,
            },
            CoverageGroup {
                why: CoverageGap::Private,
                files: 1,
                names: vec![name(".env", None, None)],
                more: 0,
            },
            CoverageGroup {
                why: CoverageGap::Binary,
                files: 0,
                names: vec![name("logo.png", Some(900), None)],
                more: 3,
            },
        ];
        let mut text = String::new();
        body(&found, &mut text);
        assert_eq!(
            text,
            "Indexed 1,000 of 1,002 files in full (99.8%), counted against a fresh walk and Git's own list\n\
             # indexed in part · 1 file\n\
             dump.sql (first 32.0 MiB of 40.0 MiB indexed)\n\
             # private, never opened · 1 file\n\
             .env\n\
             # nothing more to index\n\
             not text, found by path · 4: logo.png (900 B), +3 more\n"
        );
    }
}
