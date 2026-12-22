//! What an impact page says around the walk itself: what a diff changed, who
//! else edited it, and which files Git history changed along with it. Each
//! part is short and bounded, and none of it reads as a caller or a test.
use super::{
    AtlasResult, Surface, footer,
    pages::{age, impact_page},
};
use crate::index::store::now_unix_ms;
use se_types::{Read, code::*, terminal::preview_line};

/// Most bytes one line of [`diff_scope`] takes, whatever its names' length.
const LINE_BYTES: usize = 384;
/// The longest path or name shown in full.
const NAME_BYTES: usize = 96;
/// The longest agent name shown with an edit.
const AGENT_BYTES: usize = 48;

/// What an impact page shows beside its own answer.
#[derive(Clone, Copy, Debug, Default)]
pub struct Beside<'a> {
    pub diff: Option<&'a DiffScope>,
    pub co_changed: Option<&'a CoChanged>,
}

/// An impact page: what a diff changed, what the target or the diff reaches,
/// then the files Git history changed along, in whatever room is left.
pub fn impact_report(
    answer: &Answer<Read<Impact>>,
    beside: Beside<'_>,
    max: usize,
    surface: Surface,
) -> AtlasResult<String> {
    let head = beside.diff.map(diff_scope).unwrap_or_default();
    let targeted = beside
        .diff
        .is_none_or(|scope| !scope.paths.is_empty() && scope.changed_tests.is_empty());
    let room = max.saturating_sub(head.len());
    let mut body = impact_page(answer, room, surface, targeted)?;
    if let Some(found) = beside.co_changed {
        let section = co_changed(found, room.saturating_sub(body.len()));
        // The page ends with its one-line index state.
        let end = body.len().saturating_sub(footer(&answer.index).len());
        if body.is_char_boundary(end) {
            body.insert_str(end, &section);
        }
    }
    Ok(head + &body)
}

/// The companions that fit in `room` bytes under their heading, or nothing.
pub fn co_changed(found: &CoChanged, room: usize) -> String {
    let mut out = format!(
        "also changed together (Git history{}; not callers or tests):\n",
        if found.history_complete {
            ""
        } else {
            ", not all read"
        }
    );
    let heading = out.len();
    for file in &found.files {
        let line = format!(
            "{} · changed together in {} commits\n",
            preview_line(file.path.as_str(), NAME_BYTES * 2, "…"),
            file.commits
        );
        if out.len() + line.len() > room {
            break;
        }
        out.push_str(&line);
    }
    if out.len() == heading {
        return String::new();
    }
    out
}

/// What a diff changed, one line per fact and each line bounded: the paths,
/// the symbols touched in them, the tests among them and who else edited
/// what it reaches.
pub fn diff_scope(scope: &DiffScope) -> String {
    let name = |text: &str| preview_line(text, NAME_BYTES, "…");
    let path = |path: &RelativePath| name(path.as_str());
    let paths: Vec<String> = scope.paths.iter().map(path).collect();
    let more = if scope.more {
        " and more not listed"
    } else {
        ""
    };
    let mut out = bounded(
        &format!(
            "diff against {}: {} changed file{}",
            preview_line(&scope.base, 64, "…"),
            paths.len(),
            if paths.len() == 1 { "" } else { "s" }
        ),
        " · ",
        &paths,
        more,
    );
    let symbols: Vec<String> = scope
        .symbols
        .iter()
        .map(|symbol| {
            let (first, last) = symbol.lines;
            format!(
                "{} ({}:{first}-{last})",
                name(&symbol.name),
                path(&symbol.path)
            )
        })
        .collect();
    let removed: Vec<String> = scope
        .removed
        .iter()
        .map(|gone| {
            let held = if gone.named_elsewhere {
                ", still named elsewhere"
            } else {
                ""
            };
            format!("{} ({}{held})", name(&gone.name), path(&gone.path))
        })
        .collect();
    // Which paths the narrowing left whole matters only when it narrowed any.
    let whole: Vec<String> = if symbols.is_empty() && removed.is_empty() {
        Vec::new()
    } else {
        let narrowed = |path: &RelativePath| {
            scope.symbols.iter().any(|symbol| symbol.path == *path)
                || scope.removed.iter().any(|gone| gone.path == *path)
        };
        let whole = scope.paths.iter().filter(|path| !narrowed(path));
        whole.map(path).collect()
    };
    let tests: Vec<String> = scope.changed_tests.iter().map(path).collect();
    let now = now_unix_ms();
    let edits: Vec<String> = scope
        .edits
        .iter()
        .map(|edit| {
            format!(
                "{} by {} {} ago",
                path(&edit.path),
                preview_line(&edit.name, AGENT_BYTES, "…"),
                age(now.saturating_sub(edit.observed_unix_ms))
            )
        })
        .collect();
    for (label, items) in [
        ("touched symbols", symbols),
        ("removed or renamed", removed),
        ("whole files", whole),
        ("changed tests to run", tests),
        ("recent edits by others", edits),
    ] {
        if !items.is_empty() {
            out.push_str(&bounded(label, ": ", &items, ""));
        }
    }
    out
}

/// `label` and as many of the first items as fit [`LINE_BYTES`], the rest
/// counted.
fn bounded(label: &str, separator: &str, items: &[String], tail: &str) -> String {
    let line = |shown: usize| {
        let (shown, rest) = items.split_at(shown);
        let count = if rest.is_empty() {
            String::new()
        } else if shown.is_empty() {
            format!("{separator}{} not shown", rest.len())
        } else {
            format!(", +{}", rest.len())
        };
        let separator = if shown.is_empty() { "" } else { separator };
        let tail = match (tail.is_empty(), rest.is_empty()) {
            (false, true) => format!(",{tail}"),
            (false, false) | (true, _) => tail.to_owned(),
        };
        format!("{label}{separator}{}{count}{tail}\n", shown.join(", "))
    };
    (0..=items.len().min(5))
        .rev()
        .map(line)
        .find(|text| text.len() <= LINE_BYTES)
        .unwrap_or_else(|| line(0))
}
