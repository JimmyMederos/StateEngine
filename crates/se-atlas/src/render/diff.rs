//! What an impact page says around the walk itself: what a diff changed, who
//! else edited it, and which files Git history changed along with it. Each
//! part is short and bounded, and none of it reads as a caller or a test.
use super::{
    AtlasResult, Surface, footer,
    pages::{age, fit_impact, impact_page, impact_rows},
};
use crate::index::store::now_unix_ms;
use se_types::{Read, code::*, terminal::preview_line};

/// Most bytes one line of [`diff_scope`] takes, whatever its names' length.
const LINE_BYTES: usize = 384;
/// Most items one line of [`diff_scope`] names.
const LINE_ITEMS: usize = 5;
/// The longest path or name shown in full.
const NAME_BYTES: usize = 96;
/// Digits of a worktree's base commit shown.
const BASE_BYTES: usize = 12;
/// The fewest digits read as a shortened commit hash.
const SHORT_HASH: usize = 7;
/// The longest agent name shown with an edit.
const AGENT_BYTES: usize = 48;

/// What an impact page shows beside its own answer.
#[derive(Clone, Copy, Debug, Default)]
pub struct Beside<'a> {
    pub diff: Option<&'a DiffScope>,
    pub co_changed: Option<&'a CoChanged>,
}

/// The most of a page [`diff_scope`] may take; the rest is for what the diff
/// reaches.
fn head_room(max: usize) -> usize {
    max / 2
}

/// Trim an impact answer until [`impact_report`] renders it in `max` bytes.
/// Companions take no room from the walk: once a row of it has to go, they go.
pub fn fit_report(
    answer: &mut Answer<Read<Impact>>,
    diff: Option<&DiffScope>,
    co_changed: Option<&mut CoChanged>,
    max: usize,
) {
    let rows = |answer: &Answer<Read<Impact>>| match &answer.data {
        Read::Present { value } => impact_rows(value),
        Read::Absent { .. } | Read::Unknown { .. } | Read::Unreadable { .. } => 0,
    };
    let head = diff.map_or(0, |scope| {
        // The CLI's hint is the longer spelling, so this fits either surface.
        let base = worktree_base(answer, scope, Surface::Cli);
        diff_scope(scope, base, head_room(max)).len()
    });
    let found = rows(answer);
    fit_impact(answer, max.saturating_sub(head));
    if rows(answer) < found
        && let Some(co_changed) = co_changed
    {
        co_changed.files.clear();
    }
}

/// An impact page: what a diff changed, what the target or the diff reaches,
/// then the files Git history changed along, in whatever room is left. The
/// diff's own lines shorten to fit beside an answer [`fit_report`] trimmed.
pub fn impact_report(
    answer: &Answer<Read<Impact>>,
    beside: Beside<'_>,
    max: usize,
    surface: Surface,
) -> AtlasResult<String> {
    let targeted = beside
        .diff
        .is_none_or(|scope| !scope.paths.is_empty() && scope.changed_tests.is_empty());
    let mut body = impact_page(answer, max, surface, targeted)?;
    let room = max.saturating_sub(body.len());
    let head = beside.diff.map_or_else(String::new, |scope| {
        let base = worktree_base(answer, scope, surface);
        diff_scope(scope, base, room.min(head_room(max)))
    });
    if let Some(found) = beside.co_changed {
        let section = co_changed(found, room.saturating_sub(head.len()));
        // The page ends with its one-line index state.
        let end = body.len().saturating_sub(footer(&answer.index).len());
        if body.is_char_boundary(end) {
            body.insert_str(end, &section);
        }
    }
    Ok(head + &body)
}

/// In a temporary agent's worktree, how to cover the commits made there: a
/// diff against `HEAD` leaves them out, so on its own it reads as no change.
fn worktree_base(
    answer: &Answer<Read<Impact>>,
    scope: &DiffScope,
    surface: Surface,
) -> Option<String> {
    let base = &answer.index.worktree.as_ref()?.base;
    if names_commit(&scope.base, base) {
        return None;
    }
    let base = preview_line(base, BASE_BYTES, "");
    let ask = match surface {
        Surface::Cli => format!("--diff {base}"),
        Surface::Tool => format!("diff \"{base}\""),
    };
    Some(format!(
        "this worktree started at {base}; {ask} covers its commits too"
    ))
}

/// Whether `asked` is `commit`'s hash, in full or shortened as Git shortens
/// one. A shorter or other spelling may be a branch or tag.
fn names_commit(asked: &str, commit: &str) -> bool {
    asked.len() >= SHORT_HASH
        && asked.bytes().all(|byte| byte.is_ascii_hexdigit())
        && commit
            .get(..asked.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(asked))
}

/// The companions that fit in `room` bytes under their heading, or nothing.
fn co_changed(found: &CoChanged, room: usize) -> String {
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

/// What a diff changed in at most `max` bytes, one bounded line per fact: the
/// paths, the symbols touched in them, the tests among them and who else
/// edited what it reaches.
/// `base` is [`worktree_base`]'s line, when there is one.
fn diff_scope(scope: &DiffScope, base: Option<String>, max: usize) -> String {
    let name = |text: &str| preview_line(text, NAME_BYTES, "…");
    let path = |path: &RelativePath| name(path.as_str());
    let paths: Vec<String> = scope.paths.iter().map(path).collect();
    let more = if scope.more {
        " and more not listed"
    } else {
        ""
    };
    let mut lines = vec![Line {
        label: format!(
            "diff against {}: {} changed file{}",
            preview_line(&scope.base, 64, "…"),
            paths.len(),
            if paths.len() == 1 { "" } else { "s" }
        ),
        separator: " · ",
        items: paths,
        tail: more,
    }];
    lines.extend(base.map(|label| Line {
        label,
        separator: "",
        items: Vec::new(),
        tail: "",
    }));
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
            lines.push(Line {
                label: label.to_owned(),
                separator: ": ",
                items,
                tail: "",
            });
        }
    }
    share(&lines, max)
}

/// One line of [`diff_scope`]: a label, its items and what follows them.
struct Line<'a> {
    label: String,
    separator: &'a str,
    items: Vec<String>,
    tail: &'a str,
}

impl Line<'_> {
    /// The line with its first `shown` items, the rest counted.
    fn show(&self, shown: usize) -> String {
        let (shown, rest) = self.items.split_at(shown.min(self.items.len()));
        let separator = self.separator;
        let count = if rest.is_empty() {
            String::new()
        } else if shown.is_empty() {
            format!("{separator}{} not shown", rest.len())
        } else {
            format!(", +{}", rest.len())
        };
        let separator = if shown.is_empty() { "" } else { separator };
        let tail = match (self.tail.is_empty(), rest.is_empty()) {
            (false, true) => format!(",{}", self.tail),
            (false, false) | (true, _) => self.tail.to_owned(),
        };
        let label = &self.label;
        format!("{label}{separator}{}{count}{tail}\n", shown.join(", "))
    }
}

/// `lines` in at most `max` bytes. Every line first only counts its items, the
/// last lines left out if even that is too long; then each in turn names one
/// more item while there is room, so no line's names cost another its count.
fn share(lines: &[Line<'_>], max: usize) -> String {
    let mut texts: Vec<String> = lines.iter().map(|line| line.show(0)).collect();
    let mut used: usize = texts.iter().map(String::len).sum();
    while used > max
        && let Some(last) = texts.pop()
    {
        used -= last.len();
    }
    for shown in 1..=LINE_ITEMS {
        for (line, text) in lines.iter().zip(&mut texts) {
            if shown > line.items.len() {
                continue;
            }
            let longer = line.show(shown);
            let total = used - text.len() + longer.len();
            if longer.len() <= LINE_BYTES && total <= max {
                used = total;
                *text = longer;
            }
        }
    }
    texts.concat()
}
