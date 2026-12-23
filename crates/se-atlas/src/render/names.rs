//! The names a diff changed and what it left behind: each old name beside its
//! new one, then every line that still says the old one, code before text. A
//! name nothing uses any more is one word in one line.
use super::diff::path_name;
use super::rows::{Limits, Note, Row, count, list};
use super::*;
use std::fmt::Write as _;

/// Longest signature or value shown on one line, and longest name.
const SIG_BYTES: usize = 240;
const NAME_BYTES: usize = 96;
/// Lines shown with their code under one name, and under one file there.
const ROWS: usize = 60;
/// The least room worth starting another name in.
const LEAST: usize = 160;
/// Bytes kept to say what did not fit.
const TAIL: usize = 96;

/// The blocks that fit in `max` bytes, unfinished work first, and how many
/// changed names they leave out.
pub(super) fn names(scope: &DiffScope, max: usize) -> String {
    let mut out = String::new();
    let (open, done): (Vec<_>, Vec<_>) = scope.names.iter().partition(|name| unfinished(name));
    let (lost, same): (Vec<&ChangedName>, Vec<&ChangedName>) =
        open.into_iter().partition(|name| is_lost(name));
    let room = max.saturating_sub(TAIL);
    let mut hidden = 0;
    for name in lost.into_iter().chain(same) {
        let left = room.saturating_sub(out.len());
        match block(name, left) {
            Some(text) if left >= LEAST => out.push_str(&text),
            Some(_) | None => hidden += 1,
        }
    }
    for (what, items) in finished(&done) {
        let line = format!("{what}: {}\n", items.join(", "));
        if out.len() + line.len() <= room {
            out.push_str(&line);
        } else {
            hidden += items.len();
        }
    }
    if hidden > 0 || scope.more_names {
        let floor = if scope.more_names { "+" } else { "" };
        let line = match (hidden, floor) {
            (0, _) => "[not every changed name was checked; diff fewer files]\n".to_owned(),
            (1, "") => "[1 more changed name not shown; diff fewer files]\n".to_owned(),
            _ => format!("[{hidden}{floor} more changed names not shown; diff fewer files]\n"),
        };
        if out.len() + line.len() <= max {
            out.push_str(&line);
        }
    }
    out
}

fn is_lost(name: &ChangedName) -> bool {
    match name.change {
        NameChange::Removed | NameChange::Renamed { .. } | NameChange::Moved { .. } => true,
        NameChange::Redeclared { .. } => false,
    }
}

/// Whether anything is left to do, or could be: an unread file may use it.
fn unfinished(name: &ChangedName) -> bool {
    name.code.lines + name.text.lines > 0 || !name.complete
}

/// Names with nothing left over, by what happened to them.
fn finished(done: &[&ChangedName]) -> Vec<(&'static str, Vec<String>)> {
    let mut kinds: [(&'static str, Vec<String>); 4] = [
        ("renamed, no uses of the old name left", Vec::new()),
        ("removed, no uses left", Vec::new()),
        ("moved, every import follows", Vec::new()),
        ("changed, not used anywhere else", Vec::new()),
    ];
    for name in done {
        let old = title(name);
        let other = others(name).map_or_else(String::new, |text| format!(" ({text})"));
        let (at, text) = match &name.change {
            NameChange::Renamed { to, .. } => (0, format!("{old} → {}{other}", short(to))),
            NameChange::Removed => (1, format!("{old} ({}){other}", path_name(&name.path))),
            NameChange::Moved { path, line } => (2, format!("{old} → {}:{line}", path_name(path))),
            NameChange::Redeclared { line, .. } => {
                (3, format!("{old} ({}:{line})", path_name(&name.path)))
            }
        };
        if let Some((_, items)) = kinds.get_mut(at) {
            items.push(text);
        }
    }
    kinds
        .into_iter()
        .filter(|(_, items)| !items.is_empty())
        .collect()
}

fn short(name: &str) -> String {
    terminal::preview_line(name, NAME_BYTES, "…")
}

/// `Type::name` for a member, which its bare name would not tell apart.
fn title(name: &ChangedName) -> String {
    match &name.container {
        Some(container) => format!("{}::{}", short(container), short(&name.name)),
        None => short(&name.name),
    }
}

/// One changed name and its uses within `room` bytes, or nothing when not
/// even its heading fits.
fn block(name: &ChangedName, room: usize) -> Option<String> {
    let mut out = heading(name);
    let note = others(name).map_or_else(String::new, |text| format!("  [{text}]\n"));
    let unread = if name.complete {
        ""
    } else {
        "  [not every file was read; there may be more]\n"
    };
    let kept = note.len() + unread.len() + TAIL;
    if out.len() + kept > room {
        return None;
    }
    let rows: Vec<(bool, Row<'_>)> = name
        .uses
        .iter()
        .map(|one| (one.place == UsePlace::Code, use_row(one)))
        .collect();
    let of = |code: bool| -> Vec<Row<'_>> {
        rows.iter()
            .filter(|(is_code, _)| *is_code == code)
            .map(|(_, row)| *row)
            .collect()
    };
    for (code, total) in [(true, name.code), (false, name.text)] {
        if total.lines == 0 {
            continue;
        }
        let what = match (&name.change, code) {
            (NameChange::Redeclared { .. }, _) => "used in",
            (NameChange::Moved { .. }, true) => "still imported from the old place in",
            (NameChange::Removed | NameChange::Renamed { .. }, true) => "still used in",
            (_, false) => "still named in comments, strings, docs or config in",
        };
        let more = !name.complete;
        let total_text = count(total.lines.into(), total.files.into(), more);
        let line = format!("{what} {total_text}\n");
        let left = room.saturating_sub(out.len() + kept);
        if line.len() > left {
            let _ = writeln!(out, "  [{} more lines not shown]", total.lines);
            break;
        }
        out.push_str(&line);
        let limits = Limits {
            rows: ROWS,
            per_file: ROWS,
            room: left.saturating_sub(line.len()) * 3 / 4,
            places: left.saturating_sub(line.len()) / 4,
        };
        let listed = list(&mut out, &of(code), limits).total();
        let rest = (total.lines as usize).saturating_sub(listed);
        if rest > 0 {
            let _ = writeln!(out, "  +{rest} more lines not shown");
        }
    }
    out.push_str(&note);
    out.push_str(unread);
    Some(out)
}

fn heading(name: &ChangedName) -> String {
    let sig = |text: &str| terminal::preview_line(text, SIG_BYTES, " …");
    let (old, path) = (title(name), path_name(&name.path));
    match &name.change {
        NameChange::Removed => format!("removed: {old} ({path})\n"),
        NameChange::Renamed { to, path: at, line } => {
            format!(
                "renamed: {old} → {} ({}:{line})\n",
                short(to),
                path_name(at)
            )
        }
        NameChange::Moved { path: at, line } => {
            format!("moved: {old} from {path} to {}:{line}\n", path_name(at))
        }
        NameChange::Redeclared { line, was, now } => format!(
            "changed: {old} ({path}:{line})\n  was: {}\n  now: {}\n",
            sig(was),
            sig(now)
        ),
    }
}

/// Lines with the same word that mean something else.
fn others(name: &ChangedName) -> Option<String> {
    let UseTotal { lines, files } = name.others;
    (lines > 0).then(|| {
        let total = count(lines.into(), files.into(), false);
        format!("{total} use another {}", short(&name.name))
    })
}

fn use_row(one: &NameUse) -> Row<'_> {
    Row {
        path: one.path.as_str(),
        line: Some(one.line),
        within: one.enclosing.as_deref(),
        tag: match one.place {
            UsePlace::Code | UsePlace::Docs | UsePlace::Config => "",
            UsePlace::Comment => "comment: ",
            UsePlace::String => "string: ",
        },
        text: &one.text,
        note: Note::default(),
    }
}
