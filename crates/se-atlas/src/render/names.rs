//! The names a diff changed and what it left behind: each old name beside its
//! new one, then every line that still says the old one, code before text. A
//! name nothing uses any more is one word in one line.
use super::diff::path_name;
use super::rows::{Limits, Note, Row, count, list};
use super::*;
use crate::index::extract::covers::is_test_path;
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
pub(super) fn names(scope: &DiffScope, max: usize, surface: Surface) -> String {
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
    // A test nobody names again is no news.
    let done: Vec<_> = done
        .into_iter()
        .filter(|name| !is_test_path(name.path.as_str()))
        .collect();
    for (what, items) in finished(&done) {
        let line = format!("{what}: {}\n", items.join(", "));
        if out.len() + line.len() <= room {
            out.push_str(&line);
        } else {
            hidden += done.iter().filter(|name| end(name) == what).count();
        }
    }
    let mut notes = String::new();
    if hidden > 0 {
        let ask = match surface {
            Surface::Cli => "--budget",
            Surface::Tool => "byte_budget",
        };
        let s = if hidden == 1 { "" } else { "s" };
        let _ = writeln!(
            notes,
            "[{hidden} more changed name{s} not shown; raise {ask}]"
        );
    }
    if scope.more_names {
        notes.push_str("[more names changed than could be checked]\n");
    }
    if out.len() + notes.len() <= max {
        out.push_str(&notes);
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
/// Prose about a name declared differently is only counted.
fn unfinished(name: &ChangedName) -> bool {
    name.code.lines > 0 || (is_lost(name) && name.text.lines > 0) || !name.complete
}

/// Names with nothing left over, by what happened to them and in which file.
fn finished(done: &[&ChangedName]) -> Vec<(&'static str, Vec<String>)> {
    let mut kinds: Vec<(&'static str, Vec<String>)> = Vec::new();
    for file in done.chunk_by(|a, b| a.path == b.path && end(a) == end(b)) {
        let Some(first) = file.first() else { continue };
        let names: Vec<String> = file.iter().map(|name| outcome(name)).collect();
        let text = format!("{} ({})", names.join(", "), path_name(&first.path));
        match kinds.iter_mut().find(|(known, _)| *known == end(first)) {
            Some((_, files)) => files.push(text),
            None => kinds.push((end(first), vec![text])),
        }
    }
    kinds
}

fn end(name: &ChangedName) -> &'static str {
    match name.change {
        NameChange::Renamed { .. } => "renamed, no uses of the old name left",
        NameChange::Removed => "removed, no uses left",
        NameChange::Moved { .. } => "moved, every import follows",
        NameChange::Redeclared { .. } => "changed, not used anywhere else",
    }
}

/// `old`, with what it became and what else is called the same.
fn outcome(name: &ChangedName) -> String {
    let mut out = title(name);
    match &name.change {
        NameChange::Renamed { to, .. } => {
            let _ = write!(out, " → {}", short(to));
        }
        NameChange::Moved { path, line } => {
            let _ = write!(out, " → {}:{line}", path_name(path));
        }
        NameChange::Removed | NameChange::Redeclared { .. } => {}
    }
    if let Some(unlisted) = unlisted(name) {
        let _ = write!(out, " [{unlisted}]");
    }
    out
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
    let note = unlisted(name).map_or_else(String::new, |text| format!("  [{text}]\n"));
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
        // Prose about a name declared differently is in the note.
        if total.lines == 0 || (!code && !is_lost(name)) {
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
        let listed = list(&mut out, &of(code), limits).lines();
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

/// The lines that say the name and are not listed, by what they are.
fn unlisted(name: &ChangedName) -> Option<String> {
    let said = |UseTotal { lines, files }: UseTotal| count(lines.into(), files.into(), false);
    let word = short(&name.name);
    if is_lost(name) {
        let others = name.others;
        return (others.lines > 0).then(|| format!("{} use another {word}", said(others)));
    }
    let parts: Vec<String> = [
        (name.imports, "importing it"),
        (name.text, "naming it in comments, strings, docs or data"),
        (name.others, "with the same name, not tied to this one"),
    ]
    .into_iter()
    .filter(|(total, _)| total.lines > 0)
    .map(|(total, what)| format!("{} {what}", said(total)))
    .collect();
    let floor = if name.counts_cut {
        "; there may be more"
    } else {
        ""
    };
    (!parts.is_empty()).then(|| format!("not listed: {}{floor}", parts.join(" · ")))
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
        more: one.more_in_file,
    }
}
