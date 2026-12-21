//! The inspect packet, the repository map and a diff's scope in compact
//! text. Next-step hints name the reader's own surface: flags for the CLI,
//! tool parameters for an agent, which never has a terminal to run `se` in.
use super::pages::{available, changes, impact, outline, refs};
use super::*;
use se_types::{Page, terminal};

/// Where compact text is read, so its next-step hints use that surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    /// The `se` command line: hints name flags.
    Cli,
    /// An agent's tool call: hints name tool parameters.
    Tool,
}

/// Bytes each inspect section reserves for its heading.
pub const INSPECT_HEADING: usize = 48;
/// Bytes a one-section answer reserves for its heading and continuation hint.
pub const INSPECT_SINGLE_RESERVE: usize = 128;
/// Bytes the definition block keeps for its closing note.
const NOTE: usize = 64;
/// Longest signature shown on one line.
const SIG_BYTES: usize = 240;
/// Declarations a symbol's packet lists on each side of its definition.
const NEARBY: usize = 3;

/// Inspect's sections; each is absent when the call asked for another.
pub struct InspectSections<'a> {
    /// The one definition the packet is about. A whole packet then lists
    /// only the declarations near it; `section` outline still has them all.
    pub definition: Option<&'a InspectCandidate>,
    pub outline: Option<&'a Answer<Read<Outline>>>,
    pub refs: Option<&'a Answer<Read<Page<ReferenceHit>>>>,
    pub impact: Option<&'a Answer<Read<Impact>>>,
    pub changes: Option<&'a Answer<Read<Page<CodeChange>>>>,
}

impl InspectSections<'_> {
    fn count(&self) -> usize {
        [
            self.outline.is_some(),
            self.refs.is_some(),
            self.impact.is_some(),
            self.changes.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count()
    }
}

/// The definition block in at most `room` bytes: one definition with its
/// signature and first lines, or the definitions to choose between.
pub fn focus(focus: Option<&InspectFocus>, room: usize) -> String {
    let mut output = String::new();
    match focus {
        None => {}
        Some(InspectFocus::Definition(definition)) => {
            let head = format!("# definition\n{}\n", candidate(&definition.candidate));
            if head.len() + NOTE > room {
                return output;
            }
            output.push_str(&head);
            if let Some(body) = &definition.body {
                body_lines(&mut output, body, definition.candidate.lines.1, room);
            }
        }
        Some(InspectFocus::Candidates { items, capped }) => {
            output.push_str(&format!(
                "# {}{} definitions; inspect one by its path:line\n",
                items.len(),
                if *capped { "+" } else { "" }
            ));
            let mut left = 0;
            for item in items {
                let line = candidate(item);
                if output.len() + line.len() + 1 + NOTE > room {
                    left += 1;
                    continue;
                }
                output.push_str(&line);
                output.push('\n');
            }
            if left > 0 || *capped {
                output.push_str("[more definitions not listed]\n");
            }
        }
    }
    output
}

/// `Kind path:first-last · signature`, on one sanitized line.
fn candidate(item: &InspectCandidate) -> String {
    let (first, last) = item.lines;
    let mut line = match item.kind {
        Some(kind) => format!("{kind:?} "),
        None => String::new(),
    };
    line.push_str(&escape(item.path.as_str()));
    line.push_str(&format!(":{first}"));
    if last > first {
        line.push_str(&format!("-{last}"));
    }
    let shown = item.sig.as_deref().unwrap_or(&item.name);
    line.push_str(" · ");
    line.push_str(&terminal::preview_line(shown.trim(), SIG_BYTES, " …"));
    line
}

/// The body between fences, whole lines only, then where it continues.
fn body_lines(output: &mut String, body: &HitBody, last: u32, room: usize) {
    let BodyOrigin::LiveSource { span, .. } = &body.origin else {
        return;
    };
    output.push_str("```\n");
    let mut line = span.start.line;
    for text in escape_body(&body.text).lines() {
        if output.len() + text.len() + 1 + NOTE > room {
            break;
        }
        output.push_str(text);
        output.push('\n');
        line += 1;
    }
    output.push_str("```\n");
    if line <= last {
        output.push_str(&format!("[body continues at line {line} of {last}]\n"));
    }
}

/// The packet: the definition block, then each section inside its byte
/// share with its own continuation. The coverage footer most sections share
/// closes the packet once. A section over its share says so in place.
pub fn inspect(
    head: &str,
    sections: &InspectSections<'_>,
    max: usize,
    shares: [usize; 4],
    surface: Surface,
) -> AtlasResult<String> {
    let single = (sections.count() == 1).then(|| max.saturating_sub(INSPECT_SINGLE_RESERVE));
    let room = |section: usize| match single {
        Some(room) => room,
        None => shares[section].saturating_sub(INSPECT_HEADING),
    };
    let mut parts = Vec::new();
    if let Some(answer) = sections.outline {
        let near = sections
            .definition
            .filter(|_| single.is_none())
            .and_then(|at| nearby(answer, at, room(0), surface));
        let (title, text) = match near {
            Some(text) => ("# nearby declarations\n", text),
            None => (
                heading(InspectSection::Outline),
                outline(answer, room(0), surface),
            ),
        };
        parts.push((InspectSection::Outline, title, text, footer(&answer.index)));
    }
    if let Some(answer) = sections.refs {
        let text = refs(answer, room(1), surface);
        let title = heading(InspectSection::Refs);
        parts.push((InspectSection::Refs, title, text, footer(&answer.index)));
    }
    if let Some(answer) = sections.impact {
        let text = impact(answer, room(2), surface);
        let title = heading(InspectSection::Impact);
        parts.push((InspectSection::Impact, title, text, footer(&answer.index)));
    }
    if let Some(answer) = sections.changes {
        let text = changes(answer, room(3), surface);
        let title = heading(InspectSection::Changes);
        parts.push((InspectSection::Changes, title, text, footer(&answer.index)));
    }
    // The most common footer closes the packet, once; a section whose
    // coverage differs says how in place, never with a second footer.
    let shared = parts
        .iter()
        .map(|(_, _, _, footer)| footer)
        .max_by_key(|footer| parts.iter().filter(|(.., f)| f == *footer).count())
        .cloned();
    let mut output = head.to_owned();
    let mut continued = false;
    for (section, title, rendered, own) in parts {
        output.push_str(title);
        let text = match rendered {
            Err(error) if budget(&error) => over_share(section, surface),
            other => other?,
        };
        continued |= text.lines().any(|line| line.starts_with("more: "));
        match text.strip_suffix(own.as_str()) {
            Some(body) if shared.as_ref() == Some(&own) => output.push_str(body),
            Some(body) => {
                output.push_str(body);
                output.push_str(&differs(&own));
            }
            None => output.push_str(&text),
        }
    }
    if continued {
        output.push_str(match surface {
            Surface::Cli => "[continue: se atlas inspect TARGET --section NAME --cursor MORE]\n",
            Surface::Tool => "[continue: same target, section NAME, cursor from its more: line]\n",
        });
    }
    output.push_str(shared.as_deref().unwrap_or_default());
    if output.len() > max {
        return Err(capacity(
            "Atlas compact inspect bytes",
            output.len() as u64,
            max as u64,
        ));
    }
    Ok(output)
}

/// A section's own coverage line, when it differs from the packet's footer.
fn differs(footer: &str) -> String {
    let facts = footer.trim_end().strip_prefix("index: ").unwrap_or(footer);
    format!("[this section's index: {facts}]\n")
}

/// The declarations nearest a definition in its file, at most [`NEARBY`] on
/// each side, then how to read them all. `None` when the outline is not the
/// definition's own file, so the whole outline is shown instead.
fn nearby(
    answer: &Answer<Read<Outline>>,
    at: &InspectCandidate,
    room: usize,
    surface: Surface,
) -> Option<AtlasResult<String>> {
    let Read::Present { value } = &answer.data else {
        return None;
    };
    if value.file.path != at.path {
        return None;
    }
    let (first, last) = at.lines;
    let mut outside: Vec<&OutlineSymbol> = value
        .symbols
        .iter()
        .filter(|symbol| !(first..=last).contains(&symbol.span.start.line))
        .collect();
    outside.sort_by_key(|symbol| symbol.span.start.line);
    let split = outside.partition_point(|symbol| symbol.span.start.line < first);
    let shown = &outside[split.saturating_sub(NEARBY)..(split + NEARBY).min(outside.len())];
    let mut output = String::new();
    for symbol in shown {
        output.push_str(&format!(
            "{} {:?} {}\n",
            location(&value.file.path, Some(symbol.span)),
            symbol.kind,
            escape(&symbol.name)
        ));
    }
    if shown.is_empty() {
        output.push_str("no other declarations in this file\n");
    }
    let rest = match outside.len() - shown.len() {
        _ if !value.complete || value.next.is_some() => "more".to_owned(),
        0 => String::new(),
        rest => format!("{rest} more"),
    };
    if !rest.is_empty() {
        output.push_str(&match surface {
            Surface::Cli => format!("[{rest} in this file: --section outline]\n"),
            Surface::Tool => {
                format!("[{rest} in this file: call again with section \"outline\"]\n")
            }
        });
    }
    output.push_str(&footer(&answer.index));
    Some(if output.len() > room {
        Err(capacity(
            "Atlas compact response bytes",
            output.len() as u64,
            room as u64,
        ))
    } else {
        Ok(output)
    })
}

fn heading(section: InspectSection) -> &'static str {
    match section {
        InspectSection::Outline => "# outline\n",
        InspectSection::Refs => "# refs: callers and references\n",
        InspectSection::Impact => "# impact: dependents, tests and linked records\n",
        InspectSection::Changes => "# changes: recent edits, last 7 days\n",
    }
}

fn budget(error: &se_types::SeError) -> bool {
    matches!(
        error.body.detail(),
        se_types::Detail::AtlasResourceBudget(_)
    )
}

fn over_share(section: InspectSection, surface: Surface) -> String {
    let name = section.name();
    match surface {
        Surface::Cli => {
            format!("[over its share; read it with --section {name}, or raise --budget]\n")
        }
        Surface::Tool => {
            format!("[over its share; call again with section \"{name}\", or raise byte_budget]\n")
        }
    }
}

/// The repository digest: areas by file count, then the most-imported files
/// with their first declarations.
pub fn map(answer: &Answer<Read<RepoMap>>, max: usize) -> AtlasResult<String> {
    let mut output = String::new();
    match available(&answer.data) {
        Ok(map) => {
            output.push_str(&format!("{} indexed files\n# areas · files\n", map.files));
            for (area, files) in &map.areas {
                output.push_str(&format!("{} · {files}\n", escape(area)));
            }
            output.push_str("# most-imported files · importers · first declarations\n");
            for hub in &map.hubs {
                let declared: Vec<_> = hub.declarations.iter().map(|d| escape(d)).collect();
                output.push_str(&format!(
                    "{} · {} · {}\n",
                    escape(&hub.path),
                    hub.importers,
                    declared.join(", ")
                ));
            }
            if !map.complete {
                output.push_str("[more areas or files than listed]\n");
            }
            if !map.current {
                output.push_str("[index catching up; the map may lag the working tree]\n");
            }
        }
        Err(text) => output.push_str(&text),
    }
    output.push_str(&footer(&answer.index));
    if output.len() > max {
        return Err(capacity(
            "Atlas compact map bytes",
            output.len() as u64,
            max as u64,
        ));
    }
    Ok(output)
}

/// Most bytes [`diff_scope`] takes, whatever the paths' length.
pub const DIFF_SCOPE_BYTES: usize = 384;

/// One line naming the changed paths a diff impact combines, in at most
/// [`DIFF_SCOPE_BYTES`]: as many of the first five as fit, each shortened.
pub fn diff_scope(scope: &DiffScope) -> String {
    let base = terminal::preview_line(&scope.base, 64, "…");
    let paths: Vec<_> = scope
        .paths
        .iter()
        .take(5)
        .map(|path| terminal::preview_line(path.as_str(), 96, "…"))
        .collect();
    let line = |shown: &[String]| {
        let more = scope.paths.len() - shown.len();
        format!(
            "diff against {base}: {} changed files{}{}{}\n",
            scope.paths.len(),
            if shown.is_empty() { "" } else { " · " },
            shown.join(", "),
            match (more, scope.more) {
                (0, false) => String::new(),
                (more, false) => format!(", +{more}"),
                (more, true) => format!(", +{more} and more not listed"),
            }
        )
    };
    (0..=paths.len())
        .rev()
        .map(|shown| line(&paths[..shown]))
        .find(|text| text.len() <= DIFF_SCOPE_BYTES)
        .unwrap_or_else(|| line(&[]))
}
