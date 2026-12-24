//! The inspect packet, the repository map and a diff's scope in compact
//! text. A packet answers what an edit needs next, in that order: the
//! definition, the lines that use it, the tests that cover it; everything
//! further off is one count and how to ask for it. Next-step hints name the
//! reader's own surface: flags for the CLI, tool parameters for an agent,
//! which never has a terminal to run `se` in.
use super::pages::{available, changes, declarations, impact, outline, refs};
use super::uses::{Uses, section, uses};
use super::*;
use crate::query::trace::understood;
use se_types::{Page, terminal};

/// Where compact text is read, so its next-step hints use that surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Surface {
    /// The `se` command line: hints name flags.
    Cli,
    /// An agent's tool call: hints name tool parameters.
    Tool,
}

/// Bytes a one-section answer reserves for its continuation hint.
pub const INSPECT_SINGLE_RESERVE: usize = 64;
/// Bytes the definition block keeps for its closing note.
const NOTE: usize = 64;
/// Longest signature shown on one line.
const SIG_BYTES: usize = 240;
/// Longest signature shown beside others to choose from.
const CHOICE_BYTES: usize = 120;
/// Same-named definitions shown on a line each; the rest are named by file.
const CHOICES: usize = 12;
/// How often a packet over its budget halves its lists.
const SHRINKS: u32 = 4;
/// Recent edits a packet lists.
const EDITS: usize = 3;

/// Inspect's sections; each is absent when the call asked for another.
pub struct InspectSections<'a> {
    /// The one definition the packet is about. A whole packet then counts
    /// the other declarations in its file; `section` outline lists them.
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
/// first lines, or the definitions to choose between.
pub fn focus(focus: Option<&InspectFocus>, room: usize) -> String {
    match focus {
        None => String::new(),
        Some(InspectFocus::Definition(definition)) => {
            let mut output = one(definition);
            if output.len() + NOTE > room {
                return String::new();
            }
            let also = members::namesakes(definition, (room - output.len()) / 2);
            if let Some(body) = &definition.body {
                let room = room - also.len();
                body_lines(&mut output, body, definition.candidate.lines.1, room);
            }
            output.push_str(&also);
            output
        }
        Some(InspectFocus::Candidates {
            items,
            capped,
            members,
        }) => choices(items, *capped, *members, room),
    }
}

/// `Kind path:first-last`, with the signature unless the body starts with it.
fn one(definition: &InspectDefinition) -> String {
    let item = &definition.candidate;
    let words = |text: &str| text.split_whitespace().collect::<String>();
    let sig = words(item.sig.as_deref().unwrap_or(&item.name));
    let body = definition.body.as_ref().map(|body| words(&body.text));
    let line = if body.is_some_and(|body| body.starts_with(&sig)) {
        placed(item)
    } else {
        candidate(item)
    };
    line + "\n" + &blocks(item)
}

/// `  impl L25-37, L39-91 · src/record.rs L54-134`: where the type of `item`
/// is added to, the lines in its own file without the path.
fn blocks(item: &InspectCandidate) -> String {
    let Some(first) = item.blocks.first() else {
        return String::new();
    };
    let mut files = Vec::new();
    for file in item.blocks.chunk_by(|a, b| a.path == b.path) {
        let lines = file.iter().map(|block| match block.lines {
            (first, last) if last > first => format!("L{first}-{last}"),
            (first, _) => format!("L{first}"),
        });
        let lines = lines.collect::<Vec<_>>().join(", ");
        files.push(match file.first() {
            Some(block) if block.path != item.path => {
                format!("{} {lines}", escape(block.path.as_str()))
            }
            Some(_) | None => lines,
        });
    }
    if item.more_blocks > 0 {
        files.push(format!("+{} more", item.more_blocks));
    }
    format!(
        "  {} {}\n",
        block_word(first.sig.as_deref()),
        files.join(" · ")
    )
}

/// What its language calls a block that adds to a type.
fn block_word(sig: Option<&str>) -> &'static str {
    // `public extension Name`: what stands before the word is a modifier.
    let mut words = sig.unwrap_or_default().split_whitespace();
    match words.find(|word| *word == "extension" || word.starts_with("impl")) {
        Some("extension") => "extension",
        Some(_) | None => "impl",
    }
}

/// `Kind path:first-last · signature`, on one sanitized line.
pub(super) fn candidate(item: &InspectCandidate) -> String {
    let sig = item.sig.as_deref().unwrap_or(&item.name).trim();
    let sig = terminal::preview_line(sig, SIG_BYTES, " …");
    format!("{} · {sig}", placed(item))
}

fn placed(item: &InspectCandidate) -> String {
    let kind = item
        .kind
        .map_or_else(String::new, |kind| format!("{kind:?} "));
    kind + &lines_of(item)
}

fn lines_of(item: &InspectCandidate) -> String {
    let (first, last) = item.lines;
    let mut line = format!("{}:{first}", escape(item.path.as_str()));
    if last > first {
        line.push_str(&format!("-{last}"));
    }
    line
}

/// Same-named definitions, one line each, then how many more and where.
fn choices(items: &[InspectCandidate], capped: bool, members: u32, room: usize) -> String {
    let name = items.first().map_or("", |item| item.name.as_str());
    let name = terminal::preview_line(name, SIG_BYTES, "…");
    let more = if capped { "+" } else { "" };
    let apart = items.iter().filter(|item| item.apart.is_some()).count();
    let types = items.len() - apart;
    let s = |n: usize| if n == 1 { "" } else { "s" };
    let what = match (types, apart) {
        (_, 0) => format!("{types}{more} definition{}", s(types)),
        (0, _) => format!("{apart}{more} impl block{} and no declaration", s(apart)),
        _ => format!(
            "{types}{more} definition{} and {apart} separate impl block{}",
            s(types),
            s(apart)
        ),
    };
    // `Type.name` finds them; they are no definitions to choose from.
    let members = match members {
        0 => String::new(),
        1 => format!("; 1 member too: Type.{name}"),
        more => format!("; {more} members too: Type.{name}"),
    };
    let mut output = format!("{what} of {name}; inspect one by its path:line{members}\n");
    let mut shown = 0;
    for item in items.iter().take(CHOICES) {
        let mut line = lines_of(item);
        if let Some(container) = &item.container {
            line.push_str(&format!(" in {}", escape(container)));
        }
        let sig = item.sig.as_deref().unwrap_or(&item.name);
        let kind = match item.kind {
            Some(kind) if !sig.contains(char::is_whitespace) => format!("{kind:?} "),
            Some(_) | None => String::new(),
        };
        let sig = terminal::preview_line(sig.trim(), CHOICE_BYTES, " …");
        line.push_str(&format!(": {kind}{sig}"));
        if let Some(uses) = item.uses {
            let floor = if uses.at_least { "+" } else { "" };
            let s = if uses.lines == 1 && !uses.at_least {
                ""
            } else {
                "s"
            };
            line.push_str(&format!(" · {}{floor} use{s}", uses.lines));
        }
        match item.apart {
            Some(BlockApart::DeclaredElsewhere) if types > 0 => {
                line.push_str(" · of a type declared elsewhere");
            }
            Some(BlockApart::Unclear) => line.push_str(" · which type it adds to is unclear"),
            Some(BlockApart::DeclaredElsewhere) | None => {}
        }
        line.push('\n');
        line.push_str(&blocks(item));
        if output.len() + line.len() + NOTE > room {
            break;
        }
        output.push_str(&line);
        shown += 1;
    }
    let rest = items.get(shown..).unwrap_or_default();
    for file in rest.chunk_by(|a, b| a.path == b.path) {
        let Some(first) = file.first() else { continue };
        let lines: Vec<String> = file
            .iter()
            .map(|item| format!("L{}", item.lines.0))
            .collect();
        let line = format!("{} {}\n", escape(first.path.as_str()), lines.join(", "));
        if output.len() + line.len() + NOTE > room {
            break;
        }
        output.push_str(&line);
        shown += file.len();
    }
    let hidden = items.len() - shown;
    if hidden > 0 || capped {
        let count = match (hidden, capped) {
            (0, _) => "more".to_owned(),
            (_, true) => format!("{hidden} or more"),
            (_, false) => format!("{hidden} more"),
        };
        output.push_str(&format!(
            "[{count} definitions not listed; add the file or type: path::name]\n"
        ));
    }
    output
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

/// The packet: the definition block, then who uses it and what tests it, or
/// the one section asked for. The coverage footer closes it once.
pub fn inspect(
    head: &str,
    sections: &InspectSections<'_>,
    max: usize,
    surface: Surface,
) -> AtlasResult<String> {
    let output = if sections.count() == 1 {
        single(
            sections,
            max.saturating_sub(INSPECT_SINGLE_RESERVE),
            surface,
        )?
    } else {
        // Every part is bounded, but a small budget may still be smaller.
        (0..SHRINKS)
            .map(|shrink| packet(head, sections, surface, shrink))
            .find(|text| text.len() <= max)
            .unwrap_or_else(|| packet(head, sections, surface, SHRINKS))
    };
    if output.len() > max {
        return Err(capacity(
            "Atlas compact inspect bytes",
            output.len() as u64,
            max as u64,
        ));
    }
    Ok(output)
}

/// One section alone. Its continuation repeats the call with the section, so
/// the `more:` line names it.
fn single(sections: &InspectSections<'_>, room: usize, surface: Surface) -> AtlasResult<String> {
    let (text, asked) = if let Some(answer) = sections.outline {
        (outline(answer, room, surface)?, InspectSection::Outline)
    } else if let Some(answer) = sections.refs {
        (refs(answer, room, surface)?, InspectSection::Refs)
    } else if let Some(answer) = sections.impact {
        (impact(answer, room, surface)?, InspectSection::Impact)
    } else if let Some(answer) = sections.changes {
        (changes(answer, room, surface)?, InspectSection::Changes)
    } else {
        return Ok(String::new());
    };
    let named = format!("more: {}", section(asked, surface));
    Ok(text
        .split_inclusive('\n')
        .map(|line| match line.strip_prefix("more:") {
            Some(cursor) => format!("{named}{cursor}"),
            None => line.to_owned(),
        })
        .collect())
}

fn packet(head: &str, sections: &InspectSections<'_>, surface: Surface, shrink: u32) -> String {
    let mut output = head.to_owned();
    // What is left out, each with its count and how to ask for it.
    let mut also = Vec::new();
    // Definitions to choose from: what follows is about the one chosen.
    let choosing = !head.is_empty() && sections.definition.is_none();
    if let Some(answer) = sections.outline {
        match (available(&answer.data), sections.definition) {
            (Ok(value), Some(at)) => also.extend(neighbours(value, at, surface)),
            (Ok(value), None) if choosing => {
                let cut = !value.complete || value.next.is_some();
                let floor = if cut { "+" } else { "" };
                let ask = section(InspectSection::Outline, surface);
                let count = value.symbols.len();
                also.push(format!("{count}{floor} declarations in their file ({ask})"));
            }
            // A file target: its declarations are what it is about.
            (Ok(value), None) => {
                let most = value.symbols.len() >> shrink;
                output.push_str(&declarations(value, most));
                if !value.complete || value.next.is_some() || shrink > 0 {
                    let ask = section(InspectSection::Outline, surface);
                    output.push_str(&format!("[more declarations not listed: {ask}]\n"));
                }
            }
            // The definitions to choose from already say why there is none.
            (Err(_), _) if choosing => {}
            (Err(text), _) => output.push_str(&text),
        }
    }
    if let (Some(refs), Some(impact)) = (sections.refs, sections.impact) {
        let file = sections.definition.is_none();
        let outline = sections.outline.map(|answer| &answer.data);
        let home = match (sections.definition, outline) {
            (Some(at), _) => Some(&at.path),
            (None, Some(Read::Present { value })) => Some(&value.file.path),
            (None, _) => None,
        };
        let parts = Uses {
            refs,
            impact,
            home,
            file,
            traced: sections.definition.is_some_and(|at| {
                let called = matches!(at.kind, Some(SymbolKind::Function | SymbolKind::Method));
                called && understood(at.path.as_str())
            }),
        };
        let (text, more) = uses(&parts, surface, shrink);
        // An index that cannot answer yet says so once, not per section.
        if !output.ends_with(text.split_once(": ").map_or("\u{0}", |(_, why)| why)) {
            output.push_str(&text);
        }
        also.extend(more);
    }
    if choosing {
        let ask = section(InspectSection::Refs, surface);
        also.push(format!("lines that use any of them ({ask})"));
    }
    if let Some(answer) = sections.changes {
        match available(&answer.data) {
            Ok(_) if choosing => {}
            Ok(value) if value.items().is_empty() => also.push(no_edits(answer)),
            Ok(value) => {
                let shown = recent(value);
                output.push_str(&format!("# recent edits, last 7 days\n{shown}"));
                if value.items().len() > EDITS || value.next().is_some() {
                    let ask = section(InspectSection::Changes, surface);
                    output.push_str(&format!("  more edits: {ask}\n"));
                }
            }
            Err(_) => {}
        }
    }
    if !also.is_empty() {
        output.push_str(&format!("also: {}\n", also.join(" · ")));
    }
    output.push_str(&closing(sections));
    output
}

/// The newest edits of a file, one line each.
fn recent(value: &Page<CodeChange>) -> String {
    let now = crate::index::store::now_unix_ms();
    let shown = value.items().iter().take(EDITS);
    shown.map(|change| pages::change(change, now)).collect()
}

/// That no edit was seen, and whether the whole week was watched.
fn no_edits(answer: &Answer<Read<Page<CodeChange>>>) -> String {
    let reasons = &answer.index.coverage.reasons;
    if reasons.contains(&CoverageReason::RetentionGap) {
        "no edits seen since indexing began".to_owned()
    } else {
        "no edits in 7 days".to_owned()
    }
}

/// How many other declarations a definition's file has.
fn neighbours(value: &Outline, at: &InspectCandidate, surface: Surface) -> Option<String> {
    let ask = section(InspectSection::Outline, surface);
    let label = match &value.coverage {
        FileCoverage::Indexed => String::new(),
        partial => format!("; file {}", pages::coverage(partial)),
    };
    let (first, last) = at.lines;
    let inside = |symbol: &&OutlineSymbol| (first..=last).contains(&symbol.span.start.line);
    let others = value
        .symbols
        .iter()
        .filter(|symbol| !inside(symbol))
        .count();
    let cut = !value.complete || value.next.is_some();
    if others == 0 && !cut {
        return (!label.is_empty()).then(|| label.trim_start_matches("; ").to_owned());
    }
    let floor = if cut { "+" } else { "" };
    let s = if others == 1 && !cut { "" } else { "s" };
    Some(format!(
        "{others}{floor} more declaration{s} in this file ({ask}){label}"
    ))
}

/// The coverage line most sections share, after what any one of them could
/// not read that the others did.
fn closing(sections: &InspectSections<'_>) -> String {
    let own = [
        ("definition", sections.outline.map(|answer| &answer.index)),
        ("uses", sections.refs.map(|answer| &answer.index)),
        (
            "tests and dependents",
            sections.impact.map(|answer| &answer.index),
        ),
        ("edits", sections.changes.map(|answer| &answer.index)),
    ];
    let own: Vec<(&str, String)> = own
        .into_iter()
        .filter_map(|(what, index)| {
            let mut index = index?.clone();
            // The edits line says this in words.
            let reasons = &mut index.coverage.reasons;
            reasons.retain(|reason| *reason != CoverageReason::RetentionGap);
            Some((what, footer(&index)))
        })
        .collect();
    let shared = own
        .iter()
        .max_by_key(|(_, line)| own.iter().filter(|(_, other)| other == line).count())
        .map(|(_, line)| line.clone())
        .unwrap_or_default();
    let mut output = String::new();
    for (what, line) in own.iter().filter(|(_, line)| *line != shared) {
        let facts = line.strip_prefix(shared.trim_end()).unwrap_or(line).trim();
        let facts = facts.trim_start_matches("index: ").trim_start_matches("· ");
        output.push_str(&format!("[{what}: {facts}]\n"));
    }
    output + &shared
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
