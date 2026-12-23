//! Inspect: the target's definition, then its outline, refs, impact and
//! recent edits. Outline and recent edits read the one file that defines the
//! target; without exactly one, they say why and the definition block lists
//! the candidates instead. A `section` call answers that section alone.
use super::members;
use crate::service::{
    RecordCheck, Root,
    wire::{file_id, kind, size, span, unknown},
};
use se_atlas::{
    errors::AtlasResult,
    index::{
        custody::{GuardedRead, IndexSourceRoot},
        extract::SymbolKind as V5Kind,
    },
    query::{Resolved, SymbolRef},
    render::{self, INSPECT_HEADING, INSPECT_SINGLE_RESERVE},
};
use se_core::ops::{AtlasInspect, AtlasInspectOutput};
use se_types::{Read, code::*};

/// Definitions a disambiguation list names at most.
const CANDIDATES: usize = 12;
/// Body lines read at most, the ceiling of any hit body.
const BODY_LINES: u32 = 40;
/// Longest signature carried, in bytes.
const SIG_BYTES: usize = 512;
/// Sections are fitted with the CLI's hints, the longer spelling, so a
/// fitted section renders on either surface.
const CLI: render::Surface = render::Surface::Cli;
/// Declarations read to find a definition's neighbours: within
/// [`ATLAS_MAX_BYTES`] of JSON, and past the page an outline section shows.
const NEARBY_SCAN: u16 = 600;

pub(super) fn inspect(
    engine: &Root,
    input: &AtlasInspect,
    records: &dyn RecordCheck,
    viewer: &AtlasPrincipal,
) -> AtlasResult<AtlasInspectOutput> {
    let queries = input.query()?;
    let [outline_limit, refs_limit, impact_limit, changes_limit] = queries.limits();
    let resolved = engine.resolve(&input.target)?;
    let focus = match queries.only() {
        Some(_) => None,
        None => focus(engine, &resolved, input),
    };
    // A compact section that overflows its share is asked again for a smaller
    // page, so the answer keeps its cursor instead of losing a section. The
    // shares are the renderer's: what the definition block leaves.
    let max = input.compact_max();
    let shares = max.map(|max| {
        let room = AtlasInspect::definition_room(max);
        AtlasInspect::shares(max - render::focus(focus.as_ref(), room).len())
    });
    let room = |section: usize| match (max, shares, queries.only()) {
        (Some(max), _, Some(_)) => Some(max.saturating_sub(INSPECT_SINGLE_RESERVE)),
        (_, Some(shares), None) => Some(shares[section].saturating_sub(INSPECT_HEADING)),
        _ => None,
    };
    let refs = queries
        .answers(InspectSection::Refs)
        .then(|| {
            fitted(
                refs_limit,
                |limit| engine.refs(&queries.refs(limit)),
                |answer| room(1).is_none_or(|room| render::refs(answer, room, CLI).is_ok()),
            )
        })
        .transpose()?;
    let impact = queries
        .answers(InspectSection::Impact)
        .then(|| -> AtlasResult<_> {
            // One impact answer, trimmed to fit: its page is cut by bytes.
            let mut impact = engine.impact(&queries.impact(impact_limit), records)?;
            if let Some(room) = room(2) {
                render::fit_impact(&mut impact, room);
            }
            Ok(impact)
        })
        .transpose()?;
    let (outline, changes) = match defining_file(&resolved) {
        Ok(path) => {
            let path = RelativePath::new(path)?;
            let outline = queries.answers(InspectSection::Outline).then(|| {
                // Compact text lists only a definition's neighbours, however
                // far down the file it is, so the whole outline's size and
                // page never decide which declarations those are.
                if let (Some(InspectFocus::Definition(at)), Some(_)) = (&focus, max) {
                    let mut query = queries.outline(path.clone(), NEARBY_SCAN);
                    query.budget.max_bytes = ATLAS_MAX_BYTES;
                    let mut answer = engine.outline(&query, records)?;
                    if let Read::Present { value } = &mut answer.data {
                        render::keep_nearby(value, at.candidate.lines, outline_limit.into());
                    }
                    return Ok(answer);
                }
                fitted(
                    outline_limit,
                    |limit| engine.outline(&queries.outline(path.clone(), limit), records),
                    |answer| room(0).is_none_or(|room| render::outline(answer, room, CLI).is_ok()),
                )
            });
            let changes = queries.answers(InspectSection::Changes).then(|| {
                fitted(
                    changes_limit,
                    |limit| engine.changes(&queries.changes(path.clone(), limit), viewer),
                    |answer| room(3).is_none_or(|room| render::changes(answer, room, CLI).is_ok()),
                )
            });
            (outline.transpose()?, changes.transpose()?)
        }
        Err(what) => {
            let index = engine.summary()?;
            (
                queries
                    .answers(InspectSection::Outline)
                    .then(|| unknown(&index, &what)),
                queries
                    .answers(InspectSection::Changes)
                    .then(|| unknown(&index, &what)),
            )
        }
    };
    Ok(AtlasInspectOutput {
        focus,
        outline,
        refs,
        impact,
        changes,
    })
}

/// The one file that defines the target, or why there is none. A capped
/// definition set may hide other defining files, so even one listed file is
/// not then the one file that defines it.
fn defining_file(resolved: &Resolved) -> Result<&str, String> {
    let symbols = match resolved {
        Resolved::File(file) => return Ok(&file.path),
        Resolved::Symbols {
            symbols,
            capped: false,
        } => symbols,
        Resolved::Symbols { .. } => {
            return Err("this name has more definitions than the index lists; inspect one definition by its path:line".into());
        }
        Resolved::Refused { .. } | Resolved::NotFound { .. } => {
            return Err("no indexed file defines this target; the refs section says why".into());
        }
    };
    let mut files: Vec<&str> = symbols.iter().map(|s| s.file.path.as_str()).collect();
    files.sort_unstable();
    files.dedup();
    match files.as_slice() {
        [one] => Ok(one),
        _ => Err(format!(
            "{} files define this name; inspect one definition by its path:line",
            files.len()
        )),
    }
}

/// The definition a symbol target names, or the definitions to choose from.
/// A file target has none: its outline is its map.
fn focus(engine: &Root, resolved: &Resolved, input: &AtlasInspect) -> Option<InspectFocus> {
    let Resolved::Symbols { symbols, capped } = resolved else {
        return None;
    };
    let room = AtlasInspect::definition_room(input.options.byte_budget as usize);
    // JSON counts every escaped byte against the room; compact text is fitted
    // where it is rendered.
    let json = input.options.format == AtlasFormat::Json;
    if let (Some(symbol), false) = (primary(symbols), *capped) {
        let candidate = candidate(symbol)?;
        let source = match (input.include_body, engine.shared.source()) {
            (true, Some(source)) => live(&source, symbol),
            _ => None,
        };
        let mut lines = BODY_LINES;
        let shown = InspectCandidate {
            lines: members::shown_lines(symbol),
            ..candidate.clone()
        };
        let (mut also, also_total) = members::also(engine, symbols);
        loop {
            let body = source
                .as_ref()
                .and_then(|source| body(source, &shown, room, lines));
            let focus = InspectFocus::Definition(Box::new(InspectDefinition {
                candidate: candidate.clone(),
                body,
                also: also.clone(),
                also_total,
            }));
            // Fewer lines until the JSON fits, then fewer namesakes; without
            // either it must.
            if !json || size(&focus) <= room || (lines == 0 && also.pop().is_none()) {
                return Some(focus);
            }
            lines /= 2;
        }
    }
    let mut items: Vec<_> = symbols
        .iter()
        .take(CANDIDATES)
        .filter_map(candidate)
        .collect();
    let mut capped = *capped || symbols.len() > CANDIDATES;
    let (also, also_total) = members::also(engine, symbols);
    let left = CANDIDATES.saturating_sub(items.len());
    capped |= also_total as usize > also.len().min(left);
    items.extend(also.into_iter().take(left));
    loop {
        let focus = InspectFocus::Candidates {
            items: items.clone(),
            capped,
        };
        // The last candidates go until the JSON fits.
        if !json || items.is_empty() || size(&focus) <= room {
            return Some(focus);
        }
        items.pop();
        capped = true;
    }
}

/// The one definition among `symbols`: the only one, or a type whose other
/// entries are its own impl blocks in the same file.
fn primary(symbols: &[SymbolRef]) -> Option<&SymbolRef> {
    if let [one] = symbols {
        return Some(one);
    }
    let first = symbols.first()?;
    if symbols.iter().any(|s| s.file.id != first.file.id) {
        return None;
    }
    let mut named = symbols.iter().filter(|s| s.kind != Some(V5Kind::Impl));
    let one = named.next()?;
    named.next().is_none().then_some(one)
}

pub(super) fn candidate(symbol: &SymbolRef) -> Option<InspectCandidate> {
    let first = symbol.line.max(1);
    Some(InspectCandidate {
        name: symbol.name.clone(),
        kind: symbol.kind.map(kind),
        path: RelativePath::new(symbol.file.path.clone()).ok()?,
        lines: (first, symbol.end_line.max(first)),
        sig: members::signature(symbol).map(|sig| {
            let end = sig.floor_char_boundary(SIG_BYTES);
            sig[..end].to_owned()
        }),
    })
}

/// The defining file read live through custody, only while it is the very
/// revision the index took the definition's lines and signature from, as
/// the candidate's own snapshot recorded it: an edit not yet indexed would
/// put other lines under the definition's line numbers, and a newer index
/// could pair the old signature with a new body.
struct Live {
    text: String,
    revision: [u8; 32],
    prefix_only: bool,
}

fn live(source: &IndexSourceRoot, symbol: &SymbolRef) -> Option<Live> {
    let Ok(GuardedRead::Source(file)) = source.read_guarded_file(&symbol.file.path) else {
        return None;
    };
    (*blake3::hash(&file.bytes).as_bytes() == symbol.revision).then(|| Live {
        text: String::from_utf8_lossy(&file.bytes).into_owned(),
        revision: symbol.revision,
        prefix_only: file.prefix_only,
    })
}

/// The definition's first lines: at most `lines` lines and `room` bytes,
/// cut on a character boundary.
fn body(file: &Live, at: &InspectCandidate, room: usize, lines: u32) -> Option<HitBody> {
    let text = &file.text;
    let (first, last) = at.lines;
    let wanted = (last - first + 1).min(lines);
    let mut excerpt = String::new();
    let (mut shown, mut cut) = (0, false);
    for line in text.lines().skip(first as usize - 1).take(wanted as usize) {
        let line = line.trim_start_matches('\u{feff}');
        let left = room.saturating_sub(excerpt.len() + 1);
        if line.len() > left {
            cut = true;
            // A first line longer than the room still shows its start.
            if shown == 0 {
                excerpt.push_str(&line[..line.floor_char_boundary(left)]);
                shown = 1;
            }
            break;
        }
        if shown > 0 {
            excerpt.push('\n');
        }
        excerpt.push_str(line);
        shown += 1;
    }
    if shown == 0 {
        return None;
    }
    let end = first + shown - 1;
    let origin = BodyOrigin::LiveSource {
        file: file_id(at.path.as_str()),
        path: at.path.clone(),
        span: span(first, end),
        range_hash: ContentHash(*blake3::hash(excerpt.as_bytes()).as_bytes()),
        content_hash: Some(ContentHash(file.revision)),
        matches_index: Some(true),
    };
    let complete = !file.prefix_only && end == last && !cut;
    HitBody::new(origin, excerpt, complete).ok()
}

/// Query with `limit`, halving it while the answer does not fit.
fn fitted<T>(
    mut limit: u16,
    query: impl Fn(u16) -> AtlasResult<T>,
    fits: impl Fn(&T) -> bool,
) -> AtlasResult<T> {
    loop {
        let answer = query(limit)?;
        if limit <= 1 || fits(&answer) {
            return Ok(answer);
        }
        limit /= 2;
    }
}
