//! Inspect: the target's definition, then its outline, refs, impact and
//! recent edits. Outline and recent edits read the one file that defines the
//! target; without exactly one, they say why and the definition block lists
//! the candidates instead, which is all a compact answer then needs. A
//! `section` call answers that section alone.
use super::blocks::{apart, blocks_of, homes_of};
use super::members;
use crate::service::{
    RecordCheck, Root,
    wire::{file_id, kind, size, span, unknown},
};
use se_atlas::{
    errors::AtlasResult,
    index::{
        custody::{GuardedRead, IndexSourceRoot},
        decode,
        extract::{SymbolKind as V5Kind, covers::is_test_path},
    },
    query::{
        Resolved, SymbolRef,
        blocks::{Home, is_block},
    },
    render::{self, INSPECT_SINGLE_RESERVE},
};
use se_core::ops::{AtlasInspect, AtlasInspectOutput};
use se_types::{Read, code::*};
use std::collections::BTreeMap;

/// Definitions a disambiguation list names at most, in JSON and in compact
/// text, which takes a line for the best and a line number for the rest.
const CANDIDATES: (usize, usize) = (12, 40);
/// Body lines read at most, the ceiling of any hit body.
const BODY_LINES: u32 = 40;
/// Longest signature carried, in bytes.
const SIG_BYTES: usize = 512;
/// Sections are fitted with the CLI's hints, the longer spelling, so a
/// fitted section renders on either surface.
const CLI: render::Surface = render::Surface::Cli;
/// JSON bytes a compact packet reads per section, to count what it leaves out:
/// all of them together still fit one remote reply.
const PACKET_BYTES: u32 = ATLAS_MAX_BYTES / 4;
/// Declarations counted in a definition's file, as many as those bytes hold.
const NEARBY_SCAN: u16 = 600;
/// Uses read for a compact answer, which shows the first with their code and
/// counts the rest: a count is worth more than a cursor.
const USES_SCAN: u16 = 200;

pub(super) fn inspect(
    engine: &Root,
    input: &AtlasInspect,
    records: &dyn RecordCheck,
    viewer: &AtlasPrincipal,
) -> AtlasResult<AtlasInspectOutput> {
    let mut queries = input.query()?;
    let mut resolved = engine.resolve(&input.target)?;
    let focus = match queries.only() {
        Some(_) => None,
        None => focus(engine, &resolved, input),
    };
    // A type with blocks in other files is one definition all the same: the
    // rest is asked about the place that declares it.
    if let Some(InspectFocus::Definition(found)) = &focus
        && defining_file(&resolved).is_err()
    {
        let target = AtlasTarget::Symbol(SymbolSelector::At {
            path: found.candidate.path.clone(),
            position: Position {
                line: found.candidate.lines.0,
                byte_column: 0,
            },
        });
        resolved = engine.resolve(&target)?;
        queries = AtlasInspect {
            target,
            ..input.clone()
        }
        .query()?;
    }
    let [outline_limit, refs_limit, impact_limit, changes_limit] = queries.limits();
    // A compact section asked for alone is asked again for a smaller page
    // when it overflows, so it keeps its cursor. A compact packet is read
    // whole and bounded where it is rendered.
    let max = input.compact_max();
    let room = max.map(|max| max.saturating_sub(INSPECT_SINGLE_RESERVE));
    let packet = max.is_some() && queries.only().is_none();
    let choosing = packet && matches!(focus, Some(InspectFocus::Candidates { .. }));
    let refs = (queries.answers(InspectSection::Refs) && !choosing)
        .then(|| {
            if packet {
                let limit = input.options.limit.unwrap_or(USES_SCAN);
                return engine.refs(&whole(queries.refs(limit)));
            }
            fitted(
                refs_limit,
                |limit| engine.refs(&queries.refs(limit)),
                |answer| room.is_none_or(|room| render::refs(answer, room, CLI).is_ok()),
            )
        })
        .transpose()?;
    let impact = (queries.answers(InspectSection::Impact) && !choosing)
        .then(|| -> AtlasResult<_> {
            let mut query = queries.impact(impact_limit);
            if packet {
                query.budget.max_bytes = PACKET_BYTES;
                return engine.impact(&query, records);
            }
            // One impact answer, trimmed to fit: its page is cut by bytes.
            let mut impact = engine.impact(&query, records)?;
            if let Some(room) = room {
                render::fit_impact(&mut impact, room);
            }
            Ok(impact)
        })
        .transpose()?;
    let (outline, changes) = match defining_file(&resolved) {
        Ok(path) => {
            let path = RelativePath::new(path)?;
            let outline = queries.answers(InspectSection::Outline).then(|| {
                // Compact text only counts a definition's neighbours.
                if let (Some(InspectFocus::Definition(_)), true) = (&focus, packet) {
                    let mut query = queries.outline(path.clone(), NEARBY_SCAN);
                    query.budget.max_bytes = PACKET_BYTES;
                    return engine.outline(&query, records);
                }
                fitted(
                    outline_limit,
                    |limit| engine.outline(&queries.outline(path.clone(), limit), records),
                    |answer| room.is_none_or(|room| render::outline(answer, room, CLI).is_ok()),
                )
            });
            let changes = queries.answers(InspectSection::Changes).then(|| {
                fitted(
                    changes_limit,
                    |limit| engine.changes(&queries.changes(path.clone(), limit), viewer),
                    |answer| room.is_none_or(|room| render::changes(answer, room, CLI).is_ok()),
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

/// `query` with room for every row it asks for.
fn whole(mut query: RefsQuery) -> RefsQuery {
    query.budget.max_bytes = PACKET_BYTES;
    query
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
        Resolved::Refused { path } => return Err(crate::service::wire::nav::refused(path)),
        Resolved::NotFound { .. } => {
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
    let homes = homes_of(engine, symbols, *capped);
    if let (Some(at), false) = (primary(symbols, &homes), *capped) {
        let symbol = symbols.get(at)?;
        let mut candidate = candidate(symbol)?;
        (candidate.blocks, candidate.more_blocks) = blocks_of(at, symbols, &homes);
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
    let most = if json { CANDIDATES.0 } else { CANDIDATES.1 };
    let mut items = choices(engine, symbols, &homes, input);
    let mut capped = *capped || items.len() > most;
    items.truncate(most);
    let (also, also_total, members) = members::beside(engine, symbols);
    let left = most.saturating_sub(items.len());
    capped |= also_total as usize > also.len().min(left);
    items.extend(also.into_iter().take(left));
    loop {
        let focus = InspectFocus::Candidates {
            items: items.clone(),
            capped,
            members,
        };
        // The last candidates go until the JSON fits.
        if !json || items.is_empty() || size(&focus) <= room {
            return Some(focus);
        }
        // What a block implements goes before any type does.
        let blocks = items.iter_mut().flat_map(|item| &mut item.blocks);
        let sigs = blocks.filter_map(|block| block.sig.take()).count();
        if sigs == 0 {
            items.pop();
            capped = true;
        }
    }
}

/// The definitions to choose from, the likeliest first: code before tests,
/// types and functions before their members, the most used before the rest.
/// The blocks that reopen a type stand under it, one with no type listed by
/// itself at the end.
fn choices(
    engine: &Root,
    symbols: &[SymbolRef],
    homes: &[Home],
    input: &AtlasInspect,
) -> Vec<InspectCandidate> {
    let uses = uses(engine, symbols, input);
    let mut items: Vec<_> = symbols
        .iter()
        .zip(homes)
        .enumerate()
        .filter(|(_, (_, home))| !matches!(home, Home::Of(_)))
        .filter_map(|(at, (symbol, home))| {
            let mut item = candidate(symbol)?;
            (item.blocks, item.more_blocks) = blocks_of(at, symbols, homes);
            item.apart = apart(*home);
            // Not knowing its container leaves the choice as it was.
            item.container = engine.enclosing(&symbol.file.path, item.lines.0).ok()?;
            if item.container.is_some() {
                // Its container already names a member's type.
                item.sig = symbol.sig.as_deref().map(bounded);
            }
            let own = item.apart.is_none();
            item.uses = uses.get(&symbol.file.path).copied().filter(|_| own);
            let member = symbol
                .kind
                .is_some_and(|kind| kind.is_member() || matches!(kind, V5Kind::Key | V5Kind::Item));
            let used = item.uses.map_or(0, |uses| uses.lines);
            let test = is_test_path(&symbol.file.path);
            let rank = (!own, test, member, u32::MAX - used);
            Some((rank, item))
        })
        .collect();
    items.sort_by(|(a_rank, a), (b_rank, b)| {
        a_rank
            .cmp(b_rank)
            .then_with(|| a.path.as_str().cmp(b.path.as_str()))
            .then_with(|| a.lines.cmp(&b.lines))
    });
    items.into_iter().map(|(_, item)| item).collect()
}

/// How many lines are known to use the one definition a file holds. Files
/// that hold several, and lines that could mean another, are not counted;
/// the latter leave every count a floor.
fn uses(engine: &Root, symbols: &[SymbolRef], input: &AtlasInspect) -> BTreeMap<String, UseCount> {
    let mut held: BTreeMap<&str, u32> = BTreeMap::new();
    for symbol in symbols.iter().filter(|symbol| !is_block(symbol)) {
        *held.entry(&symbol.file.path).or_default() += 1;
    }
    let mut counts: BTreeMap<String, UseCount> = held
        .iter()
        .filter(|(_, held)| **held == 1)
        .map(|(path, _)| ((*path).to_owned(), UseCount::default()))
        .collect();
    let read = input.query().and_then(|queries| {
        let answer = engine.refs(&whole(queries.refs(ATLAS_LIST_PAGE.1)))?;
        Ok(match answer.data {
            Read::Present { value } => Some(value),
            Read::Absent { .. } | Read::Unknown { .. } | Read::Unreadable { .. } => None,
        })
    });
    // A list without counts still answers; the counts only order it.
    let Ok(Some(page)) = read else {
        return BTreeMap::new();
    };
    let mut at_least = !page.window().complete();
    for hit in page.items() {
        let ReferenceHit::Code(site) = hit else {
            continue;
        };
        let reached = site.definition.as_ref().map(|path| path.as_str());
        match reached.and_then(|path| counts.get_mut(path)) {
            Some(_) if site.kind == ReferenceKind::Import => {}
            Some(count) => count.lines += 1,
            None => at_least = true,
        }
    }
    for count in counts.values_mut() {
        count.at_least = at_least;
    }
    // "Perhaps some" tells no one apart.
    counts.retain(|_, count| count.lines > 0 || !count.at_least);
    counts
}

/// The one definition among `symbols`: the only one, or a type whose other
/// entries are all blocks of it, in its file or in others. A language whose
/// blocks go by names of their own has one beside them in the same file.
fn primary(symbols: &[SymbolRef], homes: &[Home]) -> Option<usize> {
    let first = symbols.first()?;
    if symbols.len() == 1 {
        return Some(0);
    }
    if !symbols.iter().any(is_block) {
        if symbols.iter().any(|one| one.file.id != first.file.id) {
            return None;
        }
        let named = |one: &SymbolRef| one.kind != Some(V5Kind::Impl);
        let own = symbols.iter().position(named)?;
        let others = symbols.iter().filter(|one| named(one)).count();
        return (others == 1).then_some(own);
    }
    let own = homes.iter().position(|home| *home == Home::Own)?;
    let rest = homes.iter().enumerate().filter(|(at, _)| *at != own);
    let mut rest = rest.map(|(_, home)| *home);
    rest.all(|home| home == Home::Of(own)).then_some(own)
}

pub(super) fn candidate(symbol: &SymbolRef) -> Option<InspectCandidate> {
    let first = symbol.line.max(1);
    Some(InspectCandidate {
        name: symbol.name.clone(),
        kind: symbol.kind.map(kind),
        path: RelativePath::new(symbol.file.path.clone()).ok()?,
        lines: (first, symbol.end_line.max(first)),
        sig: members::signature(symbol).as_deref().map(bounded),
        container: None,
        uses: None,
        blocks: Vec::new(),
        more_blocks: 0,
        apart: None,
    })
}

fn bounded(sig: &str) -> String {
    sig[..sig.floor_char_boundary(SIG_BYTES)].to_owned()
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
        text: decode::text(&file.bytes).unwrap_or_default().into_owned(),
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
