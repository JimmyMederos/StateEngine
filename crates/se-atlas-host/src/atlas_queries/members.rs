//! What inspect shows about a field or an enum value: its type around it, and
//! what else bears its name.
use super::inspect::candidate;
use crate::service::Root;
use se_atlas::query::{SymbolRef, target::namesakes};
use se_types::code::InspectCandidate;

/// Lines of the type shown before and after a member.
const AROUND: u32 = 4;
/// A type this short is shown whole.
const WHOLE: u32 = 14;

/// The lines to show for `symbol`: its own, or the part of its type around a
/// member.
pub(super) fn shown_lines(symbol: &SymbolRef) -> (u32, u32) {
    let first = symbol.line.max(1);
    let own = (first, symbol.end_line.max(first));
    let Some(owner) = symbol.owner.as_ref().filter(|owner| owner.line > 0) else {
        return own;
    };
    let holds = owner.line <= own.0 && own.1 <= owner.end_line;
    if !holds || own.1 - own.0 >= WHOLE {
        return own;
    }
    if owner.end_line - owner.line < WHOLE {
        return (owner.line, owner.end_line);
    }
    let start = own.0.saturating_sub(AROUND).max(owner.line);
    (start, (own.1 + AROUND).min(owner.end_line))
}

/// `Owner { field: Type }`, so a member is never shown without its type.
pub(super) fn signature(symbol: &SymbolRef) -> Option<String> {
    let sig = symbol.sig.as_deref()?;
    Some(match &symbol.owner {
        Some(owner) => format!("{} {{ {sig} }}", owner.name),
        None => sig.to_owned(),
    })
}

/// What else bears the name of `symbols`, and how many do.
pub(super) fn also(engine: &Root, symbols: &[SymbolRef]) -> (Vec<InspectCandidate>, u32) {
    let found = engine.shared.with_reader(|reader| {
        namesakes(reader, symbols).map_err(|error| crate::service::error::index_error(&error))
    });
    // The definition still answers when its namesakes cannot be read.
    let Ok(found) = found else {
        return (Vec::new(), 0);
    };
    (
        found.shown.iter().filter_map(candidate).collect(),
        u32::try_from(found.total).unwrap_or(u32::MAX),
    )
}
