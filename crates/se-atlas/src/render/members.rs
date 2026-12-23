//! Fields and enum values in compact text: a type's own beside it, and the
//! ones that share a definition's name below it.
use super::{escape, inspect::candidate};
use se_types::code::{InspectDefinition, OutlineSymbol};

/// Bytes the namesakes of a definition may take from its body.
const ROOM: usize = 480;

/// ` { a, b, c, +4 }` after a type that has fields or enum values.
pub(super) fn inline(symbol: &OutlineSymbol) -> String {
    let Some(members) = symbol.members.as_ref().filter(|m| !m.names.is_empty()) else {
        return String::new();
    };
    let mut names: Vec<String> = members.names.iter().map(|name| escape(name)).collect();
    let more = (members.total as usize).saturating_sub(names.len());
    if more > 0 {
        names.push(format!("+{more}"));
    }
    format!(" {{ {} }}", names.join(", "))
}

/// One line for each thing that shares the definition's name, then how many
/// more do.
pub(super) fn namesakes(definition: &InspectDefinition, room: usize) -> String {
    let name = escape(&definition.candidate.name);
    let (mut output, mut shown) = (String::new(), 0);
    let room = room.min(ROOM);
    for item in &definition.also {
        let line = format!("also {name}: {}\n", candidate(item));
        if output.len() + line.len() > room {
            break;
        }
        output.push_str(&line);
        shown += 1;
    }
    let more = definition.also_total.saturating_sub(shown);
    if more > 0 {
        let line = format!("[{more} more named {name}: inspect Type.{name} for one]\n");
        if output.len() + line.len() <= room {
            output.push_str(&line);
        }
    }
    output
}
