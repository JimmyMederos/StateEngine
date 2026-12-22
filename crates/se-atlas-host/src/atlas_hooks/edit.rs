//! The one-line heads-up before a file changes: who else edited it lately, as
//! witnessed by the index, who else touched it in a readable record, linked messages, what imports it and which tests cover it. It says nothing
//! when none of these apply, so an edit with no reach costs no context.
use crate::service::HookEdit;
use se_types::terminal::preview_line;

/// The most a heads-up says, in UTF-8 bytes: strictly under 300.
pub(super) const MAX_BYTES: usize = 299;
/// How long another actor's touch counts as current activity.
pub(super) const RECENT_MS: i64 = 30 * 60 * 1000;
/// Names listed per clause; the counts carry the rest.
const EXAMPLES: usize = 2;
/// The longest a single path or name may run before it is cut.
const NAME_BYTES: usize = 64;

/// The wall clock in Unix milliseconds, or `None` when it cannot be read.
pub(super) fn now_ms() -> Option<i64> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(elapsed.as_millis()).ok()
}

/// The heads-up for `found` at `now` (Unix milliseconds), or `None` when
/// nothing actionable applies. Every repository-supplied name is sanitized.
/// An unreadable clock leaves activity out rather than guessing its age.
pub(super) fn heads_up(found: &HookEdit, counted: bool, now: Option<i64>) -> Option<String> {
    let name = |value: &str| preview_line(value, NAME_BYTES, "…");
    let mut clauses = Vec::new();
    // Witnessed edits come from the index itself, so a lagging record feed
    // never hides them.
    let edits: Vec<String> = found
        .edits
        .iter()
        .filter_map(|edit| {
            let age = now?.saturating_sub(edit.at_unix_ms).max(0);
            (age <= RECENT_MS).then(|| format!("{} edited {}m ago", name(&edit.name), age / 60_000))
        })
        .take(EXAMPLES)
        .collect();
    if !edits.is_empty() {
        clauses.push(format!("recent: {}", edits.join(", ")));
    }
    // A lagging record feed hides both record activity and linked messages;
    // an unread clock hides activity rather than guessing its age.
    if counted {
        let recent = found.others.iter().filter_map(|(actor, at)| {
            let age = now?.saturating_sub(*at).max(0);
            (age <= RECENT_MS).then(|| (name(actor), age / 60_000))
        });
        let mut actors: Vec<(String, i64)> = Vec::new();
        for (actor, minutes) in recent {
            if actors.len() < EXAMPLES && actors.iter().all(|(seen, _)| *seen != actor) {
                actors.push((actor, minutes));
            }
        }
        if !actors.is_empty() {
            let actors: Vec<String> = actors
                .iter()
                .map(|(a, m)| format!("{a} {m}m ago"))
                .collect();
            clauses.push(format!("recent activity by {}", actors.join(", ")));
        }
        if found.message_mentions != 0 {
            clauses.push(plural(found.message_mentions, "linked message"));
        }
    }
    if found.importer_total != 0 || found.importer_total_is_floor {
        // Covering tests are named on their own, so examples skip them.
        let examples = found.importers.iter().filter(|p| !found.tests.contains(p));
        let count = if found.importer_total_is_floor {
            format!("{}+ importers", found.importer_total)
        } else {
            plural(found.importer_total, "importer")
        };
        clauses.push(match listed(examples.map(|p| name(p))) {
            Some((examples, _)) => format!("{count} (e.g. {examples})"),
            None => count,
        });
    }
    if let Some((tests, shown)) = listed(found.tests.iter().map(|p| name(p))) {
        clauses.push(match found.test_total.saturating_sub(shown) {
            0 => format!("tests: {tests}"),
            more => format!("tests: {tests} +{more}"),
        });
    }
    if clauses.is_empty() {
        return None;
    }
    let mut text = format!("Atlas heads-up for {}:", name(&found.path));
    let mut first = true;
    for clause in clauses {
        let separator = if first { " " } else { "; " };
        let next = format!("{text}{separator}{clause}");
        // Escaped names can grow in JSON, so the encoded form must fit too.
        if next.len() <= MAX_BYTES && super::encode(&next).is_some() {
            text = next;
            first = false;
        }
    }
    (!first).then_some(text)
}

/// Up to [`EXAMPLES`] distinct names, comma-joined, and how many.
fn listed(names: impl Iterator<Item = String>) -> Option<(String, usize)> {
    let mut seen: Vec<String> = Vec::new();
    for name in names {
        if seen.len() == EXAMPLES {
            break;
        }
        if !seen.contains(&name) {
            seen.push(name);
        }
    }
    (!seen.is_empty()).then(|| (seen.join(", "), seen.len()))
}

fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("1 {noun}")
    } else {
        format!("{count} {noun}s")
    }
}
