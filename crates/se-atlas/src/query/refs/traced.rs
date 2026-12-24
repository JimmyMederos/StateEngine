//! The lines that use a function, from its traced calls, a page at a time.
use super::{
    DEFAULT_LIMIT, EnclosingSymbol, MAX_LIMIT, RefAccuracy, RefGroup, RefLine, Refs, RefsRequest,
    TargetOf, page_limit, proven,
};
use crate::{
    index::{Result, custody::IndexSourceRoot, store::ReadSnapshot},
    query::{
        trace::{self, Used},
        unfollowed,
    },
    search::Budget,
};

/// Every line that uses the functions of `target`, a page of them.
pub(super) fn traced(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    target: &TargetOf,
    request: &RefsRequest,
) -> Result<Refs> {
    // What is not settled by then still gets listed in the time left.
    let clock = Budget::start(request.deadline * 4 / 5);
    let last = Budget::start(request.deadline);
    let (uses, reads) = trace::uses(snapshot, root, target.symbols(), (&clock, &last))?;
    let several = target.files().len() > 1;
    let mut groups: Vec<RefGroup> = Vec::new();
    let kept = |used: &Used| request.kinds.is_empty() || request.kinds.contains(&used.kind);
    for used in uses.into_iter().filter(kept) {
        let accuracy = match used.certain {
            true => RefAccuracy::ImportedFile,
            false => RefAccuracy::NameOnly,
        };
        let only = used.reaches.first().filter(|_| used.reaches.len() == 1);
        let definition = only.filter(|_| several).map(|path| path.to_string());
        let line = RefLine {
            line: used.line,
            text: used.text,
            kind: used.kind,
            in_test: Some(used.in_test),
            enclosing: used.within.map(|(key, name)| EnclosingSymbol { key, name }),
        };
        match groups.last_mut().filter(|group| {
            group.path == *used.path && group.accuracy == accuracy && group.definition == definition
        }) {
            Some(group) => group.lines.push(line),
            None => groups.push(RefGroup {
                at: groups.len(),
                path: used.path.to_string(),
                accuracy,
                definition,
                first: 0,
                lines: vec![line],
            }),
        }
    }
    let settled = groups.iter().filter(|group| proven(group)).count();
    let mut out = Refs {
        name: target
            .symbols()
            .first()
            .map_or(String::new(), |s| s.name.clone()),
        definitions: target.symbols().to_vec(),
        definitions_capped: target.capped(),
        candidates: reads.read + reads.unread + reads.unreadable + reads.refused,
        imported_candidates: settled,
        files_read: reads.read,
        files_refused: reads.refused,
        files_read_failed: reads.unreadable,
        files_partly_read: reads.partly,
        traversal_truncated: reads.unread > 0,
        deadline_reached: clock.expired(),
        unfollowed: unfollowed(target.files()).filter(|_| settled == 0),
        ..Refs::default()
    };
    out.keep_page(groups, request);
    if out.deadline_reached && out.groups.is_empty() {
        // The page asked for was not reached; it is still the next one.
        (out.next_cursor, out.next_lines) = (request.cursor, request.cursor_lines);
    }
    Ok(out)
}

impl Refs {
    /// Keep the lines of `groups` the request's page holds, and where the
    /// next one starts.
    fn keep_page(&mut self, groups: Vec<RefGroup>, request: &RefsRequest) {
        let mut room = page_limit(request.limit, DEFAULT_LIMIT, MAX_LIMIT);
        let start = request.cursor.unwrap_or(0);
        for mut group in groups.into_iter().skip(start) {
            if room == 0 {
                self.next_cursor = Some(group.at);
                return;
            }
            if group.at == start {
                group.first = request.cursor_lines.min(group.lines.len());
                group.lines.drain(..group.first);
            }
            let over = group.lines.len().saturating_sub(room);
            group.lines.truncate(room);
            room -= group.lines.len();
            if over > 0 {
                self.omitted_lines = over;
                self.next_cursor = Some(group.at);
                self.next_lines = group.first + group.lines.len();
            }
            if !group.lines.is_empty() {
                self.groups.push(group);
            }
            if over > 0 {
                return;
            }
        }
    }
}
