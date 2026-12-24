//! The lines that use a function, from its traced calls, a page at a time.
use super::{
    DEFAULT_LIMIT, MAX_LIMIT, RefAccuracy, RefGroup, RefLine, Refs, RefsRequest, TargetOf,
    page_limit, proven,
};
use crate::{
    index::{Result, custody::IndexSourceRoot, store::ReadSnapshot},
    query::{
        trace::{self, Used},
        unfollowed,
    },
    search::{Budget, stop},
};
use std::time::{Duration, Instant};

/// The usual time and what is added when nothing certain was found in it.
const MORE: Duration = Duration::from_millis(1_750);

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
    // Only for a caller known to wait: half of its time is for the rest.
    let half = |(_, until): (_, Instant)| until.saturating_duration_since(Instant::now()) / 2;
    let more = Budget::start(MORE.min(stop::current().map_or(Duration::ZERO, half)));
    let mut uses = trace::uses(snapshot, root, target.symbols(), (&clock, &last, &more))?;
    let reads = uses.reads;
    let several = target.files().len() > 1;
    let mut groups: Vec<RefGroup> = Vec::new();
    let kept = |used: &&Used| request.kinds.is_empty() || request.kinds.contains(&used.kind);
    let loose = uses.lines.iter().filter(kept).filter(|used| !used.certain);
    let loose = loose.count();
    let listed = |used: &&Used| used.certain || !request.proven_only;
    for used in uses.lines.iter().filter(kept).filter(listed) {
        let accuracy = match used.certain {
            true => RefAccuracy::ImportedFile,
            false => RefAccuracy::NameOnly,
        };
        let only = used.reaches.first().filter(|_| used.reaches.len() == 1);
        let definition = only.filter(|_| several).map(|path| path.to_string());
        let line = RefLine {
            line: used.line,
            text: String::new(),
            kind: used.kind,
            in_test: None,
            enclosing: None,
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
        deadline_reached: uses.late,
        loose,
        untied: uses.untied,
        said: uses.said,
        type_read: uses.type_read.take(),
        unfollowed: unfollowed(target.files()).filter(|_| settled == 0),
        ..Refs::default()
    };
    out.keep_page(groups, request);
    for group in &mut out.groups {
        for line in &mut group.lines {
            uses.tell(&group.path, line)?;
        }
    }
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
