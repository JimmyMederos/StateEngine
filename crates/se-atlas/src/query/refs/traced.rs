//! The lines that use a function, from its traced calls, a page at a time.
use super::{
    DEFAULT_LIMIT, MAX_LIMIT, RefAccuracy, RefGroup, RefLine, Refs, RefsRequest, TargetOf,
    page_limit, proven,
};
use crate::{
    index::{Result, custody::IndexSourceRoot, extract::SymbolKind, store::ReadSnapshot},
    query::{
        SymbolRef,
        trace::{self, Used},
        unfollowed,
    },
    search::{Budget, stop},
};
use std::{
    rc::Rc,
    time::{Duration, Instant},
};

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
    let uses = trace::uses(snapshot, root, target.symbols(), (&clock, &last, &more))?;
    let reads = uses.reads;
    let out = Refs {
        name: target
            .symbols()
            .first()
            .map_or(String::new(), |s| s.name.clone()),
        definitions: target.symbols().to_vec(),
        definitions_capped: target.capped(),
        candidates: reads.read + reads.unread + reads.unreadable + reads.refused,
        files_read: reads.read,
        files_refused: reads.refused,
        files_read_failed: reads.unreadable,
        files_partly_read: reads.partly,
        traversal_truncated: reads.unread > 0,
        ..Refs::default()
    };
    listed(out, target, uses, request, 0)
}

/// Tell in `out`, which holds the uses of `target` found in text, how many
/// lines say its name; with none certain among them, list those too. So are
/// the calls of a method on something of unknown type, which may be another's.
/// Groups before `past` were listed from elsewhere.
pub(super) fn said(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    target: &TargetOf,
    mut out: Refs,
    request: &RefsRequest,
    past: usize,
    budget: &Budget,
) -> Result<Refs> {
    let mut told = trace::Certain::default();
    for group in out.groups.iter().filter(|group| proven(group)) {
        let path: Rc<str> = Rc::from(&*group.path);
        told.1 = true;
        (told.0).extend(group.lines.iter().map(|line| (Rc::clone(&path), line.line)));
    }
    let mut uses = trace::by_name(snapshot, root, target, &told, budget)?;
    let method = |symbol: &SymbolRef| symbol.kind == Some(SymbolKind::Method);
    if told.1 && (out.next_cursor.is_some() || !target.symbols().iter().all(method)) {
        out.count(&uses);
        return Ok(out);
    }
    uses.lines.retain(|used| {
        let mut same = out.groups.iter().filter(|group| *group.path == *used.path);
        !same.any(|group| group.lines.iter().any(|line| line.line == used.line))
    });
    listed(out, target, uses, request, past)
}

/// Put the page of `uses` that `request` asks for in `out`.
fn listed(
    mut out: Refs,
    target: &TargetOf,
    mut uses: trace::Uses<'_>,
    request: &RefsRequest,
    past: usize,
) -> Result<Refs> {
    let several = target.files().len() > 1;
    let mut groups: Vec<RefGroup> = Vec::new();
    let kept = |used: &&Used| request.kinds.is_empty() || request.kinds.contains(&used.kind);
    let loose = uses.lines.iter().filter(kept).filter(|used| !used.certain);
    out.loose = loose.count();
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
                at: past + groups.len(),
                path: used.path.to_string(),
                accuracy,
                definition,
                first: 0,
                lines: vec![line],
            }),
        }
    }
    out.imported_candidates += groups.iter().filter(|group| proven(group)).count();
    out.count(&uses);
    out.type_read = uses.type_read.take();
    out.deadline_reached |= uses.late;
    if groups.is_empty() && out.groups.is_empty() && out.loose == 0 {
        out.unfollowed = unfollowed(target.files());
    }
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
    /// Take over how many lines say the name.
    fn count(&mut self, uses: &trace::Uses<'_>) {
        let lines = uses.said.count;
        if uses.settled {
            let some = lines.left > 0 || lines.cut;
            self.said = some.then_some((lines.total as u64, lines.cut));
            if lines.cut {
                self.deadline_reached |= !lines.names_cut;
            }
        } else {
            self.loose = self.loose.max(lines.left);
            self.deadline_reached |= lines.cut && !lines.names_cut;
        }
        self.open = if lines.cut {
            lines.open.max(1)
        } else {
            lines.open
        };
    }

    /// Keep the lines of `groups` the request's page holds, and where the
    /// next one starts.
    fn keep_page(&mut self, groups: Vec<RefGroup>, request: &RefsRequest) {
        let mut room = page_limit(request.limit, DEFAULT_LIMIT, MAX_LIMIT);
        let start = request.cursor.unwrap_or(0);
        for mut group in groups.into_iter().skip_while(|group| group.at < start) {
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
