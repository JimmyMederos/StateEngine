//! The edit-time summary an agent hook shows before a file or symbol is
//! changed. It reads SQLite only, inside one snapshot, and never opens a
//! source file: importers that hold the name (`imp_target` intersected with
//! the name's postings), covering tests (`covers_target`), the latest index
//! changes, and how many records the viewer may see mention the target.
use super::{
    Answer, Section, SymbolRef, Target, TargetOf, WalkBounds, WalkStop,
    impact::{CoveringTest, RecentChange, cover_how, keys, recent_changes},
    importers, matched_scan_names, name_postings, symbol_importers,
    target::{FileRef, resolve_in},
};
use crate::index::{Result, store::Reader};
use rusqlite::params;
use se_types::code::AtlasPrincipal;
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
};

/// Importers and tests listed; the rest are counted.
pub const MAX_LISTED: usize = 10;

/// Latest timestamp an authorized record's actor touched the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordActivity {
    /// Serialized `AtlasActor` JSON stored on the record row.
    pub actor: String,
    pub at_unix_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hooks {
    pub files: Vec<FileRef>,
    /// The symbol definitions the target resolved to.
    pub definitions: Vec<SymbolRef>,
    /// The name has more definitions than `definitions` lists; see
    /// [`super::target::MAX_DEFINITIONS`].
    pub definitions_capped: bool,
    /// Paths of files importing a defining file (and, for a symbol,
    /// holding its name).
    pub importers: Section<String>,
    pub tests: Section<CoveringTest>,
    pub changes: Section<RecentChange>,
    /// Records that mention the defining files or symbols, each counted
    /// once: project-visible ones, and restricted ones `viewer` may read. Any
    /// other record is never counted, so this never reveals that one exists.
    pub mentions: usize,
    /// Subset of `mentions` whose record kind is `message`.
    pub message_mentions: usize,
    /// Newest touch per distinct actor across authorized mentioning records,
    /// newest first. Restricted records outside `viewer`'s audience are omitted.
    pub activity: Vec<RecordActivity>,
}

/// Summarise the target for an edit hook, for `viewer`, or for `None` to count
/// only project-visible records.
pub fn hooks(
    reader: &Reader,
    target: &Target,
    viewer: Option<&AtlasPrincipal>,
) -> Result<Answer<Hooks>> {
    let snapshot = reader.snapshot()?;
    let target = match Answer::unresolved(resolve_in(&snapshot, target)?) {
        Ok(target) => target,
        Err(answer) => return Ok(answer),
    };
    let conn = snapshot.connection();
    let mut postings_cache: HashMap<String, HashSet<i64>> = HashMap::new();
    if let Some(sym) = target.symbols().first() {
        postings_cache.insert(sym.name.to_lowercase(), name_postings(&snapshot, &target)?);
    }
    let mut path_of = conn.prepare_cached("SELECT path FROM files WHERE id=?1")?;
    let mut importer_ids = Vec::new();
    let mut walk_stop = WalkStop::default();
    // A defining file is never listed as an importer of another one.
    let mut seen: HashSet<i64> = target.files().iter().map(|file| file.id).collect();
    match target.symbols().first() {
        None => {
            for file in target.files() {
                let (imps, stop) = importers(&snapshot, file.id, WalkBounds::new(None))?;
                walk_stop.merge(stop);
                for importer in imps {
                    if seen.insert(importer) {
                        importer_ids.push(importer);
                    }
                }
            }
        }
        Some(sym) => {
            for file in target.files() {
                let (sym_imps, stop) =
                    symbol_importers(&snapshot, file.id, &sym.name, WalkBounds::new(None))?;
                walk_stop.merge(stop);
                for (importer, matches) in sym_imps {
                    if seen.contains(&importer) {
                        continue;
                    }
                    let matched =
                        matched_scan_names(&snapshot, &mut postings_cache, importer, &matches)?;
                    if !matched.is_empty() && seen.insert(importer) {
                        importer_ids.push(importer);
                    }
                }
            }
        }
    }
    let more = importer_ids.len().saturating_sub(MAX_LISTED);
    let mut listed = Vec::new();
    for file in importer_ids.into_iter().take(MAX_LISTED) {
        listed.push(path_of.query_row([file], |row| row.get(0))?);
    }
    let mut covers = conn.prepare_cached(
        "SELECT f.path, c.how, c.via_helper FROM covers c JOIN files f ON f.id = c.test_file
         WHERE c.target_file=?1 ORDER BY c.how, c.via_helper, f.path",
    )?;
    let mut tests = Vec::new();
    let mut test_paths = HashSet::new();
    for file in target.files() {
        let rows = covers.query_map([file.id], |row| {
            Ok(CoveringTest {
                path: row.get(0)?,
                how: cover_how(row.get(1)?),
                names_target: false,
                via_helper: row.get(2)?,
                chain: Vec::new(),
                definition: None,
            })
        })?;
        for row in rows {
            let test = row?;
            if test_paths.insert(test.path.clone()) {
                tests.push(test);
            }
        }
    }
    let (mentions, message_mentions, activity) = mention_summary(conn, &target, viewer)?;
    Ok(Answer::Found(Hooks {
        files: target.files().into_iter().cloned().collect(),
        definitions: target.symbols().to_vec(),
        definitions_capped: target.capped(),
        importers: Section {
            items: listed,
            more,
            more_is_floor: walk_stop.truncated || walk_stop.deadline_reached,
        },
        tests: Section::capped(tests, MAX_LISTED),
        changes: recent_changes(&snapshot, &target)?,
        mentions,
        message_mentions,
        activity,
    }))
}

fn mention_summary(
    conn: &rusqlite::Connection,
    target: &TargetOf,
    viewer: Option<&AtlasPrincipal>,
) -> Result<(usize, usize, Vec<RecordActivity>)> {
    let mut select = conn.prepare_cached(
        "SELECT m.source_id, r.kind, r.actor, r.occurred_unix_ms, r.visibility='project', r.audience
         FROM mentions m
         JOIN records r ON r.id = m.source_id
         WHERE m.target_kind=?1 AND m.target_key=?2 AND m.source_kind='record'",
    )?;
    let mut records = HashSet::new();
    let mut message_mentions = 0usize;
    let mut latest_by_actor: HashMap<String, i64> = HashMap::new();
    for (kind, key) in keys(target) {
        let rows = select.query_map(params![kind, key], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, bool>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
            ))
        })?;
        for row in rows {
            let (record, record_kind, actor, at_unix_ms, project, audience) = row?;
            if (project || may_read(audience.as_deref(), viewer)) && records.insert(record) {
                if record_kind == "message" {
                    message_mentions += 1;
                }
                if let Some(actor) = actor {
                    latest_by_actor
                        .entry(actor)
                        .and_modify(|ts| *ts = (*ts).max(at_unix_ms))
                        .or_insert(at_unix_ms);
                }
            }
        }
    }
    let mut activity: Vec<RecordActivity> = latest_by_actor
        .into_iter()
        .map(|(actor, at_unix_ms)| RecordActivity { actor, at_unix_ms })
        .collect();
    activity
        .sort_by(|a, b| (Reverse(a.at_unix_ms), &a.actor).cmp(&(Reverse(b.at_unix_ms), &b.actor)));
    activity.truncate(MAX_LISTED);
    Ok((records.len(), message_mentions, activity))
}

/// Whether `viewer` may read a restricted record, as core's read policy has
/// it: the owner reads the whole project, an agent what its audience hint
/// names (a missing or unreadable one names no one), others nothing.
fn may_read(audience: Option<&[u8]>, viewer: Option<&AtlasPrincipal>) -> bool {
    match viewer {
        Some(AtlasPrincipal::Human(_)) => true,
        Some(viewer @ AtlasPrincipal::Agent(_)) => audience
            .and_then(|keys| serde_json::from_slice::<Vec<AtlasPrincipal>>(keys).ok())
            .is_some_and(|keys| keys.contains(viewer)),
        Some(AtlasPrincipal::Guest | AtlasPrincipal::Remote(_)) | None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::fixture::{Repo, TestResult};

    #[test]
    fn hooks_answer_from_the_index_with_no_source_left() -> TestResult {
        let repo = Repo::build(&[
            ("src/door.js", "export function scan() {}\n"),
            (
                "src/user.js",
                "import { scan } from './door.js';\nscan();\n",
            ),
            ("src/other.js", "import './door.js';\n"),
            (
                "test/door.test.js",
                "import { scan } from '../src/door.js';\nscan();\n",
            ),
        ])?;
        repo.delete_sources()?;
        let reader = repo.reader()?;
        let Answer::Found(file) = hooks(&reader, &Target::Auto("src/door.js".into()), None)? else {
            return Err("the file must resolve".into());
        };
        let importers = ["src/other.js", "src/user.js", "test/door.test.js"];
        assert_eq!(file.importers.items, importers);
        assert_eq!(file.tests.items.len(), 1);
        assert_eq!(file.tests.items[0].path, "test/door.test.js");
        let Answer::Found(symbol) = hooks(&reader, &Target::Auto("scan".into()), None)? else {
            return Err("the symbol must resolve".into());
        };
        let names: Vec<&str> = symbol.definitions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["scan"]);
        assert_eq!(symbol.importers.items, ["src/user.js", "test/door.test.js"]);
        Ok(())
    }
}
