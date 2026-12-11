//! Path-qualified callers (`module::Name`, `module::snake_name`) reach refs,
//! impact and hooks; a batch's cross-file links (imports and covering edges)
//! are settled by `Store::relink`; hook mentions count restricted records
//! only for a viewer their audience names.
mod support;

use rusqlite::params;
use se_atlas::query::{
    Answer, Target,
    hooks::hooks,
    impact::{ImpactRequest, impact},
    refs::{RefsRequest, refs},
};
use se_types::{AgentId, HumanId, code::AtlasPrincipal};
use support::{TestRepo, TestResult};

const LIB: &str = "pub mod app;\npub mod reader;\n";
const READER: &str = "pub struct QueryReader;\npub fn open_store() {}\n";
const APP: &str = "use crate::reader;\n\npub fn run() {\n    let _ = reader::QueryReader;\n    reader::open_store();\n}\n";

/// Each referencing file with its reference lines.
type RefLines = Vec<(String, Vec<u32>)>;

fn ref_paths(repo: &TestRepo, name: &str) -> Result<RefLines, Box<dyn std::error::Error>> {
    let Answer::Found(found) = refs(
        &repo.reader()?,
        &repo.root,
        &RefsRequest::new(Target::Symbol(name.into())),
    )?
    else {
        return Err(format!("{name} must resolve").into());
    };
    Ok(found
        .groups
        .into_iter()
        .map(|group| {
            (
                group.path,
                group.lines.iter().map(|line| line.line).collect(),
            )
        })
        .collect())
}

#[test]
fn qualified_callers_reach_refs_impact_and_hooks() -> TestResult {
    let repo = TestRepo::build(
        "qualified",
        &[
            ("src/lib.rs", LIB),
            ("src/reader.rs", READER),
            ("src/app.rs", APP),
        ],
    )?;
    // CamelCase and snake_case names, each written only behind `reader::`.
    assert_eq!(
        ref_paths(&repo, "QueryReader")?,
        [("src/app.rs".to_owned(), vec![4])]
    );
    assert_eq!(
        ref_paths(&repo, "open_store")?,
        [("src/app.rs".to_owned(), vec![5])]
    );
    let reader = repo.reader()?;
    for name in ["QueryReader", "open_store"] {
        let Answer::Found(found) =
            impact(&reader, &ImpactRequest::new(Target::Symbol(name.into())))?
        else {
            return Err(format!("impact of {name} must resolve").into());
        };
        let callers: Vec<&str> = found
            .callers
            .items
            .iter()
            .map(|c| c.path.as_str())
            .collect();
        assert!(callers.contains(&"src/app.rs"), "{name}: {callers:?}");
        let Answer::Found(found) = hooks(&reader, &Target::Symbol(name.into()), None)? else {
            return Err(format!("hooks of {name} must resolve").into());
        };
        assert_eq!(found.importers.items, ["src/app.rs"], "{name}");
    }
    Ok(())
}

/// `(importer, target)` paths of every resolved import.
fn resolved(repo: &TestRepo) -> rusqlite::Result<Vec<(String, Option<String>)>> {
    let mut select = repo.store.connection().prepare(
        "SELECT f.path, t.path FROM imp i JOIN files f ON f.id = i.file
         LEFT JOIN files t ON t.id = i.target_file ORDER BY f.path, i.spelling",
    )?;
    let rows = select.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

/// `(test, target, via_helper)` paths of every covering edge.
fn covers(repo: &TestRepo) -> rusqlite::Result<Vec<(String, String, bool)>> {
    let mut select = repo.store.connection().prepare(
        "SELECT t.path, f.path, c.via_helper FROM covers c JOIN files t ON t.id = c.test_file
         JOIN files f ON f.id = c.target_file ORDER BY t.path, f.path",
    )?;
    let rows = select.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    rows.collect()
}

fn pair(importer: &str, target: Option<&str>) -> (String, Option<String>) {
    (importer.to_owned(), target.map(str::to_owned))
}

fn edge(test: &str, target: &str, via_helper: bool) -> (String, String, bool) {
    (test.to_owned(), target.to_owned(), via_helper)
}

#[test]
fn relink_resolves_an_import_written_before_its_target() -> TestResult {
    let mut repo = TestRepo::build("relink-order", &[("src/main.js", "main();\n")])?;
    // One batch in path order: the importer is written before its target.
    repo.edit("src/a.js", "import { b } from './b.js';\nb();\n")?;
    repo.edit("src/b.js", "export function b() {}\n")?;
    repo.edit("src/b.test.js", "describe('b', () => {});\n")?;
    assert_eq!(resolved(&repo)?, [pair("src/a.js", None)]);
    repo.store.relink(&repo.resolver)?;
    assert_eq!(resolved(&repo)?, [pair("src/a.js", Some("src/b.js"))]);
    // The name-convention test was written after its subject, so it already
    // covers it; relinking twice changes nothing.
    assert_eq!(covers(&repo)?, [edge("src/b.test.js", "src/b.js", false)]);
    repo.store.relink(&repo.resolver)?;
    assert_eq!(resolved(&repo)?, [pair("src/a.js", Some("src/b.js"))]);
    Ok(())
}

#[test]
fn relink_restores_links_after_an_atomic_save() -> TestResult {
    let mut repo = TestRepo::build(
        "relink-atomic",
        &[
            ("src/a.js", "import { b } from './b.js';\nb();\n"),
            ("src/b.js", "export function b() {}\n"),
            ("test/b.test.js", "import { b } from '../src/b.js';\nb();\n"),
            ("test/name.test.js", "describe('name', () => {});\n"),
            ("test/name.js", "export const name = 1;\n"),
        ],
    )?;
    let before = (resolved(&repo)?, covers(&repo)?);
    assert!(
        before
            .1
            .contains(&edge("test/b.test.js", "src/b.js", false))
    );
    // An editor's atomic save: the file goes away, then a new one appears.
    repo.remove_and_index("src/b.js")?;
    repo.edit("src/b.js", "export function b() { return 2; }\n")?;
    repo.remove_and_index("test/name.js")?;
    repo.edit("test/name.js", "export const name = 2;\n")?;
    assert!(resolved(&repo)?.contains(&pair("src/a.js", None)));
    assert!(!covers(&repo)?.contains(&edge("test/b.test.js", "src/b.js", false)));
    assert!(!covers(&repo)?.contains(&edge("test/name.test.js", "test/name.js", false)));
    repo.store.relink(&repo.resolver)?;
    assert_eq!((resolved(&repo)?, covers(&repo)?), before);
    Ok(())
}

#[test]
fn relink_refreshes_covers_through_an_edited_helper() -> TestResult {
    let mut repo = TestRepo::build(
        "relink-helper",
        &[
            ("src/core.js", "export function core() {}\n"),
            ("src/other.js", "export function other() {}\n"),
            ("test/helper.js", "export { core } from '../src/core.js';\n"),
            (
                "test/via.test.js",
                "import { core } from './helper.js';\ncore();\n",
            ),
        ],
    )?;
    assert!(covers(&repo)?.contains(&edge("test/via.test.js", "src/core.js", true)));
    repo.edit(
        "test/helper.js",
        "export { other } from '../src/other.js';\n",
    )?;
    // The test's own edges were computed from the helper it imported then.
    assert!(covers(&repo)?.contains(&edge("test/via.test.js", "src/core.js", true)));
    repo.store.relink(&repo.resolver)?;
    let edges = covers(&repo)?;
    assert!(
        edges.contains(&edge("test/via.test.js", "src/other.js", true)),
        "{edges:?}"
    );
    assert!(
        !edges.contains(&edge("test/via.test.js", "src/core.js", true)),
        "{edges:?}"
    );
    Ok(())
}

#[test]
fn hook_mentions_count_restricted_records_only_for_their_audience() -> TestResult {
    let repo = TestRepo::build("hook-audience", &[("src/door.rs", "pub fn scan() {}\n")])?;
    let conn = repo.store.connection();
    let key: Vec<u8> = conn.query_row(
        "SELECT key FROM files WHERE path='src/door.rs'",
        [],
        |row| row.get(0),
    )?;
    let agent = |n| AgentId::from_parts(n, [1; 10]).map(AtlasPrincipal::Agent);
    let (seat, other, stranger) = (agent(1)?, agent(2)?, agent(3)?);
    let records: [(&str, &str, Option<Vec<u8>>); 4] = [
        ("project", "project", None),
        (
            "mine",
            "restricted",
            Some(serde_json::to_vec(&[&seat, &other])?),
        ),
        ("theirs", "restricted", Some(serde_json::to_vec(&[&other])?)),
        ("unknown", "restricted", None),
    ];
    for (id, visibility, audience) in records {
        conn.execute(
            "INSERT INTO records(record_id, kind, occurred_unix_ms, title, source_event,
               visibility, audience) VALUES (?1, 'message', 1, 't', ?1, ?2, ?3)",
            params![id, visibility, audience],
        )?;
        conn.execute(
            "INSERT INTO mentions(source_kind, source_id, target_kind, target_key, accuracy)
             VALUES ('record', last_insert_rowid(), 'file', ?1, 'exact')",
            params![key],
        )?;
    }
    let reader = repo.reader()?;
    let target = Target::File("src/door.rs".into());
    let count = |viewer: Option<&AtlasPrincipal>| -> Result<usize, Box<dyn std::error::Error>> {
        match hooks(&reader, &target, viewer)? {
            Answer::Found(found) => Ok(found.mentions),
            _ => Err("the file must resolve".into()),
        }
    };
    assert_eq!(count(None)?, 1);
    assert_eq!(count(Some(&seat))?, 2);
    assert_eq!(count(Some(&other))?, 3);
    assert_eq!(count(Some(&stranger))?, 1);
    assert_eq!(count(Some(&AtlasPrincipal::Guest))?, 1);
    // The owner reads the whole project, as core's read policy has it.
    let owner = AtlasPrincipal::Human(HumanId::from_parts(4, [1; 10])?);
    assert_eq!(count(Some(&owner))?, 4);
    Ok(())
}
