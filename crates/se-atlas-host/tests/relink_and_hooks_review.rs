//! The live engine settles a batch's cross-file links: an importer written
//! before its target reaches impact and the edit hook once both are indexed.
//! A hook read bounded by a deadline never leaves a pooled reader interrupted.
//! A relink that keeps failing backs off and is reported, never spun on.
mod support;

use rusqlite::Connection;
use se_atlas_host::service::HookRead;
use se_types::code::{AtlasPrincipal, AtlasText, CoverageReason, IndexState};
use std::time::{Duration, Instant};
use support::*;

#[test]
fn an_import_written_before_its_target_reaches_impact_and_hooks() -> TestResult {
    let mut live = LiveRoot::start("relink-live", &[("src/main.js", "main();\n")])?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;
    live.repo
        .write("src/a.js", "import { linked } from './b.js';\nlinked();\n")?;
    live.repo
        .write("src/b.js", "export function linked() {}\n")?;
    let dependents = wait_until(
        SETTLE_TIMEOUT,
        "src/a.js as a dependent of src/b.js",
        || {
            let answer = live
                .root()?
                .impact(&impact_query("src/b.js")?, &DenyAllRecords)?;
            // Not yet indexed: keep waiting.
            let Ok(impact) = present(answer.data) else {
                return Ok(None);
            };
            let paths: Vec<String> = impact
                .dependents
                .iter()
                .map(|d| d.pointer.path.as_str().to_owned())
                .collect();
            Ok(paths.contains(&"src/a.js".to_owned()).then_some(paths))
        },
    )?;
    assert_eq!(dependents, ["src/a.js"]);
    let viewer = AtlasPrincipal::Agent(agent_id(1)?);
    let later = Instant::now() + Duration::from_secs(30);
    let found = live
        .root()?
        .hook_symbol("linked", &HookRead::new(viewer.clone(), later))?
        .ok_or("the symbol must resolve")?;
    assert_eq!(found.callers, ["src/a.js"]);
    // A read at a passed deadline is cut short or ends alone; either way
    // the pooled reader keeps no interrupt, so the next hook answers.
    let passed = HookRead::new(viewer.clone(), Instant::now());
    for _ in 0..3 {
        let _ = live.root()?.hook_symbol("linked", &passed);
        let again = live
            .root()?
            .hook_symbol("linked", &HookRead::new(viewer.clone(), later))?;
        assert_eq!(
            again.map(|found| found.callers),
            Some(vec!["src/a.js".to_owned()])
        );
    }
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_persistent_relink_failure_is_reported_without_a_reconcile_loop() -> TestResult {
    let mut live = LiveRoot::start("relink-backoff", &[("src/main.js", "main();\n")])?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;
    // An import row no update writes makes every relink fail.
    let corrupt = Connection::open(epoch_db_path(live.state.path())?)?;
    corrupt.execute(
        "INSERT INTO imp(file, spelling, kind) SELECT id, './gone.js', 99 FROM files",
        [],
    )?;
    live.repo.write("src/new.js", "fresh();\n")?;
    let reported = wait_until(SETTLE_TIMEOUT, "a Partial relink report", || {
        let summary = live.root()?.summary()?;
        Ok(matches!(summary.state, IndexState::Partial { .. }).then_some(summary))
    })?;
    assert!(format!("{:?}", reported.state).contains("cross-file links"));
    assert_eq!(reported.coverage.stale_files, 0, "no change was lost");
    // A lost-work loop would hold the root in Updating and reconcile on
    // every debounce; a backoff leaves it quiet and Partial.
    let watch_until = Instant::now() + Duration::from_millis(600);
    while Instant::now() < watch_until {
        let summary = live.root()?.summary()?;
        assert!(matches!(summary.state, IndexState::Partial { .. }));
        assert!(
            summary
                .coverage
                .reasons
                .contains(&CoverageReason::StaleSnapshot)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    corrupt.execute("DELETE FROM imp WHERE kind = 99", [])?;
    live.repo.write("src/later.js", "later();\n")?;
    let _ = wait_current(live.root()?, SETTLE_TIMEOUT)?;
    live.stop(STOP_TIMEOUT)
}
