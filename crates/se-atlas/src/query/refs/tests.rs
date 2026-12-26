use super::*;
use crate::query::fixture::{Repo, TestResult};

#[test]
fn importers_are_read_before_name_only_files_under_the_scan_cap() -> TestResult {
    let noise: Vec<(String, String)> = (0..MAX_SCAN_FILES + 5)
        .map(|n| {
            let text = format!("new Run();\nexport const n{n} = 1;\n");
            (format!("a/noise{n:02}.js"), text)
        })
        .collect();
    let mut files: Vec<(&str, &str)> = noise
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    files.push(("lib/def.js", "export class Run {}\n"));
    files.push((
        "z/user.js",
        "import { Run } from '../lib/def.js';\nnew Run();\n",
    ));
    let repo = Repo::build(&files)?;
    let request = RefsRequest {
        deadline: Duration::from_secs(60),
        ..RefsRequest::new(Target::Symbol("Run".into()))
    };
    let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
        return Err("Run must resolve".into());
    };
    assert_eq!(found.candidates, MAX_SCAN_FILES + 7);
    assert_eq!(
        found.imported_candidates, 2,
        "the defining file and its importer"
    );
    let user = found.groups.iter().find(|group| group.path == "z/user.js");
    let user = user.ok_or("the importer must be read on the first page")?;
    assert_eq!(user.accuracy, RefAccuracy::ImportedFile);
    let lines: Vec<u32> = user.lines.iter().map(|line| line.line).collect();
    assert_eq!(lines, [1, 2]);
    assert_eq!(
        found.groups[0].path, "z/user.js",
        "the declaration is not a reference"
    );
    assert!(
        found.groups[1..]
            .iter()
            .all(|group| group.accuracy == RefAccuracy::NameOnly)
    );
    assert_eq!(found.files_read, MAX_SCAN_FILES);
    assert_eq!(found.next_cursor, Some(MAX_SCAN_FILES));
    Ok(())
}

#[test]
fn enclosing_symbols_read_from_the_same_snapshot_as_candidates() -> TestResult {
    let mut repo = Repo::build(&[
        ("src/def.rs", "pub fn target() {}\n"),
        (
            "src/caller.rs",
            "use crate::def::target;\nfn original_enclosing() {\n    target();\n}\n",
        ),
    ])?;
    let reader = repo.reader()?;
    let scan_root = IndexSourceRoot::open(repo.root.physical_root())?;
    let request = RefsRequest {
        deadline: Duration::from_secs(60),
        ..RefsRequest::new(Target::Symbol("target".into()))
    };
    let mut edit_error: Option<String> = None;
    let Answer::Found(found) = refs_with_hook(&reader, &scan_root, &request, || {
        if let Err(err) = repo.edit(
            "src/caller.rs",
            "use crate::def::target;\nfn mutated_generation_enclosing() {\n    target();\n}\n",
        ) {
            edit_error = Some(err.to_string());
        }
    })?
    else {
        return Err("target must resolve".into());
    };
    if let Some(err) = edit_error {
        return Err(err.into());
    }
    let caller = found
        .groups
        .iter()
        .find(|g| g.path == "src/caller.rs")
        .ok_or("src/caller.rs missing")?;
    let call = caller
        .lines
        .iter()
        .find(|l| l.line == 3)
        .ok_or("call line 3 missing")?;
    assert_eq!(
        call.enclosing.as_ref().map(|e| e.name.as_str()),
        Some("original_enclosing"),
        "enclosing symbol must come from the same snapshot as candidate lookup"
    );
    Ok(())
}

/// A common word stands in many files; the few that spell the name asked for
/// are counted, and an unfinished count is told from none.
#[test]
fn a_name_in_strings_is_found_among_many_files_or_said_to_be_cut_short() -> TestResult {
    let mut files: Vec<(String, String)> = (0..250)
        .map(|n| (format!("a/f{n:03}.js"), format!("const options = {n};\n")))
        .collect();
    let route = "export function OPTIONS() {}\n".to_owned();
    files.push(("lib/route.js".to_owned(), route));
    let named = "const allowed = \"GET, OPTIONS\";\n".to_owned();
    files.push(("z/server.js".to_owned(), named));
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, text)| (&**path, &**text))
        .collect();
    let repo = Repo::build(&files)?;
    let mut request = RefsRequest::new(Target::Auto("lib/route.js:1".into()));
    request.deadline = Duration::from_secs(60);
    let reader = repo.reader()?;
    let Answer::Found(found) = refs(&reader, &repo.root, &request)? else {
        return Err("OPTIONS must resolve".into());
    };
    let listed: Vec<&str> = found.groups.iter().map(|group| &*group.path).collect();
    assert_eq!(listed, ["z/server.js"], "{found:?}");
    assert_eq!((found.loose, found.deadline_reached), (1, false));
    let snapshot = reader.snapshot()?;
    let spent = Budget::start(Duration::ZERO);
    let told = trace::Certain::default();
    let Ok(target) = Answer::<()>::unresolved(resolve_in(&snapshot, &request.target)?) else {
        return Err("OPTIONS must resolve".into());
    };
    let cut = trace::by_name(&snapshot, &repo.root, &target, &told, &spent)?;
    assert_eq!((cut.said.count.left, cut.late), (0, true));
    Ok(())
}
