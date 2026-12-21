//! Same-file callers name real callers only: never the symbol's own impl
//! blocks, and nothing at all once the file moved on from the index.
mod support;

use se_atlas::query::{
    Answer, SAME_FILE_CALLERS, SameFileCallers, SymbolRef, Target, hooks::hooks, same_file_callers,
};
use std::time::{Duration, Instant};
use support::{TestRepo, TestResult};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn definitions(repo: &TestRepo, name: &str) -> Outcome<Vec<SymbolRef>> {
    match hooks(&repo.reader()?, &Target::Symbol(name.into()), None)? {
        Answer::Found(found) => Ok(found.definitions),
        other => Err(format!("{name} must resolve: {other:?}").into()),
    }
}

fn callers(repo: &TestRepo, name: &str, within: Duration) -> Outcome<SameFileCallers> {
    let definitions = definitions(repo, name)?;
    let deadline = Instant::now() + within;
    Ok(same_file_callers(
        &repo.reader()?,
        &repo.root,
        &definitions,
        deadline,
    )?)
}

const LONG: Duration = Duration::from_secs(30);

#[test]
fn a_type_is_never_its_own_caller_through_its_impl_blocks() -> TestResult {
    let repo = TestRepo::build(
        "own-impl",
        &[(
            "src/lib.rs",
            "pub struct Foo;\n\nimpl Foo {\n    pub fn new() -> Self {\n        Self\n    }\n}\n\nimpl Default for Foo {\n    fn default() -> Self {\n        Foo::new()\n    }\n}\n\npub fn use_foo() -> Foo {\n    Foo::new()\n}\n",
        )],
    )?;
    assert!(definitions(&repo, "Foo")?.len() > 1, "struct and impl");
    let found = callers(&repo, "Foo", LONG)?;
    assert_eq!(found.names, ["use_foo"]);
    assert!(found.complete);
    Ok(())
}

#[test]
fn a_file_edited_since_indexing_names_no_caller() -> TestResult {
    let text = "pub fn target() {}\n\npub fn first() {\n    target();\n}\n\npub fn second() {}\n";
    let mut repo = TestRepo::build("edited", &[("src/lib.rs", text)])?;
    let before = definitions(&repo, "target")?;
    assert_eq!(callers(&repo, "target", LONG)?.names, ["first"]);

    // Lines added above put the call at line 7, where `second` was indexed.
    let shifted = format!("{}{text}", "// moved\n".repeat(3));
    repo.repo.write("src/lib.rs", &shifted)?;
    assert_eq!(
        callers(&repo, "target", LONG)?,
        SameFileCallers::default(),
        "lines of one revision were read against spans of another"
    );

    repo.edit("src/lib.rs", &shifted)?;
    assert_eq!(callers(&repo, "target", LONG)?.names, ["first"]);
    // Definitions read before the reindex no longer match either side.
    let stale = same_file_callers(&repo.reader()?, &repo.root, &before, Instant::now() + LONG)?;
    assert_eq!(stale, SameFileCallers::default());
    Ok(())
}

#[test]
fn a_passed_deadline_or_a_full_list_is_never_complete() -> TestResult {
    let mut text = String::from("pub fn target() {}\n");
    for n in 0..SAME_FILE_CALLERS + 3 {
        text.push_str(&format!("pub fn call_{n}() {{ target() }}\n"));
    }
    let repo = TestRepo::build("capped", &[("src/lib.rs", &text)])?;
    let found = callers(&repo, "target", LONG)?;
    assert_eq!(found.names.len(), SAME_FILE_CALLERS);
    assert!(!found.complete);
    assert_eq!(
        callers(&repo, "target", Duration::ZERO)?,
        SameFileCallers::default()
    );
    Ok(())
}
