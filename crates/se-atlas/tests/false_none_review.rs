//! Answers that say "none" while a plain use is there.
mod support;

use se_atlas::{
    index::extract::SymbolKind,
    query::{
        Answer, Target,
        leftovers::{OldImports, leftovers},
        names::{Change, NameDelta},
        refs::{RefsRequest, refs},
    },
};
use std::time::{Duration, Instant};
use support::{TestRepo, TestResult};

/// `gofmt` writes a subtraction inside an index or an argument without
/// spaces, and the word list keeps `n-headerLen` as one word.
const GO: &[(&str, &str)] = &[
    ("go.mod", "module example.invalid/app\n"),
    (
        "svc/a.go",
        "package svc\n\nfunc headerLen() int { return 4 }\n",
    ),
    (
        "svc/b.go",
        "package svc\n\nfunc last(b []byte, n int) byte { return b[n-headerLen()] }\n",
    ),
];

#[test]
fn a_renamed_function_still_called_after_a_minus_sign_is_a_leftover() -> TestResult {
    let mut files = GO.to_vec();
    files[1].1 = "package svc\n\nfunc headLen() int { return 4 }\n";
    let repo = TestRepo::build("none-minus-leftover", &files)?;
    let delta = NameDelta {
        path: "svc/a.go".into(),
        name: "headerLen".into(),
        kind: SymbolKind::Function,
        container: None,
        private: false,
        default: false,
        change: Change::Removed,
    };
    let soon = Instant::now() + Duration::from_secs(20);
    let reader = repo.reader()?;
    let old = &mut OldImports::default();
    let found = leftovers(&reader, &repo.root, &delta, old, soon)?;
    assert!(
        found.code.lines == 1 || !found.complete,
        "said there is nothing left: {found:?}"
    );
    Ok(())
}

#[test]
fn a_function_called_after_a_minus_sign_has_a_reference() -> TestResult {
    let repo = TestRepo::build("none-minus-refs", GO)?;
    let request = RefsRequest::new(Target::Auto("headerLen".into()));
    let answer = refs(&repo.reader()?, &repo.root, &request)?;
    let Answer::Found(found) = answer else {
        return Err("headerLen did not resolve".into());
    };
    let lines: usize = found.groups.iter().map(|group| group.lines.len()).sum();
    assert_eq!(lines, 1, "{found:?}");
    Ok(())
}
