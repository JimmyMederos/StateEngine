//! Traces that run far past their deadline. Nothing stops such a trace, so
//! it goes on after the client gave up, and a few of them take every reader
//! the host has. Each repository is small and could be somebody's code.
mod support;

use se_atlas::query::{
    Target,
    trace::{DEFAULT_DEADLINE, TraceRequest, trace},
};
use std::time::{Duration, Instant};
use support::{TestRepo, TestResult};

/// Several times the deadline.
const PATIENCE: Duration = Duration::from_secs(3);

/// How long this thread has run, waiting for its turn left out, so that a
/// busy machine alone never fails a test. `None` where that is not told.
fn at_work() -> Option<Duration> {
    let told = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = told.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanos))
}

/// How long the trace took, against [`PATIENCE`].
fn in_time(files: &[(&str, &str)], from: Option<&str>, to: Option<&str>) -> TestResult {
    let repo = TestRepo::build("trace-deadline", files)?;
    let end = |name: Option<&str>| name.map(|name| Target::Auto(name.to_owned()));
    let request = TraceRequest {
        from: end(from),
        to: end(to),
        depth: 1,
        deadline: DEFAULT_DEADLINE,
    };
    let reader = repo.reader()?;
    let (start, before) = (Instant::now(), at_work());
    let _ = trace(&reader, &repo.root, &request)?;
    let took = match (before, at_work()) {
        (Some(before), Some(now)) => now.saturating_sub(before),
        _ => start.elapsed(),
    };
    assert!(took < PATIENCE, "{took:?} for {DEFAULT_DEADLINE:?} allowed");
    Ok(())
}

/// `namespace` and `submodule_within` walk every path between the files.
#[test]
fn nine_barrels_that_export_each_other_keep_to_the_deadline() -> TestResult {
    const BARRELS: usize = 9;
    let mut files: Vec<(String, String)> = (0..BARRELS)
        .map(|at| {
            let others = (0..BARRELS).filter(|other| *other != at);
            let exports: String = others
                .map(|other| format!("export * from './b{other}'\n"))
                .collect();
            (
                format!("b{at}.ts"),
                format!("{exports}export const own{at} = 1\n"),
            )
        })
        .collect();
    files.push((
        "use.ts".to_owned(),
        "import { Missing } from './b0'\nexport function top() { return Missing.go() }\nexport function go() { return 1 }\n".to_owned(),
    ));
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    in_time(&files, Some("top"), None)
}

#[test]
fn a_python_test_of_two_thousand_asserts_keeps_to_the_deadline() -> TestResult {
    let asserts: String = (0..2_000)
        .map(|at| format!("    assert leaf({at}) == {at}\n"))
        .collect();
    let text = format!("def leaf(x):\n    return x\ndef top():\n{asserts}");
    in_time(&[("t.py", &text)], None, Some("leaf"))
}

#[test]
fn a_rust_function_with_eight_thousand_calls_keeps_to_the_deadline() -> TestResult {
    let calls: String = (0..8_000)
        .map(|at| format!("    let v{at} = leaf(1);\n"))
        .collect();
    let text = format!("fn leaf(x: u8) -> u8 {{ x }}\nfn top() {{\n{calls}}}\n");
    let files = [
        ("Cargo.toml", "[package]\nname = \"app\"\n"),
        ("src/lib.rs", text.as_str()),
    ];
    in_time(&files, None, Some("leaf"))
}

#[test]
fn one_very_long_member_chain_keeps_to_the_deadline() -> TestResult {
    let short: String = (0..80).map(|at| format!("// line {at}\n")).collect();
    let chain = vec!["a"; 20_000].join(".");
    let text = format!("{short}export function top() {{\n  return {chain}\n}}\n");
    in_time(&[("a.ts", &text)], Some("top"), None)
}

#[test]
fn a_method_name_shared_by_a_thousand_classes_keeps_to_the_deadline() -> TestResult {
    let classes: String = (0..1_000)
        .map(|at| format!("class C{at}:\n    def handle(self, x):\n        return x\n"))
        .collect();
    let uses: String = (0..10_000)
        .map(|at| format!("    x.handle({at})\n"))
        .collect();
    let uses = format!("def top(x):\n{uses}");
    let files = [("d.py", classes.as_str()), ("u.py", uses.as_str())];
    in_time(&files, None, Some("d.py:2"))
}
