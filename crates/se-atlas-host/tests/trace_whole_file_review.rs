//! A trace of a whole file or type, as `se atlas calls PATH` asks for it.
mod support;

use se_types::{
    Read,
    code::{AtlasTarget, QueryText, TraceQuery},
};
use support::{LiveRoot, SETTLE_TIMEOUT, STOP_TIMEOUT, TestResult, budget, wait_current};

/// The functions asked about are never cut, so with some two hundred of them
/// the answer is refused for its size, whatever it found.
#[test]
fn a_file_of_two_hundred_functions_gets_an_answer_within_the_default_budget() -> TestResult {
    let text: String = (0..200)
        .map(|at| format!("export function handleRequest{at}(a: string) {{ return a }}\n"))
        .collect();
    let mut live = LiveRoot::start("trace-whole-file", &[("src/many.ts", &text)])?;
    let root = live.root()?;
    let _ = wait_current(root, SETTLE_TIMEOUT)?;
    let whole = || -> Result<_, Box<dyn std::error::Error>> {
        Ok(Some(AtlasTarget::Auto(QueryText::new("src/many.ts")?)))
    };
    let mut refused = Vec::new();
    for (from, to) in [(whole()?, None), (None, whole()?)] {
        let callers = to.is_some();
        let answer = root.trace(&TraceQuery {
            from,
            to,
            depth: 2,
            budget: budget(200, 16_384)?,
        });
        match answer {
            Ok(answer) => assert!(matches!(answer.data, Read::Present { .. })),
            Err(error) => refused.push(format!("callers={callers}: {error}")),
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    live.stop(STOP_TIMEOUT)
}
