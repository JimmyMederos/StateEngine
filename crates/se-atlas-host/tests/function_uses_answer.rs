#![cfg(feature = "listener")]
//! What an answer about a function says of its users when it cannot settle
//! them: how many lines may use it, or why it cannot tell, never "none".

mod support;

use se_atlas_host::atlas_queries::{Surface, compact, execute};
use se_core::ops::{AnyOutput, AtlasInspect, AtlasOptions, AtlasRead, AtlasRefs, AtlasTrace};
use se_types::code::{AtlasFormat, AtlasPrincipal, AtlasTarget, QueryBudget, QueryText, RefsQuery};
use std::time::Duration;
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn options() -> AtlasOptions {
    AtlasOptions {
        root: None,
        cursor: None,
        limit: None,
        byte_budget: 16384,
        format: AtlasFormat::Compact,
        explain: false,
        require_complete: false,
    }
}

fn run(live: &LiveRoot, read: &AtlasRead) -> Outcome<AnyOutput> {
    let guest = AtlasPrincipal::Guest;
    Ok(execute(live.root()?, read, &DenyAllRecords, &guest)?)
}

fn asked(live: &LiveRoot, target: &str) -> Outcome<AnyOutput> {
    let input = AtlasInspect {
        target: AtlasTarget::Auto(QueryText::new(target)?),
        section: None,
        include_body: true,
        options: options(),
    };
    run(live, &AtlasRead::Inspect(input))
}

fn text(output: &AnyOutput) -> Outcome<String> {
    compact(output, 16384 - 256, false, Surface::Cli)?.ok_or_else(|| "no compact text".into())
}

#[test]
fn a_function_nobody_calls_by_name_still_shows_or_counts_its_uses() -> TestResult {
    let mut live = LiveRoot::start(
        "function-uses-answer",
        &[
            (
                "src/lib.rs",
                concat!(
                    "pub fn double(n: u32) -> u32 { n * 2 }\n",
                    "pub fn all(list: &[u32]) -> Vec<u32> {\n",
                    "    list.iter().copied().map(double).collect()\n",
                    "}\n",
                    "pub fn idle() {}\n",
                ),
            ),
            (
                "web/store.ts",
                "export class Store { persist() { return 1; } tilt() {} shift() {} }\n",
            ),
            (
                "web/app.ts",
                "export function go(box) {\n  const kept = box.persist;\n  return kept;\n}\nexport const slide = (box) => box.shift();\n",
            ),
            (
                "web/app.test.ts",
                "it('tilts', (box) => {\n  box.tilt();\n  box.shift();\n});\n",
            ),
            (
                "tools/run.lua",
                "function warm_up()\n  return 1\nend\nwarm_up()\n",
            ),
            ("tools/more.lua", "warm_up()\n"),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    // Only handed on as a value.
    let value = text(&asked(&live, "double")?)?;
    assert!(value.contains("# used by 1 line in 1 file\n"), "{value}");
    assert!(value.contains("L3 "), "{value}");
    // Named without a call, on something of an unknown type.
    let named = text(&asked(&live, "Store.persist")?)?;
    assert!(
        named.contains("# no certain uses; 1 line may be one\n"),
        "{named}"
    );
    assert!(named.contains("maybe, 1 line "), "{named}");
    assert!(named.contains("const kept = box.persist;"), "{named}");
    // The only line that may use it is a test's.
    let tested = text(&asked(&live, "Store.tilt")?)?;
    assert!(
        tested.contains("# no uses found outside tests\n"),
        "{tested}"
    );
    assert!(tested.contains("maybe, 1 line "), "{tested}");
    assert!(tested.contains("box.tilt();"), "{tested}");
    // The headline counts the lines the list below it holds.
    let both = text(&asked(&live, "Store.shift")?)?;
    assert!(
        both.contains("# no certain uses; 2 lines may be\n"),
        "{both}"
    );
    assert!(both.contains("maybe, 2 lines "), "{both}");
    // A language whose calls are matched by name.
    let matched = text(&asked(&live, "warm_up")?)?;
    assert!(!matched.contains("no uses found"), "{matched}");
    assert!(matched.contains("tools/more.lua"), "{matched}");
    // Nothing uses it, and everything was read.
    let idle = text(&asked(&live, "idle")?)?;
    assert!(idle.contains("# no uses found\n"), "{idle}");
    live.stop(STOP_TIMEOUT)
}

/// `double` is called here and, as far as anyone can tell, by its name in a
/// module the index does not hold.
#[test]
fn lines_left_out_for_want_of_proof_are_counted_and_make_the_answer_incomplete() -> TestResult {
    let mut live = LiveRoot::start(
        "function-uses-untied",
        &[(
            "app.py",
            concat!(
                "import other\n",
                "def double(n):\n    return n * 2\n",
                "def four():\n    return double(2)\n",
                "def six():\n    return other.double(3)\n",
                "def lone():\n    return 1\n",
                "def far():\n    return other.lone()\n",
            ),
        )],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let refs = |target: &str| -> Outcome<AnyOutput> {
        let input = AtlasRefs {
            target: AtlasTarget::Auto(QueryText::new(target)?),
            kinds: Vec::new(),
            include_name_only: true,
            options: options(),
        };
        run(&live, &AtlasRead::Refs(input))
    };
    let callers = AtlasTrace {
        from: None,
        to: Some(Box::new(AtlasTarget::Auto(QueryText::new("lone")?))),
        depth: Some(1),
        options: options(),
    };
    let counted = "[1 more line says this name; not tied to it]\n";
    for (output, wanted) in [
        (asked(&live, "double")?, "# used by 1 line in 1 file\n"),
        (asked(&live, "double")?, counted),
        (refs("double")?, counted),
        // With nothing certain, the line itself is shown.
        (
            asked(&live, "lone")?,
            "# no certain uses; 1 line may be one\n",
        ),
        (refs("lone")?, "L11 "),
        (
            run(&live, &AtlasRead::Trace(callers.clone()))?,
            "no callers found for certain",
        ),
        (
            run(&live, &AtlasRead::Trace(callers))?,
            "left out: 1 place says the name",
        ),
    ] {
        let text = text(&output)?;
        assert!(text.contains(wanted), "{wanted}: {text}");
        assert_eq!(output.atlas_exit(true), Some(2), "{text}");
    }
    live.stop(STOP_TIMEOUT)
}

#[test]
fn an_answer_that_ran_out_of_time_says_it_cannot_tell() -> TestResult {
    let mut live = LiveRoot::start(
        "function-uses-late",
        &[(
            "src/lib.rs",
            "pub fn double(n: u32) -> u32 { n * 2 }\npub fn four() -> u32 { double(2) }\n",
        )],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let mut output = asked(&live, "double")?;
    let AnyOutput::AtlasInspect(inspected) = &mut output else {
        return Err("not an inspect answer".into());
    };
    inspected.value.refs = Some(
        live.root()?.refs(&RefsQuery {
            target: AtlasTarget::Auto(QueryText::new("double")?),
            kinds: Vec::new(),
            include_name_only: true,
            next: None,
            budget: QueryBudget {
                max_results: 200,
                max_bytes: 65_536,
                work: Duration::from_nanos(1),
            }
            .checked()?,
        })?,
    );
    let late = text(&output)?;
    assert!(
        late.contains("# cannot tell who uses it: not every file was read\n"),
        "{late}"
    );
    assert!(!late.contains("no uses found"), "{late}");
    live.stop(STOP_TIMEOUT)
}
