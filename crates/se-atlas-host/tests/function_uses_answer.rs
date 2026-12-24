#![cfg(feature = "listener")]
//! What an answer about a function says of its users when it cannot settle
//! them: how many lines may use it, or why it cannot tell, never "none".

mod support;

use se_atlas_host::atlas_queries::{Surface, compact};
use se_core::ops::{AnyOutput, AtlasInspect, AtlasOptions, AtlasRead, AtlasRefs, AtlasTrace};
use se_types::code::{
    AtlasFormat, AtlasPrincipal, AtlasTarget, CoverageReason, InspectSection, QueryBudget,
    QueryText, RefsQuery,
};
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
    assert!(named.contains("# no certain uses\n"), "{named}");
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
    // Only the list says how many there are.
    let both = text(&asked(&live, "Store.shift")?)?;
    assert!(both.contains("# no certain uses\n"), "{both}");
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
    let counted = "maybe, 1 line (the same name; nothing ties it to this definition):\n";
    for (output, wanted) in [
        (asked(&live, "double")?, "# used by 1 line in 1 file\n"),
        (asked(&live, "double")?, counted),
        (asked(&live, "double")?, "L7 "),
        (refs("double")?, counted),
        (refs("double")?, "L7 "),
        (asked(&live, "lone")?, "# no certain uses\n"),
        (asked(&live, "lone")?, counted),
        (refs("lone")?, "L11 "),
        (
            run(&live, &AtlasRead::Trace(callers.clone()))?,
            "no callers found for certain",
        ),
        (
            run(&live, &AtlasRead::Trace(callers))?,
            "[1 other line says this name, not tied to it]\n",
        ),
    ] {
        let text = text(&output)?;
        assert!(text.contains(wanted), "{wanted}: {text}");
        assert_eq!(output.atlas_exit(true), Some(2), "{text}");
    }
    live.stop(STOP_TIMEOUT)
}

/// The answer, had time run out once all that names `type_read` was read.
fn out_of_time(answer: AnyOutput, type_read: &str) -> Outcome<AnyOutput> {
    let AnyOutput::AtlasInspect(mut late) = answer else {
        return Err("not an inspect answer".into());
    };
    let found = late.value.refs.as_mut().ok_or("no uses")?;
    let page = serde_json::to_string(&found.data)?;
    let cut = page
        .replace("\"complete\":true", "\"complete\":false")
        .replace(
            r#"{"count":0,"reason":null}"#,
            r#"{"count":null,"reason":"source-incomplete"}"#,
        );
    found.data = serde_json::from_str(&cut)?;
    let coverage = &mut found.index.coverage;
    coverage.type_read = Some((type_read.to_owned(), 0));
    coverage.reasons.push(CoverageReason::TimeLimit);
    Ok(AnyOutput::AtlasInspect(late))
}

/// The name, `refs`, `inspect --section refs` and `callers` list the same
/// lines and say the same once about the rest.
#[test]
fn every_way_to_ask_who_uses_it_gives_the_same_answer() -> TestResult {
    let names = ["a", "b", "c", "d", "e"];
    let far = names.map(|name| format!("    each(|{name}| {name}.keep());\n"));
    let far = format!("pub fn far() {{\n{}}}\n", far.concat());
    let mut live = LiveRoot::start(
        "function-uses-agree",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                concat!(
                    "pub mod far;\npub struct Store;\n",
                    "impl Store {\n    pub fn keep(&self) {}\n}\n",
                    "pub fn one(store: &Store) {\n    store.keep();\n}\n",
                    "pub fn two(store: &Store) {\n    store.keep();\n}\n",
                ),
            ),
            ("src/far.rs", &far),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let target = || -> Outcome<_> { Ok(AtlasTarget::Auto(QueryText::new("Store::keep")?)) };
    let refs = AtlasRefs {
        target: target()?,
        kinds: Vec::new(),
        include_name_only: true,
        options: options(),
    };
    let section = AtlasInspect {
        target: target()?,
        section: Some(InspectSection::Refs),
        include_body: true,
        options: options(),
    };
    let callers = AtlasTrace {
        from: None,
        to: Some(Box::new(target()?)),
        depth: Some(1),
        options: options(),
    };
    let named = asked(&live, "Store::keep")?;
    let listed = "maybe, 5 lines (";
    for (output, caveat) in [
        (named.clone(), listed),
        (run(&live, &AtlasRead::Refs(refs.clone()))?, listed),
        (run(&live, &AtlasRead::Inspect(section))?, listed),
        (
            run(&live, &AtlasRead::Trace(callers))?,
            "[5 other lines say this name, not tied to it; ? = maybe]\n",
        ),
    ] {
        let shown = text(&output)?;
        for certain in ["7", "10"] {
            let line = [format!("L{certain} "), format!(":{certain} ")];
            assert!(line.iter().any(|at| shown.contains(at)), "{shown}");
        }
        assert_eq!(shown.matches(caveat).count(), 1, "{shown}");
        assert_eq!(
            shown.matches("this name").count() + shown.matches("same name").count(),
            1
        );
        assert!(
            !shown.contains("lines+") && !shown.contains("+ lines"),
            "{shown}"
        );
    }
    // The name shows the nearest few of them.
    let shown = text(&named)?;
    assert!(shown.contains("L2 each(|a| a.keep());"), "{shown}");
    assert!(shown.contains("L4 each(|c| c.keep());"), "{shown}");
    assert!(!shown.contains("L5"), "{shown}");
    assert!(shown.contains("  the rest: --section refs\n"), "{shown}");
    // Out of time once all that can name the type was read, it says so there.
    let late = text(&out_of_time(named, "Store")?)?;
    assert!(late.contains("# used by 2 lines in 1 file\n"), "{late}");
    assert!(
        late.contains("this definition; every file that names Store was read):\n"),
        "{late}"
    );
    assert!(
        !late.contains("not every") && !late.contains("deadline"),
        "{late}"
    );
    // Asked for the certain ones alone, no page is offered that has none.
    let proven = AtlasRefs {
        include_name_only: false,
        options: AtlasOptions {
            limit: Some(2),
            ..options()
        },
        ..refs
    };
    let proven = text(&run(&live, &AtlasRead::Refs(proven))?)?;
    assert!(!proven.contains("more: "), "{proven}");
    assert!(
        proven.contains("[5 other lines say this name, not tied to it]\n"),
        "{proven}"
    );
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
    // The files that name its type were read on for, and some are left.
    let AnyOutput::AtlasInspect(inspected) = &mut output else {
        return Err("not an inspect answer".into());
    };
    let refs = inspected.value.refs.as_mut().ok_or("no uses")?;
    refs.index.coverage.type_read = Some(("Store".to_owned(), 5));
    let left = text(&output)?;
    assert!(
        left.contains("# cannot tell who uses it: 5 files that name Store were not read\n"),
        "{left}"
    );
    assert_eq!(left.matches("not read").count(), 1, "{left}");
    live.stop(STOP_TIMEOUT)
}
