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
                    "// spare is kept for later.\n",
                    "pub fn spare() {}\n",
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
    let one = "; the name stands on 1 other line\n";
    let none = format!("# no certain uses{one}");
    assert!(named.contains(&none), "{named}");
    assert!(named.contains("const kept = box.persist;"), "{named}");
    // The only line that may use it is a test's.
    let tested = text(&asked(&live, "Store.tilt")?)?;
    assert!(tested.contains(&none), "{tested}");
    assert!(tested.contains("box.tilt();"), "{tested}");
    let both = text(&asked(&live, "Store.shift")?)?;
    let two = "# no certain uses; the name stands on 2 other lines\n";
    assert!(both.contains(two), "{both}");
    // A language whose calls are matched by name.
    let matched = text(&asked(&live, "warm_up")?)?;
    assert!(!matched.contains("no uses found"), "{matched}");
    assert!(matched.contains("tools/more.lua"), "{matched}");
    // The name stands nowhere else.
    let idle = text(&asked(&live, "idle")?)?;
    assert!(idle.contains("# no uses found (generated"), "{idle}");
    // A comment is told of, and leaves nothing open.
    let spare = asked(&live, "spare")?;
    assert_eq!(spare.atlas_exit(true), Some(0));
    assert!(text(&spare)?.contains(&none));
    assert_eq!(asked(&live, "Store.persist")?.atlas_exit(true), Some(2));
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
    let in_all = "# used by 1 line in 1 file (the name stands on 3 lines in all)\n";
    let other = "no certain uses; the name stands on 1 other line";
    for (output, wanted) in [
        (asked(&live, "double")?, in_all),
        (refs("double")?, "[the name stands on 3 lines in all]\n"),
        (asked(&live, "lone")?, other),
        (asked(&live, "lone")?, "L11 "),
        (refs("lone")?, other),
        (refs("lone")?, "L11 "),
        (
            run(&live, &AtlasRead::Trace(callers))?,
            "no certain callers; the name stands on 1 other line",
        ),
    ] {
        let text = text(&output)?;
        assert!(text.contains(wanted), "{wanted}: {text}");
        assert_eq!(output.atlas_exit(true), Some(2), "{text}");
    }
    live.stop(STOP_TIMEOUT)
}

/// A namesake says the name too, so none of them is told to have no use.
#[test]
fn of_several_declarations_none_is_told_to_have_no_uses() -> TestResult {
    let unix = "#include \"plat.h\"\n\nint plat_open(int n) {\n  return n;\n}\n";
    let mut live = LiveRoot::start(
        "function-uses-namesakes",
        &[
            ("include/plat.h", "#pragma once\nint plat_open(int n);\n"),
            ("src/unix/plat.c", unix),
            ("src/win/plat.c", unix),
            ("py/tools.py", "def helper():\n    pass\n"),
            ("py/app.py", "from tools import helper\n"),
            (
                "src/app.c",
                "#include \"plat.h\"\n\nint main(void) {\n  return plat_open(1);\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let listed = text(&asked(&live, "plat_open")?)?;
    assert!(listed.contains(" · 1 use\n"), "{listed}");
    assert!(listed.contains(" · no certain uses\n"), "{listed}");
    let callers = |target: &str| {
        let input = AtlasTrace {
            from: None,
            to: Some(Box::new(AtlasTarget::Auto(QueryText::new(target)?))),
            depth: Some(1),
            options: options(),
        };
        run(&live, &AtlasRead::Trace(input))
    };
    // An import alone calls nothing, and leaves nothing open.
    let imported = callers("helper")?;
    assert_eq!(imported.atlas_exit(true), Some(0));
    let imported = text(&imported)?;
    let only = "no certain callers; the name stands on 1 other line";
    assert!(imported.contains(only), "{imported}");
    let callers = text(&callers("plat_open")?)?;
    assert!(callers.contains("src/app.c:4 main"), "{callers}");
    let quiet = "no certain callers for plat_open, plat_open; other declarations share the name";
    assert!(callers.contains(quiet), "{callers}");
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
/// lines and say the same once about how many say its name.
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
    for (output, unsure) in [
        (named.clone(), "maybe ("),
        (run(&live, &AtlasRead::Refs(refs.clone()))?, "maybe ("),
        (run(&live, &AtlasRead::Inspect(section))?, "maybe ("),
        (run(&live, &AtlasRead::Trace(callers))?, "; ? = maybe]\n"),
    ] {
        let shown = text(&output)?;
        for certain in ["7", "10"] {
            let line = [format!("L{certain} "), format!(":{certain} ")];
            assert!(line.iter().any(|at| shown.contains(at)), "{shown}");
        }
        assert_eq!(shown.matches(unsure).count(), 1, "{shown}");
        let in_all = "the name stands on 8 lines in all";
        assert_eq!(shown.matches(in_all).count(), 1, "{shown}");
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
    let used = "# used by 2 lines in 1 file (the name stands on 8 lines in all)\n";
    assert!(late.contains(used), "{late}");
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
        proven.contains("[the name stands on 8 lines in all]\n"),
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
    let none = "# no certain uses; the name stands on 1+ other lines\n";
    let late = text(&output)?;
    assert!(late.contains(none), "{late}");
    assert!(late.contains("[not every file was read]\n"), "{late}");
    // The files that name its type were read on for, and some are left.
    let AnyOutput::AtlasInspect(inspected) = &mut output else {
        return Err("not an inspect answer".into());
    };
    let refs = inspected.value.refs.as_mut().ok_or("no uses")?;
    refs.index.coverage.type_read = Some(("Store".to_owned(), 5));
    let left = text(&output)?;
    assert!(left.contains(none), "{left}");
    assert!(
        left.contains("[5 files that name Store were not read]\n"),
        "{left}"
    );
    assert_eq!(left.matches("not read").count(), 1, "{left}");
    live.stop(STOP_TIMEOUT)
}
