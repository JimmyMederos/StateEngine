#![cfg(feature = "listener")]
//! A type and the blocks that add to it, as inspect lists them: one choice for
//! the type with its blocks below, a block apart only when its type is not
//! listed or not clear.

mod support;

use se_atlas_host::atlas_queries::{Surface, compact, execute};
use se_core::ops::{AnyOutput, AtlasInspect, AtlasRead};
use se_types::code::{AtlasFormat, AtlasPrincipal, BlockApart, InspectFocus};
use serde_json::json;
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn asked(target: &str, format: AtlasFormat) -> Outcome<AtlasInspect> {
    let request =
        json!({"target": target, "format": format, "include_body": true, "byte_budget": 16384});
    Ok(serde_json::from_value(request)?)
}

fn run(live: &LiveRoot, read: AtlasRead) -> Outcome<AnyOutput> {
    let viewer = AtlasPrincipal::Guest;
    Ok(execute(live.root()?, &read, &DenyAllRecords, &viewer)?)
}

fn text(output: AnyOutput, surface: Surface) -> Outcome<String> {
    compact(&output, 16384 - 256, false, surface)?.ok_or_else(|| "no compact text".into())
}

#[test]
fn a_type_is_one_choice_with_its_impl_blocks_under_it() -> TestResult {
    let mut live = LiveRoot::start(
        "inspect-blocks",
        &[
            ("alpha/Cargo.toml", "[package]\nname = \"alpha\"\n"),
            ("alpha/src/lib.rs", "pub mod record;\npub mod store;\n"),
            (
                "alpha/src/store.rs",
                "mod fork;\npub struct Session {\n    id: u8,\n}\nimpl Session {\n    fn id(&self) -> u8 { self.id }\n}\n",
            ),
            (
                "alpha/src/store/fork.rs",
                "use super::*;\nimpl Session {\n    fn fork(&self) {}\n}\n",
            ),
            (
                "alpha/src/record.rs",
                "use crate::store::Session;\nimpl Session {\n    pub fn record(&self) {}\n}\n",
            ),
            ("beta/Cargo.toml", "[package]\nname = \"beta\"\n"),
            (
                "beta/src/lib.rs",
                "mod show;\npub struct Session;\nimpl Default for Session {\n    fn default() -> Self { Self }\n}\n",
            ),
            // Another crate's type: neither of the two above.
            (
                "beta/src/show.rs",
                "use outside::Session;\nimpl crate::Show for Session {\n    fn show(&self) {}\n}\n",
            ),
            // Members of the name are counted, never listed among the types.
            (
                "beta/src/error.rs",
                "pub enum Failure {\n    Session(u8),\n    Other,\n}\npub enum Loss {\n    Session,\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let input = asked("Session", AtlasFormat::Compact)?;
    let rendered = text(run(&live, AtlasRead::Inspect(input))?, Surface::Cli)?;
    assert!(
        rendered.starts_with(
            "2 definitions and 1 separate impl block of Session; inspect one by its path:line; 2 members too: Type.Session\n"
        ),
        "{rendered}"
    );
    for said in [
        "alpha/src/store.rs:2-4: pub struct Session",
        "\n  impl L5-7 · alpha/src/record.rs L2-4 · alpha/src/store/fork.rs L2-4\n",
        "beta/src/lib.rs:2: pub struct Session",
        "\n  impl L3-5\n",
        "beta/src/show.rs:2-4: impl crate::Show for Session · of a type declared elsewhere\n",
    ] {
        assert!(rendered.contains(said), "{said:?}: {rendered}");
    }
    let json = asked("Session", AtlasFormat::Json)?;
    let AnyOutput::AtlasInspect(found) = run(&live, AtlasRead::Inspect(json))? else {
        return Err("not an inspect answer".into());
    };
    let Some(InspectFocus::Candidates { items, .. }) = &found.value.focus else {
        return Err("not a list to choose from".into());
    };
    assert!(!rendered.contains("error.rs"), "{rendered}");
    let blocks: Vec<usize> = items.iter().map(|item| item.blocks.len()).collect();
    assert_eq!(blocks.iter().sum::<usize>(), 4, "{items:?}");
    let apart: Vec<_> = items.iter().filter_map(|item| item.apart).collect();
    assert_eq!(apart, [BlockApart::DeclaredElsewhere]);
    live.stop(STOP_TIMEOUT)
}

#[test]
fn a_type_with_blocks_in_other_files_is_still_one_definition() -> TestResult {
    let mut live = LiveRoot::start(
        "inspect-one-type",
        &[
            ("Cargo.toml", "[package]\nname = \"example\"\n"),
            (
                "src/lib.rs",
                "pub mod ledger;\npub mod left;\npub mod post;\npub mod right;\npub mod both;\n",
            ),
            (
                "src/ledger.rs",
                "pub struct Ledger {\n    pub total: u8,\n}\n",
            ),
            (
                "src/post.rs",
                "use crate::ledger::Ledger;\nimpl Ledger {\n    pub fn post(&self) {}\n}\npub fn open() -> Ledger {\n    Ledger { total: 0 }\n}\n",
            ),
            ("src/left.rs", "pub struct Hand;\n"),
            ("src/right.rs", "pub struct Hand;\n"),
            // Either one: the block says neither.
            (
                "src/both.rs",
                "use crate::{left::*, right::*};\nimpl Hand {\n    fn wave(&self) {}\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let ask = |name: &str| -> Result<String, Box<dyn std::error::Error>> {
        let input = asked(name, AtlasFormat::Compact)?;
        text(run(&live, AtlasRead::Inspect(input))?, Surface::Cli)
    };
    let one = ask("Ledger")?;
    assert!(
        one.starts_with("Struct src/ledger.rs:1-3\n  impl src/post.rs L2-4\n```\n"),
        "{one}"
    );
    assert!(one.contains("in open: Ledger { total: 0 }"), "{one}");
    let hands = ask("Hand")?;
    assert!(
        hands.starts_with("2 definitions and 1 separate impl block of Hand; "),
        "{hands}"
    );
    let said = "src/both.rs:2-4: impl Hand · which type it adds to is unclear\n";
    assert!(hands.contains(said), "{hands}");
    live.stop(STOP_TIMEOUT)
}

#[test]
fn only_blocks_named_after_their_type_stand_under_one() -> TestResult {
    let mut live = LiveRoot::start(
        "inspect-block-languages",
        &[
            (
                "Sources/Account.swift",
                "public struct Account {\n    let id: Int\n}\n",
            ),
            (
                "Sources/Account+Text.swift",
                "public extension Account {\n    func text() -> String { \"\" }\n}\n",
            ),
            // An instance goes by its class, a Dart extension by its own name.
            (
                "src/Geometry.hs",
                "module Geometry where\n\nclass Shape a where\n  area :: a -> Int\n",
            ),
            (
                "src/Circle.hs",
                "module Circle where\n\nimport Geometry\n\ninstance Shape Circle where\n  area _ = 3\n",
            ),
            ("lib/money.dart", "class Money {\n  int cents = 0;\n}\n"),
            (
                "lib/format.dart",
                "extension Money on int {\n  String text() => '$this';\n}\n",
            ),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    let ask = |name: &str| -> Outcome<String> {
        let input = asked(name, AtlasFormat::Compact)?;
        text(run(&live, AtlasRead::Inspect(input))?, Surface::Cli)
    };
    let swift = ask("Account")?;
    let said = "Struct Sources/Account.swift:1-3\n  extension Sources/Account+Text.swift L1-3\n";
    assert!(swift.starts_with(said), "{swift}");
    for name in ["Shape", "Money"] {
        let found = ask(name)?;
        let said = format!("2 definitions of {name}; inspect one by its path:line\n");
        assert!(found.starts_with(&said), "{found}");
        assert!(
            !found.contains("\n  impl ") && !found.contains("\n  extension "),
            "{found}"
        );
        assert!(
            !found.contains("declared elsewhere") && !found.contains("unclear"),
            "{found}"
        );
    }
    live.stop(STOP_TIMEOUT)
}
