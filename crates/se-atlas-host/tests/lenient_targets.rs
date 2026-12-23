#![cfg(feature = "listener")]
//! Every command that takes a target reads it the same way: a name, a path, the
//! end of a path or a place in a file finds the same code whichever command
//! asks, and one that finds nothing is told what is true and what to do next.

mod support;

use se_atlas_host::{
    atlas_queries::{Surface, compact, execute},
    service::Root,
};
use se_core::ops::{
    AnyOutput, AtlasAsk, AtlasImpact, AtlasInspect, AtlasOptions, AtlasOutline, AtlasRead,
    AtlasRefs, AtlasTrace, Questions,
};
use se_types::{
    Code, SeError,
    code::{
        AtlasFormat, AtlasPrincipal, AtlasTarget, AtlasText as _, Position, QueryText,
        RelativePath, SymbolSelector,
    },
};
use support::*;

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const STORE: &str = "pub struct Store;\n\nimpl Store {\n    pub fn open(path: &str) -> usize {\n        read_header(path)\n    }\n}\n\npub fn read_header(path: &str) -> usize {\n    path.len()\n}\n";
const USES: &str = "use crate::store::read_header;\n\npub fn first() -> usize {\n    read_header(\"a\")\n}\n\npub fn run() {}\n\npub const LIMIT: u8 = 1;\n";

fn start(label: &str) -> Outcome<LiveRoot> {
    let live = LiveRoot::start(
        label,
        &[
            (
                "src/lib.rs",
                "pub mod net;\npub mod store;\npub mod uses;\npub mod disk;\n",
            ),
            ("src/store.rs", STORE),
            ("src/uses.rs", USES),
            ("src/net/mod.rs", "pub fn dial() {}\npub fn run() {}\n"),
            (
                "src/disk/mod.rs",
                "pub fn sync() { flush() }\npub fn flush() {}\npub fn run() {}\n",
            ),
            (".env", "TOKEN=1\n"),
        ],
    )?;
    wait_current(live.root()?, SETTLE_TIMEOUT)?;
    Ok(live)
}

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

const COMMANDS: [&str; 7] = [
    "ask", "inspect", "refs", "impact", "outline", "callers", "calls",
];

fn asked(command: &str, target: AtlasTarget) -> Outcome<AtlasRead> {
    let options = options();
    let end = Some(Box::new(target.clone()));
    let text = match &target {
        AtlasTarget::Auto(text) => text.clone(),
        AtlasTarget::File(path) => QueryText::new(path.as_str())?,
        AtlasTarget::Symbol(_) => QueryText::new("tagged")?,
    };
    Ok(match command {
        "ask" => AtlasRead::Ask(AtlasAsk {
            query: Questions::new(vec![text.as_str().to_owned()])?,
            section: None,
            options,
        }),
        "inspect" => AtlasRead::Inspect(AtlasInspect {
            target,
            section: None,
            include_body: true,
            options,
        }),
        "refs" => AtlasRead::Refs(AtlasRefs {
            target,
            kinds: Vec::new(),
            include_name_only: true,
            options,
        }),
        "impact" => AtlasRead::Impact(AtlasImpact {
            target: Some(target),
            diff: None,
            depth: 2,
            include_name_only: false,
            options,
        }),
        "outline" => AtlasRead::Outline(AtlasOutline {
            path: text,
            options,
        }),
        "callers" => AtlasRead::Trace(AtlasTrace {
            from: None,
            to: end,
            depth: None,
            options,
        }),
        _ => AtlasRead::Trace(AtlasTrace {
            from: end,
            to: None,
            depth: None,
            options,
        }),
    })
}

fn shown(root: &Root, read: &AtlasRead) -> Result<String, SeError> {
    let output: AnyOutput = execute(root, read, &DenyAllRecords, &AtlasPrincipal::Guest)?;
    compact(&output, 16384, false, Surface::Cli).map(|text| text.unwrap_or_default())
}

fn named(text: &str) -> Outcome<AtlasTarget> {
    Ok(AtlasTarget::Auto(QueryText::new(text)?))
}

/// Protects: one spelling means one thing, whichever command is asked.
#[test]
fn every_command_reads_a_target_the_same_way() -> TestResult {
    let live = start("lenient")?;
    for command in COMMANDS {
        for (exact, others) in [
            (
                "src/store.rs::read_header",
                &[
                    "store.rs:read_header",
                    "store.rs::read_header",
                    "src/store.rs:read_header",
                    "./src/store.rs::read_header()",
                    "store.rs:9",
                    "store.rs#L9",
                    "store.rs:9:12",
                    // Only one file declares it, so a wrong file is no matter.
                    "uses.rs:read_header",
                    "nowhere.rs::read_header",
                ][..],
            ),
            (
                "src/store.rs::Store::open",
                &[
                    "Store::open",
                    "Store.open(path)",
                    "store.rs:Store::open",
                    "store.rs:4",
                ],
            ),
            (
                "src/store.rs",
                &["store.rs", "./src/store.rs", "src/store.rs,"],
            ),
            // Of the files that end so, the one that declares it.
            ("src/disk/mod.rs::sync", &["mod.rs:sync", "mod.rs::sync"]),
        ] {
            let wanted = shown(live.root()?, &asked(command, named(exact)?)?)?;
            for other in others {
                let found = shown(live.root()?, &asked(command, named(other)?)?)?;
                // The heading names a line, a file or a name as it was asked.
                let body = |text: &str| match command {
                    "ask" => text.split_once('\n').map(|(_, body)| body.to_owned()),
                    _ => Some(text.to_owned()),
                };
                assert_eq!(body(&found), body(&wanted), "{command} {other}");
            }
        }
    }
    let both = AtlasRead::Trace(AtlasTrace {
        from: Some(Box::new(named("uses.rs:first")?)),
        to: Some(Box::new(named("store.rs:read_header")?)),
        depth: None,
        options: options(),
    });
    let path = shown(live.root()?, &both)?;
    assert!(
        path.contains("first") && path.contains("read_header"),
        "{path}"
    );
    Ok(())
}

/// Protects: the tagged forms, which MCP clients send, find a file by the end
/// of its path too.
#[test]
fn a_tagged_target_finds_its_file_by_the_end_of_the_path() -> TestResult {
    let live = start("lenient-tagged")?;
    let path = |text: &str| RelativePath::new(text);
    let name = |name: &str, file: &str| -> Outcome<AtlasTarget> {
        Ok(AtlasTarget::Symbol(SymbolSelector::Name {
            name: QueryText::new(name)?,
            path: Some(path(file)?),
            container: None,
            kind: None,
            line: None,
        }))
    };
    let at = |file: &str| -> Outcome<AtlasTarget> {
        Ok(AtlasTarget::Symbol(SymbolSelector::At {
            path: path(file)?,
            position: Position {
                line: 9,
                byte_column: 0,
            },
        }))
    };
    for (short, whole) in [
        (
            AtlasTarget::File(path("store.rs")?),
            AtlasTarget::File(path("src/store.rs")?),
        ),
        (name("sync", "mod.rs")?, name("sync", "src/disk/mod.rs")?),
        (at("store.rs")?, at("src/store.rs")?),
    ] {
        for command in ["inspect", "refs", "impact", "callers"] {
            assert_eq!(
                shown(live.root()?, &asked(command, short.clone())?)?,
                shown(live.root()?, &asked(command, whole.clone())?)?,
                "{command} {short:?}"
            );
        }
    }
    Ok(())
}

/// Protects: a target nothing can be found for is refused in plain words that
/// say what is true and what to do next, never as a misused command.
#[test]
fn what_cannot_be_found_is_said_plainly() -> TestResult {
    let live = start("lenient-refusals")?;
    for (target, code, message, next) in [
        (
            "read_heeder",
            Code::AtlasSymbolUnknown,
            "no definition of `read_heeder` here",
            "Close names: read_header",
        ),
        (
            "read_heeder",
            Code::AtlasSymbolUnknown,
            "no definition of `read_heeder` here",
            "`se atlas \"read_heeder\"` searches the files for it.",
        ),
        (
            "store.rs:zzz",
            Code::AtlasSymbolUnknown,
            "no definition of `zzz` in src/store.rs",
            "`se atlas \"zzz\"`",
        ),
        (
            "nowhere/all.rs",
            Code::AtlasPathUnknown,
            "no file `nowhere/all.rs` here",
            "`se atlas all.rs` looks for it in every folder.",
        ),
        (
            "nowhere.rs:12",
            Code::AtlasPathUnknown,
            "no file `nowhere.rs` here",
            "`se atlas nowhere.rs`",
        ),
        (
            "mod.rs",
            Code::AtlasPathAmbiguous,
            "`mod.rs` is more than one file",
            "Ask for one of them: src/net/mod.rs, src/disk/mod.rs.",
        ),
        (
            "mod.rs:run",
            Code::AtlasPathAmbiguous,
            "`mod.rs:run` is more than one file",
            "src/disk/mod.rs, src/net/mod.rs",
        ),
        (
            "store.rs:run",
            Code::AtlasSymbolUnknown,
            "no definition of `run` in src/store.rs",
            "src/uses.rs:7",
        ),
        (
            "src",
            Code::AtlasPathAmbiguous,
            "`src` is a folder",
            "src/store.rs",
        ),
    ] {
        for command in ["inspect", "refs", "impact", "outline", "callers", "calls"] {
            let Err(error) = shown(live.root()?, &asked(command, named(target)?)?) else {
                return Err(format!("{command} {target} was answered").into());
            };
            assert_eq!(error.code(), code, "{command} {target}: {error}");
            assert_eq!(error.body.message(), message, "{command} {target}");
            let remedy = error.body.remedy(&se_types::RenderCx::default())?.text;
            assert!(remedy.contains(next), "{command} {target}: {remedy}");
            assert!(!remedy.contains("--help"), "{command} {target}: {remedy}");
        }
    }
    // The tagged forms say the same: the file is there, the name is not in it.
    let tagged = AtlasTarget::Symbol(SymbolSelector::Name {
        name: QueryText::new("zzz")?,
        path: Some(RelativePath::new("store.rs")?),
        container: None,
        kind: None,
        line: None,
    });
    for command in ["inspect", "refs", "impact", "callers"] {
        let Err(error) = shown(live.root()?, &asked(command, tagged.clone())?) else {
            return Err(format!("{command} of a tagged name was answered").into());
        };
        let message = error.body.message();
        assert_eq!(
            message, "no definition of `zzz` in src/store.rs",
            "{command}"
        );
    }
    // A question goes on to where the name is, and says so.
    let moved = shown(live.root()?, &asked("ask", named("store.rs:first")?)?)?;
    assert!(
        moved.starts_with("[read as: name; that file does not define it"),
        "{moved}"
    );
    assert!(moved.contains("src/uses.rs:3-5"), "{moved}");
    // Asked as a question, a folder or a shared ending is answered.
    let folder = shown(live.root()?, &asked("ask", named("src/disk")?)?)?;
    assert!(folder.starts_with("[read as: folder"), "{folder}");
    assert!(folder.contains("src/disk/mod.rs"), "{folder}");
    Ok(())
}

/// Protects: a private file gets one line saying so, from every command.
#[test]
fn a_private_file_is_refused_in_one_line() -> TestResult {
    let live = start("lenient-private")?;
    for command in COMMANDS {
        let text = shown(live.root()?, &asked(command, named(".env")?)?)?;
        let said = text.matches("private").count();
        assert_eq!(said, 1, "{command}: {text}");
        assert!(
            text.contains("unknown: .env is private; Atlas never opens it\n"),
            "{command}: {text}"
        );
        assert!(!text.contains("fix:"), "{command}: {text}");
    }
    Ok(())
}

/// Protects: a name nothing calls, and a pattern that is none, say what to do
/// instead.
#[test]
fn what_cannot_be_traced_or_matched_says_what_to_do_instead() -> TestResult {
    let live = start("lenient-advice")?;
    let root = live.root()?;
    let pattern = AtlasRead::Find(serde_json::from_value(
        serde_json::json!({"query": "fn (open", "regex": true, "kind": "code"}),
    )?);
    for (read, next) in [
        (asked("callers", named("LIMIT")?)?, "`se atlas refs NAME`"),
        (pattern, "Put a backslash before"),
    ] {
        let Err(error) = shown(root, &read) else {
            return Err(format!("{read:?} was answered").into());
        };
        let remedy = error.body.remedy(&se_types::RenderCx::default())?.text;
        assert!(remedy.contains(next), "{error}: {remedy}");
    }
    Ok(())
}
