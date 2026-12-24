//! Regression tests for QA Friction #6:
//! - comment/string exclusion and `ImportedFile` accuracy in `refs` (symbol and FILE:LINE)
//! - qualified symbol resolution (`terminal::text`, `se_render::terminal::text`, `Type::method`, `module.symbol`)
//! - common-name `refs` precision (calls/imports/types vs local bindings/fields/prose)
//! - `find` ranking & rendered output honesty (symbols vs paths vs code vs comments)
mod support;

use se_atlas::query::{
    Answer, Resolved, Target,
    refs::{RefAccuracy, RefsRequest, refs},
    resolve,
};
use se_atlas::render;
use se_atlas::search::{HitField, SearchRequest, search};
use se_types::code::*;
use std::time::Duration;
use support::{TestRepo, TestResult};

#[test]
fn refs_excludes_comments_and_strings_and_never_labels_comments_imported_file() -> TestResult {
    let repo = TestRepo::build(
        "refs-no-comments",
        &[
            (
                "crates/se-render/src/lib.rs",
                "pub mod terminal;\npub mod ui;\npub use crate::terminal::text;\n",
            ),
            (
                "crates/se-render/src/terminal.rs",
                concat!(
                    "// Module header mentioning terminal and text\n",
                    "/// Doc comment about text formatting\n",
                    "pub fn text(input: &str) -> String {\n",
                    "    /* block comment mentioning text\n",
                    "       and nested /* text */ comment */\n",
                    "    let msg = \"literal text\";\n",
                    "    format!(\"{input} {msg}\")\n",
                    "}\n",
                ),
            ),
            (
                "crates/se-render/src/ui.rs",
                concat!(
                    "use crate::terminal;\n",
                    "// Call terminal text helper here\n",
                    "/* multi-line comment:\n",
                    "   terminal::text(\"fake\");\n",
                    "*/\n",
                    "pub fn render(input: &str) -> String {\n",
                    "    let note = \"terminal text string\";\n",
                    "    let out = terminal::text(input); // inline comment about text\n",
                    "    let _ = note; // only text in comment\n",
                    "    out\n",
                    "}\n",
                ),
            ),
            ("py/mod_a.py", "def emit(val):\n    return val\n"),
            (
                "py/use_a.py",
                concat!(
                    "from mod_a import emit\n",
                    "# emit(1) in python comment\n",
                    "\"\"\"\nemit(2) in docstring\n\"\"\"\n",
                    "res = emit(3)\n",
                ),
            ),
        ],
    )?;
    let reader = repo.reader()?;

    // 1. Symbol refs by name and by FILE:LINE on the symbol declaration.
    for target in [
        Target::Symbol("text".into()),
        Target::Auto("crates/se-render/src/terminal.rs:3".into()),
    ] {
        let Answer::Found(found) = refs(&reader, &repo.root, &RefsRequest::new(target.clone()))?
        else {
            return Err(format!("{target:?} must resolve").into());
        };
        for group in &found.groups {
            for line in &group.lines {
                let trimmed = line.text.trim_start();
                assert!(
                    !trimmed.starts_with("//")
                        && !trimmed.starts_with("/*")
                        && !trimmed.starts_with('*')
                        && !trimmed.contains("terminal::text(\"fake\")")
                        && !trimmed.contains("only text in comment")
                        && !trimmed.contains("literal text")
                        && !trimmed.contains("terminal text string"),
                    "comment or string leaked into refs for {target:?}: {}:{} {:?} {}",
                    group.path,
                    line.line,
                    group.accuracy,
                    line.text
                );
            }
        }
        let ui = found
            .groups
            .iter()
            .find(|g| g.path == "crates/se-render/src/ui.rs")
            .ok_or("ui.rs must appear as importer")?;
        assert_eq!(ui.accuracy, RefAccuracy::ImportedFile);
        assert_eq!(ui.lines.len(), 1, "only the real call line in ui.rs");
        assert_eq!(ui.lines[0].line, 8);
        assert_eq!(ui.lines[0].kind, ReferenceKind::Call);

        let lib = found
            .groups
            .iter()
            .find(|g| g.path == "crates/se-render/src/lib.rs")
            .ok_or("lib.rs re-export must appear")?;
        assert_eq!(lib.lines.len(), 1);
        assert_eq!(lib.lines[0].line, 3);
        assert_eq!(lib.lines[0].kind, ReferenceKind::Export);
    }

    // 2. FILE:LINE on a comment line outside any symbol resolves to the file,
    //    and must still exclude comment lines in importers (never label them ImportedFile).
    let Answer::Found(file_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("crates/se-render/src/terminal.rs:1".into())),
    )?
    else {
        return Err("FILE:LINE on header comment must resolve to file".into());
    };
    let ui = file_refs
        .groups
        .iter()
        .find(|g| g.path == "crates/se-render/src/ui.rs")
        .ok_or("ui.rs imports terminal.rs")?;
    let ui_lines: Vec<(u32, ReferenceKind)> = ui.lines.iter().map(|l| (l.line, l.kind)).collect();
    assert_eq!(
        ui_lines,
        [(1, ReferenceKind::Import), (8, ReferenceKind::ValueUse)],
        "comment lines 2, 4, 7 must not appear as ImportedFile file refs: {ui_lines:?}"
    );

    // 3. Python comments and docstrings are also excluded.
    let Answer::Found(py_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("emit".into())),
    )?
    else {
        return Err("emit must resolve".into());
    };
    let py_use = py_refs
        .groups
        .iter()
        .find(|g| g.path == "py/use_a.py")
        .ok_or("py/use_a.py must appear")?;
    let py_lines: Vec<(u32, ReferenceKind)> =
        py_use.lines.iter().map(|l| (l.line, l.kind)).collect();
    assert_eq!(
        py_lines,
        [(1, ReferenceKind::Import), (6, ReferenceKind::Call)]
    );
    Ok(())
}

fn qualified_repo() -> Result<TestRepo, Box<dyn std::error::Error>> {
    Ok(TestRepo::build(
        "refs-qualified",
        &[
            (
                "crates/se-render/src/lib.rs",
                "pub mod terminal;\npub fn root_helper() {}\n",
            ),
            (
                "crates/se-render/src/terminal.rs",
                concat!(
                    "pub fn text(s: &str) -> &str { s }\n",
                    "pub struct Writer;\n",
                    "impl Writer {\n",
                    "    pub fn text(&self) -> &str { \"\" }\n",
                    "}\n",
                ),
            ),
            (
                "crates/se-render/src/caller.rs",
                concat!(
                    "use crate::terminal;\n",
                    "use crate::terminal::Writer;\n",
                    "pub fn run(w: &Writer) {\n",
                    "    let _ = terminal::text(\"ok\");\n",
                    "    let _ = w.text();\n",
                    "}\n",
                ),
            ),
            (
                "crates/other/src/other.rs",
                "pub fn text(s: &str) -> &str { s }\n",
            ),
            (
                "crates/other/src/use_other.rs",
                "use crate::other;\npub fn go() { let _ = other::text(\"x\"); }\n",
            ),
            (
                "web/client.ts",
                "export function fetch_data() { return 1; }\n",
            ),
            (
                "web/app.ts",
                "import { fetch_data } from './client';\nfetch_data();\n",
            ),
            ("pkg/store/impl.go", "package store\n\nfunc Open() {}\n"),
        ],
    )?)
}

#[test]
fn qualified_symbol_lookups_resolve_modules_types_and_multi_segment_paths() -> TestResult {
    let repo = qualified_repo()?;
    let reader = repo.reader()?;

    // `terminal::text`, `se_render::terminal::text`, `crate::terminal::text` all narrow
    // strictly to the top-level `fn text` in `crates/se-render/src/terminal.rs`
    // (excluding `other::text` AND `Writer::text`).
    for query in [
        "terminal::text",
        "se_render::terminal::text",
        "crate::terminal::text",
    ] {
        let Resolved::Symbols { symbols, .. } = resolve(&reader, &Target::Auto(query.into()))?
        else {
            return Err(format!("{query} must resolve").into());
        };
        assert_eq!(symbols.len(), 1, "{query}: {symbols:?}");
        assert_eq!(symbols[0].file.path, "crates/se-render/src/terminal.rs");
        assert_eq!(symbols[0].line, 1);

        let Answer::Found(found) = refs(
            &reader,
            &repo.root,
            &RefsRequest::new(Target::Auto(query.into())),
        )?
        else {
            return Err(format!("refs for {query} must resolve").into());
        };
        let caller = found
            .groups
            .iter()
            .find(|g| g.path == "crates/se-render/src/caller.rs")
            .ok_or("caller.rs must appear")?;
        // Line 4 (`terminal::text("ok")`) is kept; line 5 (`w.text()`) is a method call, not free fn `terminal::text`!
        let caller_lines: Vec<u32> = caller.lines.iter().map(|l| l.line).collect();
        assert_eq!(caller_lines, [4], "{query}: {caller_lines:?}");
        // `crates/other/src/use_other.rs` calls `other::text(...)` (mismatched explicit qualifier in NameOnly).
        assert!(
            !found
                .groups
                .iter()
                .any(|g| g.path == "crates/other/src/use_other.rs"),
            "{query} must not claim other::text in NameOnly file"
        );
    }

    // `Writer::text` and `terminal::Writer::text` resolve to the method on line 4.
    for query in ["Writer::text", "terminal::Writer::text"] {
        let Resolved::Symbols { symbols, .. } = resolve(&reader, &Target::Auto(query.into()))?
        else {
            return Err(format!("{query} must resolve").into());
        };
        assert_eq!(symbols.len(), 1);
        assert_eq!(symbols[0].line, 4);
    }

    // Crate-root module qualifier `se_render::root_helper`.
    let Resolved::Symbols { symbols, .. } =
        resolve(&reader, &Target::Auto("se_render::root_helper".into()))?
    else {
        return Err("se_render::root_helper must resolve".into());
    };
    assert_eq!(symbols[0].file.path, "crates/se-render/src/lib.rs");

    // Dotted module.symbol (`client.fetch_data`) and Go package (`store.Open`).
    let Resolved::Symbols { symbols, .. } =
        resolve(&reader, &Target::Auto("client.fetch_data".into()))?
    else {
        return Err("client.fetch_data must resolve".into());
    };
    assert_eq!(symbols[0].file.path, "web/client.ts");

    let Resolved::Symbols { symbols, .. } = resolve(&reader, &Target::Auto("store.Open".into()))?
    else {
        return Err("store.Open must resolve".into());
    };
    assert_eq!(symbols[0].file.path, "pkg/store/impl.go");

    // Unknown qualifier for an existing symbol offers real qualified suggestions.
    let Resolved::NotFound { suggestions } =
        resolve(&reader, &Target::Auto("wrongmod::text".into()))?
    else {
        return Err("wrongmod::text must not resolve".into());
    };
    assert!(
        suggestions.iter().any(|s| s == "terminal::text"),
        "expected qualified suggestion terminal::text, got {suggestions:?}"
    );
    Ok(())
}

#[test]
fn common_name_refs_ignore_local_vars_fields_and_prose() -> TestResult {
    let repo = TestRepo::build(
        "refs-common-name",
        &[
            (
                "crates/se-render/src/terminal.rs",
                "pub fn text(s: &str) -> String { s.to_owned() }\n",
            ),
            (
                "crates/se-render/src/ui.rs",
                concat!(
                    "use crate::terminal;\n",
                    "pub struct Row { pub text: String }\n",
                    "pub fn draw(text: &str, row: &Row) -> String {\n",
                    "    let text = text.trim();\n",
                    "    let _ = row.text.len();\n",
                    "    let _ = text.len();\n",
                    "    let _ = format!(\"{}\", text);\n",
                    "    terminal::text(text)\n",
                    "}\n",
                ),
            ),
            (
                "crates/unrelated/src/doc.rs",
                concat!(
                    "pub struct Note { pub text: String }\n",
                    "pub fn show(text: &str, n: &Note) {\n",
                    "    let _ = n.text.as_str();\n",
                    "    let _ = text;\n",
                    "}\n",
                ),
            ),
            ("README.md", "Use terminal text to format text output.\n"),
            ("notes.txt", "plain prose text mention\n"),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(found) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("terminal::text".into())),
    )?
    else {
        return Err("terminal::text must resolve".into());
    };
    let paths: Vec<&str> = found.groups.iter().map(|g| g.path.as_str()).collect();
    assert_eq!(paths, ["crates/se-render/src/ui.rs"]);
    let lines: Vec<(u32, ReferenceKind)> = found.groups[0]
        .lines
        .iter()
        .map(|l| (l.line, l.kind))
        .collect();
    assert_eq!(lines, [(8, ReferenceKind::Call)]);

    // ReferenceKind filter on RefsRequest.
    let mut only_imports = RefsRequest::new(Target::Auto("terminal::text".into()));
    only_imports.kinds = vec![ReferenceKind::Import];
    let Answer::Found(imp_only) = refs(&reader, &repo.root, &only_imports)? else {
        return Err("filtered refs must resolve".into());
    };
    assert!(imp_only.groups.is_empty());
    Ok(())
}

#[test]
fn find_prioritizes_exact_symbols_over_body_and_comments_and_renders_honestly() -> TestResult {
    let repo = TestRepo::build(
        "find-honesty",
        &[
            (
                "crates/se-render/src/terminal.rs",
                "pub fn text(s: &str) -> String { s.to_owned() }\n",
            ),
            (
                "crates/a/src/noise.rs",
                concat!(
                    "// comment mentioning text\n",
                    "pub fn helper() {\n",
                    "    let text = 1;\n",
                    "    let _ = text;\n",
                    "}\n",
                ),
            ),
            ("crates/a/src/cfg.rs", "pub fn config() {}\n"),
            ("crates/z/src/cfg.rs", "pub struct Config;\n"),
        ],
    )?;
    let reader = repo.reader()?;

    let mut req = SearchRequest::new("text");
    req.deadline = Duration::from_secs(30);
    let outcome = search(&reader, &repo.root, &req)?;
    let first = outcome.hits.first().ok_or("text must have hits")?;
    assert_eq!(first.field, HitField::Symbol);
    assert_eq!(first.path, "crates/se-render/src/terminal.rs");
    // Code body line ranks above comment body line.
    let code_pos = outcome
        .hits
        .iter()
        .position(|h| h.path == "crates/a/src/noise.rs" && h.line == 3)
        .ok_or("code line missing")?;
    let comment_pos = outcome
        .hits
        .iter()
        .position(|h| h.path == "crates/a/src/noise.rs" && h.line == 1)
        .ok_or("comment line missing")?;
    assert!(
        code_pos < comment_pos,
        "code line must outrank comment line"
    );

    // Exact-case symbol (`Config`) outranks lowercase (`config`) despite path order.
    let mut cfg_req = SearchRequest::new("Config");
    cfg_req.deadline = Duration::from_secs(30);
    let cfg_out = search(&reader, &repo.root, &cfg_req)?;
    assert_eq!(cfg_out.hits[0].path, "crates/z/src/cfg.rs");

    // Qualified find (`se_render::terminal::text`) finds the exact symbol.
    let mut qual_req = SearchRequest::new("se_render::terminal::text");
    qual_req.deadline = Duration::from_secs(30);
    let qual_out = search(&reader, &repo.root, &qual_req)?;
    assert_eq!(qual_out.hits[0].field, HitField::Symbol);
    assert_eq!(qual_out.hits[0].path, "crates/se-render/src/terminal.rs");

    Ok(())
}

#[test]
fn render_hit_line_distinguishes_symbol_path_and_text_hits() -> TestResult {
    let pointer =
        |path: &str, line: Option<u32>| -> Result<CodePointer, Box<dyn std::error::Error>> {
            Ok(CodePointer {
                file: FileId([1; 16]),
                path: RelativePath::new(path)?,
                span: line.map(|l| Span {
                    start: Position {
                        line: l,
                        byte_column: 0,
                    },
                    end: Position {
                        line: l,
                        byte_column: 0,
                    },
                    start_byte: 0,
                    end_byte: 0,
                }),
                content_hash: None,
                freshness: SnapshotFreshness::Current,
            })
        };
    let sym_hit = SearchHit {
        target: HitTarget::Code(CodeHit {
            pointer: pointer("crates/se-render/src/terminal.rs", Some(1))?,
            symbol: None,
            name: "pub fn text(s: &str)".into(),
            kind: Some(SymbolKind::Function),
            method: FindMethod::ExactName,
            accuracy: None,
            enclosing_name: None,
        }),
        reason: HitReason {
            mode: SearchMode::Exact,
            match_tier: 100,
            last_touch_unix_ms: None,
            edited_by: None,
            cited_messages: 0,
            text_only: false,
            related: false,
            matched: Vec::new(),
        },
        rank_version: 5,
        body: None,
    };
    let path_hit = SearchHit {
        target: HitTarget::Code(CodeHit {
            pointer: pointer("crates/se-render/src/text.rs", None)?,
            symbol: None,
            name: "crates/se-render/src/text.rs".into(),
            kind: None,
            method: FindMethod::MetadataFts,
            accuracy: None,
            enclosing_name: None,
        }),
        reason: sym_hit.reason.clone(),
        rank_version: 5,
        body: None,
    };
    let text_hit = SearchHit {
        target: HitTarget::Code(CodeHit {
            pointer: pointer("crates/a/src/noise.rs", Some(1))?,
            symbol: None,
            name: "// comment mentioning text".into(),
            kind: None,
            method: FindMethod::Text,
            accuracy: None,
            enclosing_name: None,
        }),
        reason: HitReason {
            text_only: true,
            ..sym_hit.reason.clone()
        },
        rank_version: 5,
        body: None,
    };
    let sym_line = render::hit_line(&sym_hit);
    let path_line = render::hit_line(&path_hit);
    let text_line = render::hit_line(&text_hit);
    assert_eq!(
        sym_line,
        "crates/se-render/src/terminal.rs:1 definition: pub fn text(s: &str)"
    );
    // The path is said once, and why it matched.
    assert_eq!(path_line, "crates/se-render/src/text.rs (path match)");
    assert_eq!(
        text_line,
        "crates/a/src/noise.rs:1 // comment mentioning text"
    );

    Ok(())
}

/// Types, classes and constants that share a name with one in a module the
/// file imports something else of, or merely stands beside.
#[test]
fn a_use_is_certain_only_where_the_name_itself_is_imported() -> TestResult {
    let repo = TestRepo::build(
        "refs-namesakes",
        &[
            (
                "py/mail_cli.py",
                "class Fixture:\n    pass\nLIMIT = 1\ndef helper():\n    pass\n",
            ),
            (
                "py/review.py",
                "from mail_cli import helper\nclass Fixture:\n    pass\nLIMIT = 2\nx = Fixture()\n",
            ),
            (
                "py/named.py",
                "from mail_cli import (\n    Fixture,\n    LIMIT as MOST,\n)\nf = Fixture()\nprint(MOST)\n",
            ),
            (
                "py/both.py",
                "import review\nfrom mail_cli import Fixture\ng = Fixture()\n",
            ),
            ("py/spaced.py", "import review\nh = review.Fixture()\n"),
            ("py/open.py", "from mail_cli import *\nk = Fixture()\n"),
            (
                "py/beside.py",
                "def made(Fixture):\n    pass\nmade(Fixture)\n",
            ),
            ("ts/a.ts", "export class Conf {}\n"),
            ("ts/b.ts", "export class Conf {}\nexport function fb() {}\n"),
            (
                "ts/c.ts",
                "import { Conf } from \"./a\"\nimport { fb } from \"./b\"\nfb()\nexport const c = new Conf()\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let uses = |target: &str,
                sure: bool|
     -> Result<Vec<(String, u32)>, Box<dyn std::error::Error>> {
        let request = RefsRequest::new(Target::Auto(target.into()));
        let Answer::Found(found) = refs(&reader, &repo.root, &request)? else {
            return Err(format!("{target} must resolve").into());
        };
        let groups = found.groups.iter();
        let groups = groups.filter(|group| (group.accuracy == RefAccuracy::ImportedFile) == sure);
        let mut lines: Vec<(String, u32)> = groups
            .flat_map(|group| {
                group
                    .lines
                    .iter()
                    .map(|line| (group.path.clone(), line.line))
            })
            .collect();
        lines.sort();
        Ok(lines)
    };
    let at = |lines: &[(&str, u32)]| -> Vec<(String, u32)> {
        let lines = lines.iter();
        lines
            .map(|(path, line)| ((*path).to_owned(), *line))
            .collect()
    };
    assert_eq!(
        uses("py/review.py:2", true)?,
        at(&[("py/review.py", 5), ("py/spaced.py", 2)])
    );
    assert_eq!(
        uses("py/mail_cli.py:1", true)?,
        at(&[
            ("py/both.py", 2),
            ("py/both.py", 3),
            ("py/named.py", 2),
            ("py/named.py", 5),
            ("py/open.py", 2),
        ])
    );
    assert_eq!(uses("py/mail_cli.py:1", false)?, at(&[("py/beside.py", 3)]));
    assert_eq!(uses("ts/b.ts:1", true)?, at(&[]));
    assert_eq!(
        uses("ts/a.ts:1", true)?,
        at(&[("ts/c.ts", 1), ("ts/c.ts", 4)])
    );
    Ok(())
}

/// Many types of the name in another language leave no one in doubt.
#[test]
fn a_file_that_imports_a_namesake_is_no_possible_use_however_common_the_name() -> TestResult {
    let rust: Vec<String> = (0..70).map(|n| format!("a/s{n:02}.rs")).collect();
    let mut files: Vec<(&str, &str)> = rust
        .iter()
        .map(|path| (path.as_str(), "pub struct Fixture;\n"))
        .collect();
    files.extend([
        ("py/mail_cli.py", "class Fixture:\n    pass\n"),
        ("py/review.py", "class Fixture:\n    pass\nx = Fixture()\n"),
        (
            "py/user.py",
            "from mail_cli import Fixture\nf = Fixture()\n",
        ),
    ]);
    let repo = TestRepo::build("refs-common-namesake", &files)?;
    let request = RefsRequest::new(Target::Auto("py/review.py:1".into()));
    let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
        return Err("the class must resolve".into());
    };
    let paths: Vec<&str> = found
        .groups
        .iter()
        .map(|group| group.path.as_str())
        .collect();
    assert_eq!(paths, ["py/review.py"], "{found:?}");
    Ok(())
}

/// A path in the code to one item of a module brings no other name of it, so
/// an import by name from elsewhere is what the bare name means.
#[test]
fn an_import_by_name_beats_a_path_to_something_beside_a_namesake() -> TestResult {
    let user = |from: &str| {
        format!(
            "use crate::{from}::Outline;\npub fn r(o: Outline) {{\n    crate::outline::draw();\n}}\n"
        )
    };
    let (wire, prelude) = (user("wire"), user("prelude"));
    let both = format!("{wire}pub fn q(o: crate::outline::Outline) {{}}\n");
    let repo = TestRepo::build(
        "refs-named-elsewhere",
        &[
            (
                "src/lib.rs",
                "mod outline;\nmod prelude;\nmod wire;\nmod a;\nmod b;\nmod c;\n",
            ),
            ("src/outline.rs", "pub struct Outline;\npub fn draw() {}\n"),
            ("src/wire.rs", "pub struct Outline;\n"),
            ("src/prelude.rs", "pub use crate::outline::Outline;\n"),
            ("src/a.rs", wire.as_str()),
            ("src/b.rs", prelude.as_str()),
            ("src/c.rs", both.as_str()),
        ],
    )?;
    let request = RefsRequest::new(Target::Auto("src/outline.rs:1".into()));
    let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
        return Err("the struct must resolve".into());
    };
    let sure = |path: &str| -> Vec<u32> {
        let groups = found.groups.iter().filter(|group| group.path == path);
        let groups = groups.filter(|group| group.accuracy == RefAccuracy::ImportedFile);
        groups
            .flat_map(|group| group.lines.iter().map(|line| line.line))
            .collect()
    };
    assert_eq!(sure("src/a.rs"), [0u32; 0], "{found:?}");
    assert_eq!(sure("src/b.rs"), [2], "{found:?}");
    assert_eq!(sure("src/c.rs"), [5], "{found:?}");
    Ok(())
}
