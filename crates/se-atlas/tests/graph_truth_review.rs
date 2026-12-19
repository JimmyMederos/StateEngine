//! End-to-end tests for Atlas import resolution, reference precision, impact
//! walking, and parser/indexer resilience:
//! - Go multi-file package & `go.mod` module-root import resolution
//! - Rust workspace manifest crates, inline qualified paths, `pub use` & TS barrel re-exports
//! - Case-sensitive symbol refs & tightest enclosing symbol
//! - Intra-file caller chains in `impact` & ref/re-export test discovery
//! - Overlong lines (>4 KiB), TS `${...}` template literals, and oversized (>64 KiB) ignore files
mod support;

use se_atlas::index::{
    extract::{SymbolKind, extract, flags},
    walk::{WalkOptions, discover},
};
use se_atlas::query::{
    Answer, Target,
    impact::{CallerVia, ImpactRequest, impact_with_source},
    refs::{RefAccuracy, RefsRequest, refs},
};
use support::{TempDir, TestRepo, TestResult};

#[test]
fn go_package_imports_resolve_all_non_test_files_and_go_mod_root() -> TestResult {
    let repo = TestRepo::build(
        "go-mod-multi-file",
        &[
            ("go.mod", "module example.com/acme/demo\n\ngo 1.22\n"),
            (
                "root.go",
                "package demo\nfunc RootEntry() int { return 1 }\n",
            ),
            (
                "pkg/alpha.go",
                "package pkg\nfunc AlphaHelper() int { return 1 }\n",
            ),
            (
                "pkg/beta.go",
                "package pkg\nfunc BetaHelper() int { return 2 }\n",
            ),
            (
                "pkg/beta_test.go",
                "package pkg\nimport \"testing\"\nfunc TestBeta(t *testing.T) { _ = BetaHelper() }\n",
            ),
            (
                "cmd/main.go",
                "package main\nimport (\n\t\"example.com/acme/demo\"\n\t\"example.com/acme/demo/pkg\"\n)\nfunc run() int { return demo.RootEntry() + pkg.BetaHelper() }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;

    for sym in ["BetaHelper", "RootEntry"] {
        let Answer::Found(found) = refs(
            &reader,
            &repo.root,
            &RefsRequest::new(Target::Symbol(sym.into())),
        )?
        else {
            return Err(format!("{sym} must resolve").into());
        };
        let main = found
            .groups
            .iter()
            .find(|g| g.path == "cmd/main.go")
            .ok_or_else(|| format!("cmd/main.go missing from {sym} refs"))?;
        assert_eq!(main.accuracy, RefAccuracy::ImportedFile);
        assert_eq!(
            main.lines[0].enclosing.as_ref().map(|e| e.name.as_str()),
            Some("run")
        );
    }

    let prod_to_test: i64 = repo.store.connection().query_row(
        "SELECT COUNT(*) FROM imp i
         JOIN files src ON src.id = i.file
         JOIN files dst ON dst.id = i.target_file
         WHERE src.path = 'cmd/main.go' AND dst.path = 'pkg/beta_test.go'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(prod_to_test, 0, "production import must exclude _test.go");

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("BetaHelper".into())),
    )?
    else {
        return Err("BetaHelper impact must resolve".into());
    };
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "cmd/main.go" && c.via == CallerVia::Imports)
    );
    assert!(imp.tests.items.iter().any(|t| t.path == "pkg/beta_test.go"));
    Ok(())
}

#[test]
fn rust_hyphenated_crates_and_pub_use_reexports_resolve_cross_crate() -> TestResult {
    let repo = TestRepo::build(
        "rust-reexport-resolution",
        &[
            (
                "crates/my-core/Cargo.toml",
                "[package]\nname = \"my-core\"\nversion = \"0.1.0\"\n",
            ),
            ("crates/my-core/src/lib.rs", "pub mod remote;\n"),
            (
                "crates/my-core/src/remote.rs",
                "mod launch;\npub use launch::{plan_launch};\n",
            ),
            (
                "crates/my-core/src/remote/launch.rs",
                "pub fn plan_launch() -> u32 { 42 }\n",
            ),
            (
                "crates/custom-dir/Cargo.toml",
                "[package]\nname = \"custom-pkg\"\n[lib]\nname = \"custom_lib\"\npath = \"src/entry.rs\"\n",
            ),
            ("crates/custom-dir/src/entry.rs", "pub fn custom_fn() {}\n"),
            (
                "crates/my-host/Cargo.toml",
                "[package]\nname = \"my-host\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/my-host/src/service.rs",
                "use custom_lib::custom_fn;\npub fn execute() -> u32 {\n    custom_fn();\n    my_core::remote::plan_launch()\n}\n",
            ),
            (
                "crates/my-host/tests/remote_integration.rs",
                "#[test]\nfn calls_plan_launch() { let _ = my_core::remote::plan_launch(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;

    for (sym, expected_enclosing) in [("plan_launch", "execute"), ("custom_fn", "execute")] {
        let Answer::Found(found) = refs(
            &reader,
            &repo.root,
            &RefsRequest::new(Target::Symbol(sym.into())),
        )?
        else {
            return Err(format!("{sym} must resolve").into());
        };
        let svc = found
            .groups
            .iter()
            .find(|g| g.path == "crates/my-host/src/service.rs")
            .ok_or_else(|| format!("service.rs missing from {sym} refs"))?;
        assert_eq!(svc.accuracy, RefAccuracy::ImportedFile);
        assert!(svc.lines.iter().any(|l| {
            l.enclosing.as_ref().map(|e| e.name.as_str()) == Some(expected_enclosing)
        }));
    }

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("plan_launch".into())),
    )?
    else {
        return Err("plan_launch impact must resolve".into());
    };
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "crates/my-host/src/service.rs" && c.via == CallerVia::Imports)
    );
    assert!(
        imp.tests
            .items
            .iter()
            .any(|t| t.path == "crates/my-host/tests/remote_integration.rs")
    );
    Ok(())
}

#[test]
fn ts_multi_hop_barrels_and_reexport_cycles_resolve_safely() -> TestResult {
    let repo = TestRepo::build(
        "ts-barrel-resolution",
        &[
            (
                "web/core/auth.ts",
                "export function verifyToken() { return true; }\n",
            ),
            (
                "web/core/index.ts",
                "export { verifyToken } from './auth';\n",
            ),
            ("web/index.ts", "export * from './core';\n"),
            (
                "web/app/login.ts",
                "import { verifyToken } from '../index';\nexport function login() { return verifyToken(); }\n",
            ),
            (
                "web/app/login.test.ts",
                "import { verifyToken } from '../index';\nverifyToken();\n",
            ),
            (
                "web/cyc/a.ts",
                "export * from './b';\nexport function cycFn() {}\n",
            ),
            ("web/cyc/b.ts", "export * from './a';\n"),
        ],
    )?;
    let reader = repo.reader()?;

    let Answer::Found(ts_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("verifyToken".into())),
    )?
    else {
        return Err("verifyToken must resolve".into());
    };
    let login = ts_refs
        .groups
        .iter()
        .find(|g| g.path == "web/app/login.ts")
        .ok_or("web/app/login.ts missing from verifyToken refs")?;
    assert_eq!(login.accuracy, RefAccuracy::ImportedFile);

    let Answer::Found(ts_imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("verifyToken".into())),
    )?
    else {
        return Err("verifyToken impact must resolve".into());
    };
    assert!(
        ts_imp
            .callers
            .items
            .iter()
            .any(|c| c.path == "web/app/login.ts" && c.via == CallerVia::Imports)
    );
    assert!(
        ts_imp
            .tests
            .items
            .iter()
            .any(|t| t.path == "web/app/login.test.ts")
    );

    let Answer::Found(_) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("cycFn".into())),
    )?
    else {
        return Err("cycFn must resolve without hanging".into());
    };
    Ok(())
}

#[test]
fn symbol_refs_are_case_sensitive() -> TestResult {
    let repo = TestRepo::build(
        "case-sensitive-refs",
        &[
            (
                "src/continuity/read.rs",
                "pub(super) fn budget(limit: u32) -> u32 { limit }\n",
            ),
            (
                "src/continuity/packet.rs",
                "use super::read;\npub enum OmissionReason { Budget }\npub fn build() -> (OmissionReason, u32) {\n    (OmissionReason::Budget, read::budget(8))\n}\n",
            ),
            (
                "src/continuity/only_enum.rs",
                "use super::packet::OmissionReason;\npub fn tag() -> OmissionReason { OmissionReason::Budget }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(found) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("src/continuity/read.rs:1".into())),
    )?
    else {
        return Err("read.rs:1 must resolve".into());
    };
    assert!(
        !found
            .groups
            .iter()
            .any(|g| g.path == "src/continuity/only_enum.rs"),
        "OmissionReason::Budget must not match fn budget: {:?}",
        found.groups
    );
    Ok(())
}

#[test]
fn intra_file_caller_chains_surface_external_callers_enclosing_and_tests() -> TestResult {
    let repo = TestRepo::build(
        "intra-file-impact",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
            ),
            ("src/lib.rs", "pub mod codex_server;\npub mod launch;\n"),
            (
                "src/codex_server/socket.rs",
                "fn remove_stale_socket() {}\npub(super) fn prepare_control_socket() {\n    remove_stale_socket();\n}\npub(super) fn retire_control_socket() {\n    remove_stale_socket();\n}\n",
            ),
            (
                "src/codex_server.rs",
                "mod socket;\nuse socket::{prepare_control_socket, retire_control_socket};\npub fn ensure_server() { prepare_control_socket(); }\npub fn stop_server() { retire_control_socket(); }\n",
            ),
            (
                "src/launch.rs",
                "use crate::codex_server::ensure_server;\npub fn launch() { ensure_server(); }\n",
            ),
            (
                "tests/codex_server.rs",
                "use demo::codex_server::ensure_server;\n#[test]\nfn covers_socket_path() { ensure_server(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;

    let Answer::Found(sock_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("remove_stale_socket".into())),
    )?
    else {
        return Err("remove_stale_socket refs must resolve".into());
    };
    let sock_group = sock_refs
        .groups
        .iter()
        .find(|g| g.path == "src/codex_server/socket.rs")
        .ok_or("socket.rs group missing")?;
    let enclosing_names: Vec<Option<&str>> = sock_group
        .lines
        .iter()
        .map(|l| l.enclosing.as_ref().map(|e| e.name.as_str()))
        .collect();
    assert_eq!(
        enclosing_names,
        vec![
            Some("prepare_control_socket"),
            Some("retire_control_socket")
        ]
    );

    let Answer::Found(sock_imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("remove_stale_socket".into())),
    )?
    else {
        return Err("remove_stale_socket impact must resolve".into());
    };
    assert!(
        sock_imp
            .callers
            .items
            .iter()
            .any(|c| c.path == "src/codex_server.rs" && c.via == CallerVia::Imports)
    );
    assert!(
        sock_imp
            .callers
            .items
            .iter()
            .any(|c| c.path == "src/launch.rs" && c.via == CallerVia::Dependent)
    );
    assert!(
        sock_imp
            .tests
            .items
            .iter()
            .any(|t| t.path == "tests/codex_server.rs")
    );
    Ok(())
}

#[test]
fn parser_and_indexer_cliffs_preserve_outlines_templates_and_discovery() -> TestResult {
    let overlong_file = format!(
        "pub fn before_blob() -> usize {{ 1 }}\nconst BLOB: &str = \"{}\";\npub fn after_blob() -> usize {{ 2 }}\n",
        "x".repeat(6_000)
    );
    let extracted = extract("src/fixtures.rs", overlong_file.as_bytes(), false);
    assert_eq!(extracted.flags & flags::MINIFIED, 0);
    let names: Vec<&str> = extracted.symbols.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"before_blob") && names.contains(&"after_blob"));

    let ts_src = concat!(
        "export function first(x: string): string {\n",
        "  const a = `${x.replace(/}/g, '').replace(/`/g, '')}`;\n",
        "  const b = `${\n",
        "    // } and ` inside line comment\n",
        "    /* } and ` inside block comment */\n",
        "    x ? `nested ${x}` : ''\n",
        "  }`;\n",
        "  return a + b;\n",
        "}\n",
        "export function afterRegex(): RegExp { return /`/; }\n",
        "export function survivingSymbol(): number { return 42; }\n",
    );
    let ts_extracted = extract("web/template.ts", ts_src.as_bytes(), false);
    let ts_names: Vec<(&str, SymbolKind)> = ts_extracted
        .symbols
        .iter()
        .map(|s| (s.name.as_str(), s.kind))
        .collect();
    assert!(ts_names.contains(&("survivingSymbol", SymbolKind::Function)));
    assert!(ts_names.contains(&("afterRegex", SymbolKind::Function)));

    let dir = TempDir::new("oversized-ignore")?;
    dir.write(".gitignore", &format!("{}\n", "#".repeat(70_000)))?;
    dir.write("src/main.rs", "pub fn keep_indexing() {}\n")?;
    let root = se_atlas::index::custody::IndexSourceRoot::open(dir.path())?;
    let discovery = discover(&root, &WalkOptions::default())?;
    assert!(discovery.files.iter().any(|f| f == "src/main.rs"));
    assert_eq!(discovery.oversized_ignore_files, 1);
    assert!(!discovery.complete);
    Ok(())
}
