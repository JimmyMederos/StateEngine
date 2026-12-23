//! End-to-end tests for Atlas import resolution, reference precision, impact
//! walking, and parser/indexer resilience:
//! - Go multi-file package & `go.mod` module-root import resolution
//! - Rust workspace manifest crates, inline qualified paths, `pub use` & TS barrel re-exports
//! - Case-sensitive symbol refs & tightest enclosing symbol
//! - Intra-file caller chains in `impact` & ref/re-export test discovery
//! - Overlong lines (>4 KiB), TS `${...}` template literals, and oversized (>1 MiB) ignore files
mod support;

use se_atlas::index::{
    extract::{SymbolKind, extract, flags},
    rules::MAX_RULE_BYTES,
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

    // auth.ts -> core/index.ts -> web/index.ts -> app/login.ts is a 3-edge chain.
    let mut ts_req = ImpactRequest::new(Target::Symbol("verifyToken".into()));
    ts_req.depth = 3;
    let Answer::Found(ts_imp) = impact_with_source(&reader, Some(&repo.root), &ts_req)? else {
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

    // Oversized (>1 MiB) ignore files fail closed for their governed subtree
    // while unaffected sibling subtrees continue to be discovered.
    let dir = TempDir::new("oversized-ignore")?;
    dir.write(
        "sub/.gitignore",
        &format!("private/local.ts\n{}\n", "#".repeat(MAX_RULE_BYTES)),
    )?;
    dir.write("sub/private/local.ts", "export const secretToken = 1;\n")?;
    dir.write("sub/sibling.ts", "export const alsoBlocked = 2;\n")?;
    dir.write("other/public.ts", "export const keepIndexing = 3;\n")?;
    let root = se_atlas::index::custody::IndexSourceRoot::open(dir.path())?;
    let discovery = discover(&root, &WalkOptions::default())?;
    assert!(discovery.files.iter().any(|f| f == "other/public.ts"));
    assert!(!discovery.files.iter().any(|f| f.starts_with("sub/")));
    assert_eq!(discovery.oversized_ignore_files, 1);
    assert!(!discovery.complete);

    let root_oversized = TempDir::new("oversized-root-ignore")?;
    root_oversized.write(
        ".gitignore",
        &format!("src/main.rs\n{}\n", "#".repeat(MAX_RULE_BYTES)),
    )?;
    root_oversized.write("src/main.rs", "pub fn must_not_expose() {}\n")?;
    let root_only = se_atlas::index::custody::IndexSourceRoot::open(root_oversized.path())?;
    let root_disc = discover(&root_only, &WalkOptions::default())?;
    assert!(root_disc.files.is_empty());
    assert_eq!(root_disc.oversized_ignore_files, 1);
    assert!(!root_disc.complete);

    // Calls past byte 4,096 on a multi-line file are tokenized and found
    // in reference candidates, and so is a word past the first megabyte.
    let long_line_src = format!(
        "use crate::def::late_line_target;\npub fn pad_a() {{}}\npub fn pad_b() {{}}\npub fn caller() {{\n    let _s = \"{}\"; late_line_target();\n}}\n",
        "x".repeat(5_000)
    );
    let long_repo = TestRepo::build(
        "long-line-refs",
        &[
            ("src/def.rs", "pub fn late_line_target() {}\n"),
            ("src/long_line.rs", &long_line_src),
        ],
    )?;
    let long_ex = extract("src/long_line.rs", long_line_src.as_bytes(), false);
    assert_eq!(long_ex.flags & flags::TRUNCATED, 0);
    assert!(long_ex.tokens.iter().any(|(t, _)| t == "late_line_target"));
    let Answer::Found(long_refs) = refs(
        &long_repo.reader()?,
        &long_repo.root,
        &RefsRequest::new(Target::Symbol("late_line_target".into())),
    )?
    else {
        return Err("late_line_target must resolve".into());
    };
    let long_group = long_refs
        .groups
        .iter()
        .find(|g| g.path == "src/long_line.rs")
        .ok_or("src/long_line.rs call past 4 KiB missing from refs")?;
    assert_eq!(long_group.accuracy, RefAccuracy::ImportedFile);
    assert!(long_group.lines.iter().any(|l| l.line == 5));

    let huge_src = format!("{}let last_of_all = 1;\n", "let a = 1;\n".repeat(100_000));
    let huge_ex = extract("src/huge.rs", huge_src.as_bytes(), false);
    assert_eq!(huge_ex.flags & flags::TRUNCATED, 0);
    assert!(huge_ex.tokens.iter().any(|(t, _)| t == "last_of_all"));
    Ok(())
}

fn expect_refs(
    repo: &TestRepo,
    target: Target,
) -> Result<se_atlas::query::refs::Refs, Box<dyn std::error::Error>> {
    let reader = repo.reader()?;
    match refs(&reader, &repo.root, &RefsRequest::new(target))? {
        Answer::Found(found) => Ok(found),
        other => Err(format!("expected Found refs, got {other:?}").into()),
    }
}

#[test]
fn ts_selective_reexports_block_unrelated_symbols_and_map_aliases() -> TestResult {
    let repo = TestRepo::build(
        "ts-selective-reexports",
        &[
            (
                "web/core/defs.ts",
                "export function AlphaSym() {}\nexport function BetaSym() {}\nexport function GammaSym() {}\n",
            ),
            (
                "web/core/barrel.ts",
                "export { AlphaSym, GammaSym as MidGamma } from './defs';\n",
            ),
            (
                "web/core/outer.ts",
                "export { AlphaSym, MidGamma as FinalGamma } from './barrel';\n",
            ),
            ("web/core/wild.ts", "export * from './defs';\n"),
            (
                "web/app/uses_a.ts",
                "import { AlphaSym } from '../core/outer';\nexport function runA() { AlphaSym(); }\n",
            ),
            (
                "web/app/uses_b.ts",
                "import { AlphaSym } from '../core/outer';\nexport function runB() { AlphaSym(); BetaSym(); }\n",
            ),
            (
                "web/app/uses_gamma.ts",
                "import { FinalGamma } from '../core/outer';\nexport function runG() { FinalGamma(); }\n",
            ),
            (
                "web/app/uses_wild_b.ts",
                "import { BetaSym } from '../core/wild';\nexport function runWild() { BetaSym(); }\n",
            ),
        ],
    )?;

    let alpha = expect_refs(&repo, Target::Symbol("AlphaSym".into()))?;
    assert_eq!(
        alpha
            .groups
            .iter()
            .find(|g| g.path == "web/app/uses_a.ts")
            .map(|g| g.accuracy),
        Some(RefAccuracy::ImportedFile)
    );

    let beta = expect_refs(&repo, Target::Symbol("BetaSym".into()))?;
    assert_ne!(
        beta.groups
            .iter()
            .find(|g| g.path == "web/app/uses_b.ts")
            .map(|g| g.accuracy),
        Some(RefAccuracy::ImportedFile)
    );
    assert_eq!(
        beta.groups
            .iter()
            .find(|g| g.path == "web/app/uses_wild_b.ts")
            .map(|g| g.accuracy),
        Some(RefAccuracy::ImportedFile)
    );

    let Answer::Found(beta_imp) = impact_with_source(
        &repo.reader()?,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("BetaSym".into())),
    )?
    else {
        return Err("BetaSym impact must resolve".into());
    };
    assert!(
        !beta_imp
            .callers
            .items
            .iter()
            .any(|c| c.path == "web/app/uses_b.ts" && c.via == CallerVia::Imports)
    );

    let gamma = expect_refs(&repo, Target::Symbol("GammaSym".into()))?;
    assert_eq!(
        gamma
            .groups
            .iter()
            .find(|g| g.path == "web/app/uses_gamma.ts")
            .map(|g| g.accuracy),
        Some(RefAccuracy::ImportedFile)
    );

    let file_refs = expect_refs(&repo, Target::File("web/core/defs.ts".into()))?;
    assert!(file_refs.imported_candidates >= 4);
    Ok(())
}

#[test]
fn rust_selective_reexports_block_unrelated_symbols_and_map_aliases() -> TestResult {
    let repo = TestRepo::build(
        "rust-selective-reexports",
        &[
            (
                "crates/m/Cargo.toml",
                "[package]\nname = \"m\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/m/src/inner.rs",
                "pub fn rust_alpha() {}\npub fn rust_beta() {}\npub fn rust_gamma() {}\n",
            ),
            (
                "crates/m/src/lib.rs",
                "mod inner;\npub use inner::{rust_alpha, rust_gamma as rust_gamma_alias};\n",
            ),
            (
                "crates/app/src/main.rs",
                "use m::{rust_alpha, rust_gamma_alias};\nfn main() { rust_alpha(); rust_gamma_alias(); rust_beta(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(rust_beta_imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("rust_beta".into())),
    )?
    else {
        return Err("rust_beta must resolve".into());
    };
    assert!(
        !rust_beta_imp
            .callers
            .items
            .iter()
            .any(|c| c.path == "crates/app/src/main.rs" && c.via == CallerVia::Imports)
    );
    let Answer::Found(rust_gamma_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("rust_gamma".into())),
    )?
    else {
        return Err("rust_gamma must resolve".into());
    };
    let app_main = rust_gamma_refs
        .groups
        .iter()
        .find(|g| g.path == "crates/app/src/main.rs")
        .ok_or("Rust aliased re-export rust_gamma_alias missing")?;
    assert_eq!(app_main.accuracy, RefAccuracy::ImportedFile);
    Ok(())
}

#[test]
fn manifest_only_edit_relinks_on_reopen_without_touching_importers() -> TestResult {
    let dir = TempDir::new("manifest-relink")?;
    let state = TempDir::new("manifest-relink-state")?;
    dir.write(
        "crates/a/Cargo.toml",
        "[package]\nname = \"pkg-a\"\n[lib]\nname = \"target_crate\"\n",
    )?;
    dir.write("crates/a/src/lib.rs", "pub fn from_a() {}\n")?;
    dir.write(
        "crates/b/Cargo.toml",
        "[package]\nname = \"pkg-b\"\n[lib]\nname = \"other_crate\"\n",
    )?;
    dir.write("crates/b/src/lib.rs", "pub fn from_b() {}\n")?;
    dir.write(
        "crates/app/src/main.rs",
        "use target_crate::from_b;\nfn main() { from_b(); }\n",
    )?;
    let db = state.join("atlas.db");
    let root = se_atlas::index::custody::IndexSourceRoot::open(dir.path())?;
    let (mut store, _) = se_atlas::index::store::Store::open(&db, &Default::default())?;
    store.cold_build(&root, &Default::default())?;
    let target_before: String = store.connection().query_row(
        "SELECT dst.path FROM imp i
         JOIN files src ON src.id = i.file
         JOIN files dst ON dst.id = i.target_file
         WHERE src.path = 'crates/app/src/main.rs'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(target_before, "crates/a/src/lib.rs");
    drop(store);

    // Edit only Cargo.toml manifests while stopped; leave crates/app/src/main.rs untouched.
    dir.write(
        "crates/a/Cargo.toml",
        "[package]\nname = \"pkg-a\"\n[lib]\nname = \"old_crate\"\n",
    )?;
    dir.write(
        "crates/b/Cargo.toml",
        "[package]\nname = \"pkg-b\"\n[lib]\nname = \"target_crate\"\n",
    )?;
    let (mut store, _) = se_atlas::index::store::Store::open(&db, &Default::default())?;
    let disc = discover(&root, &WalkOptions::default())?;
    let mut resolver = se_atlas::index::extract::imports::Resolver::from_root(
        &root,
        disc.files.iter().map(String::as_str),
    );
    store.index_path(&root, &mut resolver, "crates/a/Cargo.toml")?;
    store.index_path(&root, &mut resolver, "crates/b/Cargo.toml")?;
    store.relink(&resolver)?;
    let target_after: String = store.connection().query_row(
        "SELECT dst.path FROM imp i
         JOIN files src ON src.id = i.file
         JOIN files dst ON dst.id = i.target_file
         WHERE src.path = 'crates/app/src/main.rs'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(target_after, "crates/b/src/lib.rs");
    Ok(())
}

#[test]
fn impact_propagates_incomplete_evidence_on_unreadable_source_limit_and_deadline() -> TestResult {
    // 1. Deleted/unreadable defining file marks incomplete.unreadable_source + more_is_floor
    let repo = TestRepo::build(
        "impact-unreadable",
        &[("src/mod.rs", "fn leaf() {}\npub fn outer() { leaf(); }\n")],
    )?;
    let reader = repo.reader()?;
    std::fs::remove_file(repo.repo.join("src/mod.rs"))?;
    let Answer::Found(unreadable) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("leaf".into())),
    )?
    else {
        return Err("leaf must resolve".into());
    };
    assert!(unreadable.incomplete.unreadable_source);
    assert!(unreadable.callers.more_is_floor);
    assert!(unreadable.tests.more_is_floor);

    // 2. Intra-file caller chain deeper than MAX_INTRA_DEPTH (4) marks limit_reached
    let deep_repo = TestRepo::build(
        "impact-deep-intra",
        &[(
            "src/chain.rs",
            "fn f0() {}\nfn f1() { f0(); }\nfn f2() { f1(); }\nfn f3() { f2(); }\nfn f4() { f3(); }\npub fn f5() { f4(); }\n",
        )],
    )?;
    let Answer::Found(capped) = impact_with_source(
        &deep_repo.reader()?,
        Some(&deep_repo.root),
        &ImpactRequest::new(Target::Symbol("f0".into())),
    )?
    else {
        return Err("f0 must resolve".into());
    };
    assert!(capped.incomplete.limit_reached);
    assert!(capped.callers.more_is_floor);
    assert!(capped.tests.more_is_floor);

    // 3. Zero deadline marks deadline_reached + floor
    let mut expired_req = ImpactRequest::new(Target::Symbol("f0".into()));
    expired_req.deadline = std::time::Duration::ZERO;
    let Answer::Found(expired) =
        impact_with_source(&deep_repo.reader()?, Some(&deep_repo.root), &expired_req)?
    else {
        return Err("f0 must resolve on zero deadline".into());
    };
    assert!(expired.deadline_reached);
    assert!(expired.callers.more_is_floor);
    assert!(expired.tests.more_is_floor);
    Ok(())
}

#[test]
fn imp_schema_rejects_duplicate_unresolved_and_coexisting_resolved_rows() -> TestResult {
    let state = TempDir::new("imp-schema-invariants")?;
    let (store, _) =
        se_atlas::index::store::Store::open(&state.join("atlas.db"), &Default::default())?;
    let conn = store.connection();
    conn.execute(
        "INSERT INTO imp(file, spelling, target_file, kind, reexport) VALUES (1, 'dep', NULL, 1, 0)",
        [],
    )?;
    // Duplicate unresolved row must be rejected by imp_unresolved unique index.
    assert!(
        conn.execute(
            "INSERT INTO imp(file, spelling, target_file, kind, reexport) VALUES (1, 'dep', NULL, 1, 0)",
            [],
        )
        .is_err()
    );
    // Resolved edge coexisting with unresolved row must be rejected by trigger.
    assert!(
        conn.execute(
            "INSERT INTO imp(file, spelling, target_file, kind, reexport) VALUES (1, 'dep', 2, 1, 0)",
            [],
        )
        .is_err()
    );
    // Unresolved row coexisting with resolved edge must be rejected by trigger.
    conn.execute(
        "INSERT INTO imp(file, spelling, target_file, kind, reexport) VALUES (1, 'pkg', 2, 1, 0)",
        [],
    )?;
    assert!(
        conn.execute(
            "INSERT INTO imp(file, spelling, target_file, kind, reexport) VALUES (1, 'pkg', NULL, 1, 0)",
            [],
        )
        .is_err()
    );
    // Updating one of two resolved rows to NULL must be rejected by UPDATE trigger.
    conn.execute(
        "INSERT INTO imp(file, spelling, target_file, kind, reexport) VALUES (1, 'pkg', 3, 1, 0)",
        [],
    )?;
    assert!(
        conn.execute(
            "UPDATE imp SET target_file = NULL WHERE file = 1 AND spelling = 'pkg' AND target_file = 3",
            [],
        )
        .is_err()
    );
    Ok(())
}
