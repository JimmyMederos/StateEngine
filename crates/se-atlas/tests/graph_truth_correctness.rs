//! Focused end-to-end tests for Rust re-export facades and type-alias methods,
//! TS template interpolations and consumer named-import aliases, multi-hop
//! impact chains, Go same-package callers and transitive tests, Go stdlib
//! import isolation, and per-file intra-file scoping.
mod support;

use se_atlas::index::extract::{covers::CoverHow, extract, flags};
use se_atlas::query::{
    Answer, Target,
    impact::{CallerVia, ImpactRequest, impact_with_source},
    refs::{RefAccuracy, RefsRequest, refs},
};
use se_types::code::ReferenceKind;
use support::{TestRepo, TestResult};

#[test]
fn large_rust_pub_use_facade_extracts_without_truncation() {
    let mut src = String::from("pub use se_native_proc::{\n");
    for i in 0..105 {
        src.push_str(&format!("    Item{i:03},\n"));
    }
    src.push_str("};\n");
    let ex = extract("crates/se-proc/src/lib.rs", src.as_bytes(), false);
    assert_eq!(ex.flags & flags::TRUNCATED, 0);
    let bindings = &ex.imports[0].reexport_spec.bindings;
    assert_eq!(bindings.len(), 105);
    assert!(bindings.iter().any(|(src, _)| src == "Item104"));
}

#[test]
fn rust_reexported_type_alias_method_is_found_by_refs_and_impact() -> TestResult {
    let repo = TestRepo::build(
        "rust-type-alias-method",
        &[
            (
                "crates/se-local-socket/Cargo.toml",
                "[package]\nname = \"se-local-socket\"\n",
            ),
            ("crates/se-local-socket/src/lib.rs", "pub mod identity;\n"),
            (
                "crates/se-local-socket/src/identity.rs",
                "pub struct ObjectId;\nimpl ObjectId {\n    pub fn local_socket() -> Self { Self }\n}\n",
            ),
            (
                "crates/se-harness/Cargo.toml",
                "[package]\nname = \"se-harness\"\n",
            ),
            (
                "crates/se-harness/src/lib.rs",
                "pub use se_local_socket::identity::ObjectId as LocalSocketId;\n",
            ),
            (
                "crates/se-host/Cargo.toml",
                "[package]\nname = \"se-host\"\n",
            ),
            ("crates/se-host/src/lib.rs", "mod socket;\n"),
            (
                "crates/se-host/src/socket.rs",
                "pub fn observe() { let _ = se_harness::LocalSocketId::local_socket(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(found_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("local_socket".into())),
    )?
    else {
        return Err("local_socket must resolve".into());
    };
    let sock = found_refs
        .groups
        .iter()
        .find(|g| g.path == "crates/se-host/src/socket.rs")
        .ok_or("socket.rs missing from local_socket refs")?;
    assert_eq!(sock.accuracy, RefAccuracy::ImportedFile);
    assert!(sock.lines.iter().any(|l| l.kind == ReferenceKind::Call));

    let Answer::Found(found_imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("local_socket".into())),
    )?
    else {
        return Err("local_socket impact must resolve".into());
    };
    assert!(
        found_imp
            .callers
            .items
            .iter()
            .any(|c| c.path == "crates/se-host/src/socket.rs" && c.via == CallerVia::Imports)
    );
    Ok(())
}

const TS_FIXTURE: &[(&str, &str)] = &[
    (
        "src/greet.ts",
        "export function greet(x: string) { return x; }\nexport function templateOnly(n: number) { return n; }\nexport function otherFn() { return 0; }\n",
    ),
    (
        "src/barrel.ts",
        "export { greet, templateOnly } from './greet';\n",
    ),
    (
        "src/consumer.ts",
        "import { greet, templateOnly as tplAlias } from './barrel';\nexport function run() { return greet(`v=${tplAlias(9)}`); }\n",
    ),
    (
        "src/tpl.ts",
        "import { templateOnly } from './greet';\nexport function fmt() { return `val=${templateOnly(7)}`; }\n",
    ),
    (
        "src/unrelated.ts",
        "import { otherFn as tplAlias } from './greet';\nexport function nope() { return tplAlias(); }\n",
    ),
    (
        "src/consumer.test.ts",
        "import { run } from './consumer';\ntest('run', () => { run(); });\n",
    ),
];

#[test]
fn ts_template_interpolations_and_consumer_aliases() -> TestResult {
    let repo = TestRepo::build("ts-tpl-alias", TS_FIXTURE)?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("templateOnly".into())),
    )?
    else {
        return Err("templateOnly must resolve".into());
    };
    let tpl = r
        .groups
        .iter()
        .find(|g| g.path == "src/tpl.ts")
        .ok_or("src/tpl.ts missing")?;
    assert!(
        tpl.lines
            .iter()
            .any(|l| l.line == 2 && l.kind == ReferenceKind::Call)
    );
    let consumer = r
        .groups
        .iter()
        .find(|g| g.path == "src/consumer.ts")
        .ok_or("src/consumer.ts missing")?;
    assert!(
        consumer
            .lines
            .iter()
            .any(|l| l.line == 2 && l.kind == ReferenceKind::Call)
    );
    assert!(
        !r.groups.iter().any(|g| g.path == "src/unrelated.ts"),
        "unrelated alias must not match: {:?}",
        r.groups
    );
    Ok(())
}

#[test]
fn ts_barrel_multihop_impact_preserves_true_depths() -> TestResult {
    let repo = TestRepo::build("ts-multihop", TS_FIXTURE)?;
    let reader = repo.reader()?;
    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("greet".into())),
    )?
    else {
        return Err("greet impact must resolve".into());
    };
    let barrel = imp
        .callers
        .items
        .iter()
        .find(|c| c.path == "src/barrel.ts")
        .ok_or("barrel missing")?;
    assert_eq!(barrel.depth, 1);
    assert_eq!(barrel.chain, ["src/greet.ts", "src/barrel.ts"]);
    let cons = imp
        .callers
        .items
        .iter()
        .find(|c| c.path == "src/consumer.ts")
        .ok_or("consumer missing")?;
    assert_eq!(cons.depth, 2);
    assert_eq!(
        cons.chain,
        ["src/greet.ts", "src/barrel.ts", "src/consumer.ts"]
    );
    let test = imp
        .tests
        .items
        .iter()
        .find(|t| t.path == "src/consumer.test.ts")
        .ok_or("consumer.test.ts missing")?;
    assert_eq!(
        test.chain,
        [
            "src/greet.ts",
            "src/barrel.ts",
            "src/consumer.ts",
            "src/consumer.test.ts"
        ]
    );
    Ok(())
}

#[test]
fn go_same_package_siblings_transitive_tests_and_stdlib_isolation() -> TestResult {
    let repo = TestRepo::build(
        "go-siblings-and-stdlib",
        &[
            ("go.mod", "module example.com/demo\n\ngo 1.22\n"),
            ("http/local.go", "package http\nfunc LocalHttp() {}\n"),
            (
                "b.go",
                "package demo\nfunc SecondFileFunc() int { return 42 }\n",
            ),
            (
                "c.go",
                "package demo\nfunc Sibling() int { return SecondFileFunc() }\n",
            ),
            (
                "b_test.go",
                "package demo\nimport \"testing\"\nfunc TestB(t *testing.T) { _ = SecondFileFunc() }\n",
            ),
            (
                "cmd/app/main.go",
                "package main\nimport (\n    \"net/http\"\n    \"example.com/demo\"\n)\nfunc Run() int { _ = http.StatusOK; return demo.SecondFileFunc() }\n",
            ),
            (
                "cmd/app/main_test.go",
                "package main\nimport \"testing\"\nfunc TestRun(t *testing.T) { _ = Run() }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("SecondFileFunc".into())),
    )?
    else {
        return Err("SecondFileFunc must resolve".into());
    };
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "c.go" && c.depth == 1 && c.via == CallerVia::Imports),
        "{:?}",
        imp.callers.items
    );
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "cmd/app/main.go" && c.depth == 1 && c.via == CallerVia::Imports),
        "{:?}",
        imp.callers.items
    );
    assert!(
        imp.tests.items.iter().any(|t| t.path == "b_test.go"
            && t.how == Some(CoverHow::SamePackage)
            && t.chain.len() == 2),
        "{:?}",
        imp.tests.items
    );
    assert!(
        imp.tests.items.iter().any(|t| {
            t.path == "cmd/app/main_test.go"
                && t.how == Some(CoverHow::SamePackage)
                && t.chain == ["b.go", "cmd/app/main.go", "cmd/app/main_test.go"]
        }),
        "{:?}",
        imp.tests.items
    );

    // `import "net/http"` must NOT wire to local `http/local.go`.
    let Answer::Found(http_imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::File("http/local.go".into())),
    )?
    else {
        return Err("http/local.go must resolve".into());
    };
    assert!(
        http_imp.callers.items.is_empty(),
        "stdlib net/http must not wire to local http/: {:?}",
        http_imp.callers.items
    );
    Ok(())
}

#[test]
fn intra_file_extra_names_do_not_cross_product_across_defining_files() -> TestResult {
    let repo = TestRepo::build(
        "intra-per-file-scope",
        &[
            (
                "src/a.rs",
                "fn shared_priv() {}\npub fn alpha_entry() { shared_priv(); }\n",
            ),
            (
                "src/b.rs",
                "fn shared_priv() {}\npub fn beta_entry() { shared_priv(); }\n",
            ),
            (
                "src/use_a_with_beta_word.rs",
                "use crate::a::other;\npub fn call() { let _ = beta_entry; }\n",
            ),
            (
                "src/use_b_real.rs",
                "use crate::b::beta_entry;\npub fn real_b() { beta_entry(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let mut req = ImpactRequest::new(Target::Symbol("shared_priv".into()));
    req.include_name_only = false;
    let Answer::Found(imp) = impact_with_source(&reader, Some(&repo.root), &req)? else {
        return Err("shared_priv must resolve".into());
    };
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/use_b_real.rs"),
        "{:?}",
        imp.callers.items
    );
    assert!(
        !imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/use_a_with_beta_word.rs"),
        "extra_names from b.rs must not cross-product onto importers of a.rs: {:?}",
        imp.callers.items
    );
    Ok(())
}

#[test]
fn rust_consumer_named_import_alias_is_found_by_refs_and_impact() -> TestResult {
    let repo = TestRepo::build(
        "rust-consumer-alias",
        &[
            (
                "src/lib.rs",
                "mod defs;
mod caller;
mod other;
",
            ),
            (
                "src/defs.rs",
                "pub fn orig_fn() -> u32 { 1 }
pub fn decoy_fn() -> u32 { 2 }
",
            ),
            (
                "src/caller.rs",
                "use crate::defs::orig_fn as aliased_fn;
pub fn run() -> u32 { aliased_fn() }
",
            ),
            (
                "src/other.rs",
                "use crate::defs::decoy_fn as aliased_fn;
pub fn skip() -> u32 { aliased_fn() }
",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("orig_fn".into())),
    )?
    else {
        return Err("orig_fn must resolve".into());
    };
    let caller = r
        .groups
        .iter()
        .find(|g| g.path == "src/caller.rs")
        .ok_or("caller.rs missing")?;
    assert!(
        caller
            .lines
            .iter()
            .any(|l| l.line == 2 && l.kind == ReferenceKind::Call)
    );
    assert!(
        !r.groups.iter().any(|g| g.path == "src/other.rs"),
        "{:?}",
        r.groups
    );
    Ok(())
}

const RUST_RECEIVER_FIXTURE: &[(&str, &str)] = &[
    (
        "src/lib.rs",
        "pub mod m;\npub mod bad;\npub mod good_path;\npub mod good_recv;\n",
    ),
    (
        "src/m.rs",
        concat!(
            "pub struct LocalSocketId;\n",
            "impl LocalSocketId {\n",
            "    pub fn local_socket() -> Self { Self }\n",
            "    pub fn check(&self) -> Self { Self::local_socket() }\n",
            "}\n",
        ),
    ),
    (
        "src/bad.rs",
        "use crate::m::LocalSocketId;\npub struct Other;\nimpl Other { pub fn local_socket() {} }\npub fn f(_: LocalSocketId) { Other::local_socket(); }\n",
    ),
    (
        "src/good_path.rs",
        "use crate::m::LocalSocketId;\npub fn f() -> LocalSocketId { LocalSocketId::local_socket() }\n",
    ),
    (
        "src/good_recv.rs",
        "use crate::m::LocalSocketId;\npub fn f(x: LocalSocketId) { let _ = x.local_socket(); }\n",
    ),
];

#[test]
fn rust_unrelated_type_qualifier_does_not_match_imported_method() -> TestResult {
    let repo = TestRepo::build("rust-receiver-identity", RUST_RECEIVER_FIXTURE)?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("m::LocalSocketId::local_socket".into())),
    )?
    else {
        return Err("local_socket must resolve".into());
    };
    assert!(
        !r.groups.iter().any(|g| g.path == "src/bad.rs"),
        "Other::local_socket() must not match in refs even when LocalSocketId is imported: {:?}",
        r.groups
    );
    assert!(
        r.groups.iter().any(|g| g.path == "src/good_path.rs"
            && g.lines.iter().any(|l| l.kind == ReferenceKind::Call)),
        "LocalSocketId::local_socket() must match in refs: {:?}",
        r.groups
    );
    assert!(
        r.groups.iter().any(|g| g.path == "src/good_recv.rs"
            && g.lines.iter().any(|l| l.kind == ReferenceKind::Call)),
        "x.local_socket() must match in refs: {:?}",
        r.groups
    );
    assert!(
        r.groups.iter().any(|g| g.path == "src/m.rs"
            && g.lines
                .iter()
                .any(|l| l.line == 4 && l.kind == ReferenceKind::Call)),
        "Self::local_socket() inside impl must match in refs: {:?}",
        r.groups
    );

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("m::LocalSocketId::local_socket".into())),
    )?
    else {
        return Err("local_socket impact must resolve".into());
    };
    assert!(
        !imp.callers.items.iter().any(|c| c.path == "src/bad.rs"),
        "Other::local_socket() must not match in impact: {:?}",
        imp.callers.items
    );
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/good_path.rs" && c.via == CallerVia::Imports),
        "{:?}",
        imp.callers.items
    );
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/good_recv.rs" && c.via == CallerVia::Imports),
        "{:?}",
        imp.callers.items
    );
    Ok(())
}

#[test]
fn consumer_alias_rejects_shadowed_calls_and_unimported_source_name() -> TestResult {
    let repo = TestRepo::build(
        "ts-alias-shadowing",
        &[
            (
                "src/m.ts",
                "export function x() { return 1; }
export function other() { return 2; }
",
            ),
            (
                "src/shadowed.ts",
                "import { x as y } from './m';
export function f(y: () => void) { y(); }
",
            ),
            (
                "src/unimported_src.ts",
                "import { x as y } from './m';
export function f() { return x(); }
",
            ),
            (
                "src/other_shadowed.ts",
                "import { other } from './m';
export function f(x: () => void) { x(); return other(); }
",
            ),
            (
                "src/good.ts",
                "import { x as y } from './m';
export function g() { return y(); }
",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("x".into())),
    )?
    else {
        return Err("x must resolve".into());
    };
    if let Some(sh) = r.groups.iter().find(|g| g.path == "src/shadowed.ts") {
        assert!(
            !sh.lines.iter().any(|l| l.line == 2),
            "shadowed parameter y() must not match in refs: {:?}",
            sh.lines
        );
    }
    if let Some(unimp) = r.groups.iter().find(|g| g.path == "src/unimported_src.ts") {
        assert!(
            !unimp.lines.iter().any(|l| l.line == 2),
            "unimported source name x() must not match when renamed to y: {:?}",
            unimp.lines
        );
    }
    assert!(
        !r.groups.iter().any(|g| g.path == "src/other_shadowed.ts"),
        "file importing other with shadowed param x() must not match in refs: {:?}",
        r.groups
    );
    let good = r
        .groups
        .iter()
        .find(|g| g.path == "src/good.ts")
        .ok_or("src/good.ts missing from refs")?;
    assert!(
        good.lines
            .iter()
            .any(|l| l.line == 2 && l.kind == ReferenceKind::Call),
        "unshadowed alias call y() must still match: {:?}",
        good.lines
    );

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("x".into())),
    )?
    else {
        return Err("x impact must resolve".into());
    };
    assert!(
        !imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/other_shadowed.ts"),
        "other_shadowed.ts must not match in impact: {:?}",
        imp.callers.items
    );
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/good.ts" && c.via == CallerVia::Imports),
        "good.ts must match in impact: {:?}",
        imp.callers.items
    );
    Ok(())
}

#[test]
fn impact_picks_shortest_hop_path_and_strictly_enforces_depth_one() -> TestResult {
    let repo = TestRepo::build(
        "impact-shortest-and-depth",
        &[
            (
                "src/def.ts",
                "export function coreFn() { return 1; }
",
            ),
            (
                "src/b1.ts",
                "export { coreFn } from './def';
",
            ),
            (
                "src/b2.ts",
                "export { coreFn } from './b1';
",
            ),
            (
                "src/direct.ts",
                "import { coreFn } from './def';
export function wrap() { return coreFn(); }
",
            ),
            (
                "src/consumer.ts",
                "import { coreFn } from './b2';
import { wrap } from './direct';
export function run() { return coreFn() + wrap(); }
",
            ),
        ],
    )?;
    let reader = repo.reader()?;

    // With depth 3, consumer is reachable via 3-hop barrel [def, b1, b2, consumer]
    // AND 2-hop direct [def, direct, consumer]. The shorter 2-hop route must win!
    let mut req3 = ImpactRequest::new(Target::Symbol("coreFn".into()));
    req3.depth = 3;
    let Answer::Found(imp3) = impact_with_source(&reader, Some(&repo.root), &req3)? else {
        return Err("coreFn impact(3) must resolve".into());
    };
    let cons = imp3
        .callers
        .items
        .iter()
        .find(|c| c.path == "src/consumer.ts")
        .ok_or("consumer.ts missing at depth 3")?;
    assert_eq!(
        cons.depth, 2,
        "2-hop direct route must beat 3-hop barrel route: {:?}",
        cons
    );
    assert_eq!(
        cons.chain,
        ["src/def.ts", "src/direct.ts", "src/consumer.ts"]
    );

    // With depth 1, ONLY 1-hop dependents (b1, direct) may appear; 2+ hop (b2, consumer) are excluded!
    let mut req1 = ImpactRequest::new(Target::Symbol("coreFn".into()));
    req1.depth = 1;
    req1.include_name_only = false;
    let Answer::Found(imp1) = impact_with_source(&reader, Some(&repo.root), &req1)? else {
        return Err("coreFn impact(1) must resolve".into());
    };
    assert!(
        imp1.callers.items.iter().all(|c| c.depth <= 1),
        "--depth 1 must never emit multi-hop dependents: {:?}",
        imp1.callers.items
    );
    assert!(
        imp1.callers.items.iter().any(|c| c.path == "src/b1.ts")
            && imp1.callers.items.iter().any(|c| c.path == "src/direct.ts"),
        "1-hop callers missing: {:?}",
        imp1.callers.items
    );
    assert!(
        !imp1
            .callers
            .items
            .iter()
            .any(|c| c.path == "src/b2.ts" || c.path == "src/consumer.ts"),
        "2+ hop dependents leaked into --depth 1: {:?}",
        imp1.callers.items
    );
    Ok(())
}

#[test]
fn go_contest_sibling_included_and_unrelated_caller_tests_excluded() -> TestResult {
    let repo = TestRepo::build(
        "go-contest-and-test-precision",
        &[
            ("go.mod", "module example.com/demo\n\ngo 1.22\n"),
            ("b.go", "package demo\nfunc TargetFn() int { return 7 }\n"),
            (
                "contest.go",
                "package demo\nfunc ContestCaller() int { return TargetFn() }\n",
            ),
            (
                "b_ext_test.go",
                "package demo_test\nimport (\n    \"testing\"\n    \"example.com/demo\"\n)\nfunc TestExt(t *testing.T) { _ = demo.TargetFn() }\n",
            ),
            (
                "cmd/app/main.go",
                "package main\nimport \"example.com/demo\"\nfunc Entry() int { return demo.TargetFn() }\n",
            ),
            (
                "cmd/app/main_test.go",
                "package main\nimport \"testing\"\nfunc TestEntry(t *testing.T) { _ = Entry() }\n",
            ),
            (
                "cmd/app/unrelated_test.go",
                "package main\nimport \"testing\"\nfunc TestMath(t *testing.T) { _ = 1 + 1 }\n",
            ),
            (
                "other/other_test.go",
                "package other\nimport \"testing\"\nfunc TestOther(t *testing.T) { _ = 2 + 2 }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("TargetFn".into())),
    )?
    else {
        return Err("TargetFn must resolve".into());
    };
    assert!(
        imp.callers.items.iter().any(|c| c.path == "contest.go"),
        "contest.go must not be hidden by unescaped LIKE '%_test.go': {:?}",
        imp.callers.items
    );
    assert!(
        imp.tests.items.iter().any(|t| t.path == "b_ext_test.go"),
        "external package demo_test referencing TargetFn must match: {:?}",
        imp.tests.items
    );
    assert!(
        imp.tests
            .items
            .iter()
            .any(|t| t.path == "cmd/app/main_test.go"),
        "cmd/app/main_test.go referencing Entry() must match: {:?}",
        imp.tests.items
    );
    assert!(
        !imp.tests
            .items
            .iter()
            .any(|t| t.path == "cmd/app/unrelated_test.go"),
        "unrelated_test.go not referencing caller symbols must be excluded: {:?}",
        imp.tests.items
    );
    assert!(
        !imp.tests
            .items
            .iter()
            .any(|t| t.path == "other/other_test.go"),
        "unrelated test in another package must be excluded: {:?}",
        imp.tests.items
    );
    Ok(())
}

#[test]
fn rust_pub_use_512_leaves_plus_self_marks_truncated() {
    let mut src = String::from(
        "pub use m::{
",
    );
    for i in 0..512 {
        src.push_str(&format!(
            "    Item{i:03},
"
        ));
    }
    src.push_str(
        "    self,
};
",
    );
    let ex = extract("crates/demo/src/lib.rs", src.as_bytes(), false);
    assert_ne!(
        ex.flags & flags::TRUNCATED,
        0,
        "512 ordinary leaves + self must exceed MAX_TREE_LEAVES and set TRUNCATED"
    );
}
