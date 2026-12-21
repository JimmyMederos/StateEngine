//! Round 2 review regression tests for PR-F2:
//! - Per-binding shortest-path chains across unrelated direct imports
//! - Rust `Self::` receiver scoping inside `impl Other` vs `impl LocalSocketId`
//! - Empty-namespace rejected importers staying out of `NameOnly` fallback
//! - Alias + namespace imports without restoring bare source names
//! - Multiline untyped function/arrow parameter shadowing
//! - Go external `package foo_test` symbol filtering on import covers
//! - Zero-deadline bounded walk honesty
mod support;

use se_atlas::index::extract::covers::CoverHow;
use se_atlas::query::{
    Answer, Target,
    impact::{CallerVia, ImpactRequest, impact, impact_with_source},
    refs::{RefsRequest, refs},
};
use se_types::code::ReferenceKind;
use std::time::Duration;
use support::{TestRepo, TestResult};

#[test]
fn shortest_path_tracks_binding_chain_ignoring_unrelated_direct_import() -> TestResult {
    let repo = TestRepo::build(
        "binding-chain-shortest-path",
        &[
            (
                "src/def.ts",
                "export function x() { return 1; }\nexport function other() { return 2; }\n",
            ),
            ("src/barrel.ts", "export { x as y } from './def';\n"),
            (
                "src/consumer.ts",
                "import { other } from './def';\nimport { y } from './barrel';\nexport function run() { return other() + y(); }\n",
            ),
            (
                "src/shadowed_consumer.ts",
                "import { other } from './def';\nimport { y } from './barrel';\nexport function run(x: () => number) { return x() + other() + y(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let mut req = ImpactRequest::new(Target::Symbol("x".into()));
    req.depth = 3;
    let Answer::Found(imp) = impact_with_source(&reader, Some(&repo.root), &req)? else {
        return Err("x must resolve".into());
    };
    for path in ["src/consumer.ts", "src/shadowed_consumer.ts"] {
        let caller = imp
            .callers
            .items
            .iter()
            .find(|c| c.path == path)
            .ok_or_else(|| format!("{path} missing from impact: {:?}", imp.callers.items))?;
        assert_eq!(
            caller.depth, 2,
            "{path} must report 2 hops via barrel.ts, not 1 hop via def.ts: {caller:?}"
        );
        assert_eq!(
            caller.chain,
            vec![
                "src/def.ts".to_owned(),
                "src/barrel.ts".to_owned(),
                path.to_owned(),
            ],
            "{path} chain must go through barrel.ts"
        );
    }
    Ok(())
}

#[test]
fn rust_self_inside_impl_other_is_rejected_while_owner_impl_matches() -> TestResult {
    let repo = TestRepo::build(
        "rust-self-impl-owner",
        &[
            (
                "src/lib.rs",
                "pub mod m;\npub mod bad_impl;\npub mod bad_trait_impl;\npub mod good_impl;\npub mod good_trait_impl;\n",
            ),
            (
                "src/m.rs",
                "pub struct LocalSocketId;\nimpl LocalSocketId {\n    pub fn local_socket() -> Self { Self }\n}\n",
            ),
            (
                "src/bad_impl.rs",
                "use crate::m::LocalSocketId;\npub struct Other;\nimpl Other { pub fn local_socket() {} pub fn f(_: LocalSocketId) { Self::local_socket(); } }\n",
            ),
            (
                "src/bad_trait_impl.rs",
                "use crate::m::LocalSocketId;\npub struct Other;\nimpl Other { pub fn local_socket() {} }\nimpl Default for Other {\n    fn default() -> Self { Self::local_socket(); Self }\n}\npub fn keep(_: LocalSocketId) {}\n",
            ),
            (
                "src/good_impl.rs",
                "use crate::m::LocalSocketId;\nimpl LocalSocketId { pub fn f() { let _ = Self::local_socket(); } }\n",
            ),
            (
                "src/good_trait_impl.rs",
                "use crate::m::LocalSocketId;\nimpl Default for LocalSocketId {\n    fn default() -> Self { Self::local_socket() }\n}\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("LocalSocketId::local_socket".into())),
    )?
    else {
        return Err("local_socket refs must resolve".into());
    };
    let bad_refs: Vec<_> = r
        .groups
        .iter()
        .filter(|g| g.path == "src/bad_impl.rs" || g.path == "src/bad_trait_impl.rs")
        .collect();
    assert!(
        bad_refs.is_empty(),
        "Self::local_socket() inside impl Other must not match in refs: {bad_refs:?}"
    );
    for good in ["src/good_impl.rs", "src/good_trait_impl.rs"] {
        let grp = r
            .groups
            .iter()
            .find(|g| g.path == good)
            .ok_or_else(|| format!("{good} missing from refs: {:?}", r.groups))?;
        assert!(
            grp.lines.iter().any(|l| l.kind == ReferenceKind::Call),
            "{good} must report a Call hit for Self::local_socket(): {:?}",
            grp.lines
        );
    }

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("LocalSocketId::local_socket".into())),
    )?
    else {
        return Err("LocalSocketId::local_socket impact must resolve".into());
    };
    for bad in ["src/bad_impl.rs", "src/bad_trait_impl.rs"] {
        assert!(
            !imp.callers.items.iter().any(|c| c.path == bad),
            "{bad} must not appear in impact callers: {:?}",
            imp.callers.items
        );
    }
    for good in ["src/good_impl.rs", "src/good_trait_impl.rs"] {
        assert!(
            imp.callers
                .items
                .iter()
                .any(|c| c.path == good && c.via == CallerVia::Imports),
            "{good} must appear as verified Imports caller: {:?}",
            imp.callers.items
        );
    }
    Ok(())
}

#[test]
fn empty_namespace_candidate_does_not_leak_back_via_name_only_fallback() -> TestResult {
    let repo = TestRepo::build(
        "empty-ns-rejected-importers",
        &[
            ("src/def.ts", "export function targetOp() { return 1; }\n"),
            ("src/barrel.ts", "export * as ns from './def';\n"),
            (
                "src/leaker.ts",
                "import { something } from './barrel';\nfunction targetOp() { return 2; }\nexport function run() { return something + targetOp(); }\n",
            ),
            (
                "src/good.ts",
                "import { ns } from './barrel';\nexport function ok() { return ns.targetOp(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let mut req = ImpactRequest::new(Target::Symbol("targetOp".into()));
    req.depth = 3;
    req.include_name_only = true;
    let Answer::Found(imp) = impact_with_source(&reader, Some(&repo.root), &req)? else {
        return Err("targetOp impact must resolve".into());
    };
    assert!(
        !imp.callers.items.iter().any(|c| c.path == "src/leaker.ts"),
        "importer lacking required barrel namespace must be recorded in rejected_direct and not leak through NameOnly: {:?}",
        imp.callers.items
    );
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/good.ts" && c.via == CallerVia::Imports),
        "good.ts calling ns.targetOp() must still match: {:?}",
        imp.callers.items
    );
    Ok(())
}

#[test]
fn alias_plus_namespace_import_does_not_restore_bare_source_name() -> TestResult {
    let repo = TestRepo::build(
        "alias-plus-namespace-import",
        &[
            ("src/m.ts", "export function x() { return 1; }\n"),
            (
                "src/bare_only.ts",
                "import * as ns from './m';\nimport { x as y } from './m';\nfunction x() { return 2; }\nx();\n",
            ),
            (
                "src/ns_only_bare_call.ts",
                "import * as ns from './m';\nfunction x() { return 2; }\nx();\n",
            ),
            (
                "src/ns_call.ts",
                "import * as ns from './m';\nimport { x as y } from './m';\nexport function run() { return ns.x(); }\n",
            ),
            (
                "src/alias_call.ts",
                "import * as ns from './m';\nimport { x as y } from './m';\nexport function run() { return y(); }\n",
            ),
            (
                "src/direct_plus_ns.ts",
                "import * as ns from './m';\nimport { x } from './m';\nexport function run() { return x(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("m::x".into())),
    )?
    else {
        return Err("x refs must resolve".into());
    };
    if let Some(bare) = r.groups.iter().find(|g| g.path == "src/bare_only.ts") {
        assert!(
            !bare.lines.iter().any(|l| l.line == 4),
            "bare local x() must not match m::x when imported as * as ns and x as y: {:?}",
            bare.lines
        );
    }
    assert!(
        !r.groups
            .iter()
            .any(|g| g.path == "src/ns_only_bare_call.ts"),
        "ns_only_bare_call.ts must not match m::x in refs: {:?}",
        r.groups
    );
    for (path, expected_line) in [
        ("src/ns_call.ts", 3u32),
        ("src/alias_call.ts", 3u32),
        ("src/direct_plus_ns.ts", 3u32),
    ] {
        let grp = r
            .groups
            .iter()
            .find(|g| g.path == path)
            .ok_or_else(|| format!("{path} missing from refs: {:?}", r.groups))?;
        assert!(
            grp.lines
                .iter()
                .any(|l| l.line == expected_line && l.kind == ReferenceKind::Call),
            "{path} must match Call on line {expected_line}: {:?}",
            grp.lines
        );
    }

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("m::x".into())),
    )?
    else {
        return Err("x impact must resolve".into());
    };
    assert!(
        !imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/ns_only_bare_call.ts"),
        "ns_only_bare_call.ts must not match in impact: {:?}",
        imp.callers.items
    );
    for path in [
        "src/ns_call.ts",
        "src/alias_call.ts",
        "src/direct_plus_ns.ts",
    ] {
        assert!(
            imp.callers
                .items
                .iter()
                .any(|c| c.path == path && c.via == CallerVia::Imports),
            "{path} must match in impact: {:?}",
            imp.callers.items
        );
    }
    Ok(())
}

#[test]
fn multiline_untyped_parameter_shadowing_excluded_in_refs_and_impact() -> TestResult {
    let repo = TestRepo::build(
        "multiline-untyped-param-shadow",
        &[
            (
                "src/m.js",
                "export function y() { return 1; }\nexport function other() { return 2; }\n",
            ),
            (
                "src/fn_shadow.js",
                "import { other } from './m';\nexport function f(\n  y,\n) { y(); return other(); }\n",
            ),
            (
                "src/arrow_block_shadow.js",
                "import { other } from './m';\nexport const g = (\n  y\n) => {\n  y();\n  return other();\n};\n",
            ),
            (
                "src/arrow_expr_shadow.js",
                "import { other } from './m';\nexport const h = (\n  y\n) => y();\nexport const k = other();\n",
            ),
            (
                "src/multiline_call_not_shadowed.js",
                "import { y } from './m';\nfunction invoke(cb) { return cb(); }\nexport const ok = invoke(\n  y,\n);\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("y".into())),
    )?
    else {
        return Err("y refs must resolve".into());
    };
    for shadowed in [
        "src/fn_shadow.js",
        "src/arrow_block_shadow.js",
        "src/arrow_expr_shadow.js",
    ] {
        assert!(
            !r.groups.iter().any(|g| g.path == shadowed),
            "{shadowed} with multiline shadowed param y must be excluded in refs: {:?}",
            r.groups
        );
    }
    let ok = r
        .groups
        .iter()
        .find(|g| g.path == "src/multiline_call_not_shadowed.js")
        .ok_or("multiline_call_not_shadowed.js missing from refs")?;
    assert!(
        ok.lines.iter().any(|l| l.line == 4),
        "multiline argument y inside invoke(y) must still match: {:?}",
        ok.lines
    );

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("y".into())),
    )?
    else {
        return Err("y impact must resolve".into());
    };
    for shadowed in [
        "src/fn_shadow.js",
        "src/arrow_block_shadow.js",
        "src/arrow_expr_shadow.js",
    ] {
        assert!(
            !imp.callers.items.iter().any(|c| c.path == shadowed),
            "{shadowed} must be excluded in impact: {:?}",
            imp.callers.items
        );
    }
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/multiline_call_not_shadowed.js" && c.via == CallerVia::Imports),
        "multiline_call_not_shadowed.js must match in impact: {:?}",
        imp.callers.items
    );
    Ok(())
}

const GO_EXTERNAL_PKG_FIXTURE: &[(&str, &str)] = &[
    ("go.mod", "module example.com/app\n\ngo 1.22\n"),
    (
        "demo/a.go",
        "package demo\nfunc TargetFn() int { return 1 }\nfunc Other() int { return 2 }\n",
    ),
    (
        "demo/good_test.go",
        "package demo_test\nimport (\n\t\"testing\"\n\t\"example.com/app/demo\"\n)\nfunc TestGood(t *testing.T) { _ = demo.TargetFn() }\n",
    ),
    (
        "demo/unrelated_test.go",
        "package demo_test\nimport (\n\t\"testing\"\n\t\"example.com/app/demo\"\n)\nfunc TestUnrelated(t *testing.T) { _ = demo.Other() }\n",
    ),
    (
        "demo/comment_only_test.go",
        "package demo_test\nimport (\n\t\"testing\"\n\t\"example.com/app/demo\"\n)\n// TargetFn mentioned only in a comment\nfunc TestCommentOnly(t *testing.T) { _ = demo.Other() }\n",
    ),
    (
        "caller/c.go",
        "package caller\nimport \"example.com/app/demo\"\nfunc CallTarget() int { return demo.TargetFn() }\n",
    ),
    (
        "caller/other.go",
        "package caller\nimport \"example.com/app/demo\"\nfunc CallOther() int { return demo.Other() }\n",
    ),
    (
        "caller/good_caller_test.go",
        "package caller_test\nimport (\n\t\"testing\"\n\t\"example.com/app/caller\"\n)\nfunc TestCallTarget(t *testing.T) { _ = caller.CallTarget() }\n",
    ),
    (
        "caller/unrelated_caller_test.go",
        "package caller_test\nimport (\n\t\"testing\"\n\t\"example.com/app/caller\"\n)\nfunc TestUnrelatedCaller(t *testing.T) { _ = caller.CallOther() }\n",
    ),
];

#[test]
fn go_external_package_test_filters_by_symbol_reference() -> TestResult {
    let repo = TestRepo::build("go-external-pkg-test-filter", GO_EXTERNAL_PKG_FIXTURE)?;
    let reader = repo.reader()?;
    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("TargetFn".into())),
    )?
    else {
        return Err("TargetFn impact must resolve".into());
    };
    assert!(
        imp.tests
            .items
            .iter()
            .any(|t| t.path == "demo/good_test.go" && t.how == Some(CoverHow::Import)),
        "demo/good_test.go calling demo.TargetFn() must be included: {:?}",
        imp.tests.items
    );
    for excluded in ["demo/unrelated_test.go", "demo/comment_only_test.go"] {
        assert!(
            !imp.tests.items.iter().any(|t| t.path == excluded),
            "{excluded} calling only demo.Other() must be excluded: {:?}",
            imp.tests.items
        );
    }
    assert!(
        imp.tests
            .items
            .iter()
            .any(|t| t.path == "caller/good_caller_test.go"),
        "caller/good_caller_test.go calling caller.CallTarget() must be included: {:?}",
        imp.tests.items
    );
    assert!(
        !imp.tests
            .items
            .iter()
            .any(|t| t.path == "caller/unrelated_caller_test.go"),
        "caller/unrelated_caller_test.go calling only caller.CallOther() must be excluded: {:?}",
        imp.tests.items
    );

    // Also verify snapshot-only impact() (without root) filters unrelated_test.go!
    let Answer::Found(snap_imp) = impact(
        &reader,
        &ImpactRequest::new(Target::Symbol("TargetFn".into())),
    )?
    else {
        return Err("TargetFn snapshot impact must resolve".into());
    };
    assert!(
        snap_imp
            .tests
            .items
            .iter()
            .any(|t| t.path == "demo/good_test.go"),
        "snapshot impact must include demo/good_test.go: {:?}",
        snap_imp.tests.items
    );
    assert!(
        !snap_imp
            .tests
            .items
            .iter()
            .any(|t| t.path == "demo/unrelated_test.go"),
        "snapshot impact must exclude demo/unrelated_test.go: {:?}",
        snap_imp.tests.items
    );
    Ok(())
}

#[test]
fn expired_deadline_short_circuits_bounded_impact_honestly() -> TestResult {
    let repo = TestRepo::build(
        "impact-zero-deadline",
        &[
            ("src/def.ts", "export function target() { return 1; }\n"),
            (
                "src/a.ts",
                "import { target } from './def';\nexport const x = target();\n",
            ),
            (
                "src/b.ts",
                "import { x } from './a';\nexport const y = x;\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let mut req = ImpactRequest::new(Target::Symbol("target".into()));
    req.deadline = Duration::ZERO;
    let Answer::Found(imp) = impact_with_source(&reader, Some(&repo.root), &req)? else {
        return Err("target must resolve".into());
    };
    assert!(
        imp.deadline_reached,
        "zero deadline must report deadline_reached"
    );
    assert!(
        imp.callers.more_is_floor,
        "zero deadline must mark callers.more_is_floor"
    );
    Ok(())
}

const SELECTIVE_BINDING_FIXTURE: &[(&str, &str)] = &[
    (
        "src/def.ts",
        "export function x() { return 1; }\nexport function y() { return 2; }\nexport function other() { return 3; }\n",
    ),
    ("src/barrel.ts", "export { y as x } from './def';\n"),
    ("src/barrel_x.ts", "export { x } from './def';\n"),
    (
        "src/consumer_y.ts",
        "import { other } from './def';\nimport { x } from './barrel';\nexport function runY() { return other() + x(); }\n",
    ),
    (
        "src/consumer_x.ts",
        "import { other } from './def';\nimport { x } from './barrel_x';\nexport function runX() { return other() + x(); }\n",
    ),
    (
        "tests/barrel_and_other.test.ts",
        "import { other } from '../src/def';\nimport { x } from '../src/barrel';\ntest('barrel', () => { other(); x(); });\n",
    ),
    (
        "tests/only_other.test.ts",
        "import { other } from '../src/def';\ntest('other', () => { other(); });\n",
    ),
    (
        "tests/only_other_local_y.test.ts",
        "import { other } from '../src/def';\ntest('local', () => { const y = 1; return other() + y; });\n",
    ),
];

#[test]
fn selective_direct_import_cannot_shortcut_barrel_alias_for_callers_or_tests() -> TestResult {
    let repo = TestRepo::build("selective-binding-no-shortcut", SELECTIVE_BINDING_FIXTURE)?;
    let reader = repo.reader()?;
    let mut req_y = ImpactRequest::new(Target::Symbol("y".into()));
    req_y.depth = 3;
    let Answer::Found(imp_y) = impact_with_source(&reader, Some(&repo.root), &req_y)? else {
        return Err("y must resolve".into());
    };
    let caller_y = imp_y
        .callers
        .items
        .iter()
        .find(|c| c.path == "src/consumer_y.ts")
        .ok_or_else(|| format!("src/consumer_y.ts missing: {:?}", imp_y.callers.items))?;
    assert_eq!(
        caller_y.depth, 2,
        "barrel chain must win over direct {{ other }}: {caller_y:?}"
    );
    assert_eq!(
        caller_y.chain,
        vec![
            "src/def.ts".to_owned(),
            "src/barrel.ts".to_owned(),
            "src/consumer_y.ts".to_owned(),
        ]
    );
    let test_y = imp_y
        .tests
        .items
        .iter()
        .find(|t| t.path == "tests/barrel_and_other.test.ts")
        .ok_or_else(|| format!("barrel_and_other.test.ts missing: {:?}", imp_y.tests.items))?;
    assert_eq!(
        test_y.chain,
        vec![
            "src/def.ts".to_owned(),
            "src/barrel.ts".to_owned(),
            "tests/barrel_and_other.test.ts".to_owned(),
        ],
        "test importing {{ other }} from def and {{ x }} from barrel must report 2-hop barrel chain"
    );
    for excluded in [
        "tests/only_other.test.ts",
        "tests/only_other_local_y.test.ts",
    ] {
        assert!(
            !imp_y.tests.items.iter().any(|t| t.path == excluded),
            "{excluded} importing only {{ other }} must be excluded from y tests: {:?}",
            imp_y.tests.items
        );
    }

    let mut req_x = ImpactRequest::new(Target::Symbol("x".into()));
    req_x.depth = 3;
    let Answer::Found(imp_x) = impact_with_source(&reader, Some(&repo.root), &req_x)? else {
        return Err("x must resolve".into());
    };
    assert!(
        !imp_x
            .callers
            .items
            .iter()
            .any(|c| c.path == "src/consumer_y.ts"),
        "consumer_y importing {{ other }} from def and {{ y as x }} from barrel must not match def.x: {:?}",
        imp_x.callers.items
    );
    let caller_x = imp_x
        .callers
        .items
        .iter()
        .find(|c| c.path == "src/consumer_x.ts")
        .ok_or_else(|| format!("src/consumer_x.ts missing: {:?}", imp_x.callers.items))?;
    assert_eq!(
        caller_x.depth, 2,
        "barrel_x chain must win over direct {{ other }}: {caller_x:?}"
    );
    assert_eq!(
        caller_x.chain,
        vec![
            "src/def.ts".to_owned(),
            "src/barrel_x.ts".to_owned(),
            "src/consumer_x.ts".to_owned(),
        ]
    );
    Ok(())
}

#[test]
fn js_ts_multiline_call_named_fn_keeps_argument_reference_in_refs_and_impact() -> TestResult {
    let repo = TestRepo::build(
        "js-fn-call-not-rust-kw",
        &[
            ("src/def.ts", "export function y() { return 42; }\n"),
            (
                "src/caller.ts",
                "import { y } from './def';\ndeclare function fn(arg: () => number): void;\nexport function run() {\n  fn(\n    y,\n  );\n}\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let Answer::Found(r) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Symbol("y".into())),
    )?
    else {
        return Err("y refs must resolve".into());
    };
    let grp = r
        .groups
        .iter()
        .find(|g| g.path == "src/caller.ts")
        .ok_or_else(|| format!("src/caller.ts missing from refs: {:?}", r.groups))?;
    assert!(
        grp.lines
            .iter()
            .any(|l| l.line == 5 && l.kind == ReferenceKind::ValueUse),
        "multiline JS/TS call fn(\\n  y,\\n) must keep ValueUse ref to y on line 5: {:?}",
        grp.lines
    );

    let Answer::Found(imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Symbol("y".into())),
    )?
    else {
        return Err("y impact must resolve".into());
    };
    assert!(
        imp.callers
            .items
            .iter()
            .any(|c| c.path == "src/caller.ts" && c.via == CallerVia::Imports),
        "multiline JS/TS call fn(\\n  y,\\n) must keep caller.ts in impact: {:?}",
        imp.callers.items
    );
    Ok(())
}

#[test]
fn go_external_test_filtering_enforces_local_package_qualifier() -> TestResult {
    let repo = TestRepo::build(
        "go-external-pkg-qualifier",
        &[
            ("go.mod", "module example.com/app\n\ngo 1.22\n"),
            (
                "demo/a.go",
                "package demo\nfunc TargetFn() int { return 1 }\nfunc Other() int { return 2 }\n",
            ),
            (
                "other/o.go",
                "package other\nfunc TargetFn() int { return 9 }\nfunc Other() int { return 8 }\n",
            ),
            (
                "demo/wrong_pkg_test.go",
                "package demo_test\nimport (\n\t\"testing\"\n\t\"example.com/app/demo\"\n\t\"example.com/app/other\"\n)\nfunc TestWrong(t *testing.T) {\n\t_ = demo.Other()\n\t_ = other.TargetFn()\n}\n",
            ),
            (
                "demo/good_qual_test.go",
                "package demo_test\nimport (\n\t\"testing\"\n\t\"example.com/app/demo\"\n\t\"example.com/app/other\"\n)\nfunc TestGood(t *testing.T) {\n\t_ = demo.TargetFn()\n\t_ = other.Other()\n}\n",
            ),
            (
                "demo/alias_good_test.go",
                "package demo_test\nimport (\n\t\"testing\"\n\td \"example.com/app/demo\"\n\t\"example.com/app/other\"\n)\nfunc TestAliasGood(t *testing.T) {\n\t_ = d.TargetFn()\n}\n",
            ),
            (
                "demo/alias_wrong_test.go",
                "package demo_test\nimport (\n\t\"testing\"\n\td \"example.com/app/demo\"\n\t\"example.com/app/other\"\n)\nfunc TestAliasWrong(t *testing.T) {\n\t_ = d.Other()\n\t_ = other.TargetFn()\n}\n",
            ),
            (
                "demo/dot_good_test.go",
                "package demo_test\nimport (\n\t\"testing\"\n\t. \"example.com/app/demo\"\n)\nfunc TestDotGood(t *testing.T) {\n\t_ = TargetFn()\n}\n",
            ),
            (
                "demo/dot_wrong_test.go",
                "package demo_test\nimport (\n\t\"testing\"\n\t. \"example.com/app/demo\"\n\t\"example.com/app/other\"\n)\nfunc TestDotWrong(t *testing.T) {\n\t_ = Other()\n\t_ = other.TargetFn()\n}\n",
            ),
            (
                "demo/blank_wrong_test.go",
                "package demo_test\nimport (\n\t\"testing\"\n\t_ \"example.com/app/demo\"\n\t\"example.com/app/other\"\n)\nfunc TestBlankWrong(t *testing.T) {\n\t_ = other.TargetFn()\n}\n",
            ),
            (
                "demo/same_pkg_test.go",
                "package demo\nimport \"testing\"\nfunc TestSamePkg(t *testing.T) {\n\t_ = TargetFn()\n}\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let req = ImpactRequest::new(Target::Auto("demo/a.go:2".into()));
    let Answer::Found(src_imp) = impact_with_source(&reader, Some(&repo.root), &req)? else {
        return Err("demo/a.go:2 impact_with_source must resolve".into());
    };
    let Answer::Found(snap_imp) = impact(&reader, &req)? else {
        return Err("demo/a.go:2 snapshot impact must resolve".into());
    };
    for (mode, imp) in [
        ("impact_with_source", src_imp),
        ("snapshot impact", snap_imp),
    ] {
        for included in [
            "demo/good_qual_test.go",
            "demo/alias_good_test.go",
            "demo/dot_good_test.go",
            "demo/same_pkg_test.go",
        ] {
            assert!(
                imp.tests.items.iter().any(|t| t.path == included),
                "[{mode}] {included} calling demo TargetFn must be included: {:?}",
                imp.tests.items
            );
        }
        for excluded in [
            "demo/wrong_pkg_test.go",
            "demo/alias_wrong_test.go",
            "demo/dot_wrong_test.go",
            "demo/blank_wrong_test.go",
        ] {
            assert!(
                !imp.tests.items.iter().any(|t| t.path == excluded),
                "[{mode}] {excluded} calling only other.TargetFn must be excluded: {:?}",
                imp.tests.items
            );
        }
    }
    Ok(())
}

#[test]
fn namespace_import_does_not_shortcut_barrel_covering_test() -> TestResult {
    let repo = TestRepo::build(
        "namespace-no-shortcut-barrel",
        &[
            (
                "src/def.ts",
                "export function orig() { return 1; }\nexport function other() { return 2; }\n",
            ),
            ("src/barrel.ts", "export { orig as x } from './def';\n"),
            ("src/barrel_same.ts", "export { orig } from './def';\n"),
            (
                "src/alias.test.ts",
                "import * as ns from './def';\nimport { x } from './barrel';\n// orig mentioned outside ns.orig\nexport function runAlias() { ns.other(); return x(); }\n",
            ),
            (
                "src/same_name.test.ts",
                "import * as ns from './def';\nimport { orig } from './barrel_same';\nexport function runSameName() { ns.other(); return orig(); }\n",
            ),
            (
                "src/direct_ns.test.ts",
                "import * as ns from './def';\nexport function runDirect() { return ns.orig(); }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;
    let req = ImpactRequest::new(Target::Symbol("orig".into()));
    let Answer::Found(src_imp) = impact_with_source(&reader, Some(&repo.root), &req)? else {
        return Err("orig impact_with_source must resolve".into());
    };
    let Answer::Found(snap_imp) = impact(&reader, &req)? else {
        return Err("orig snapshot impact must resolve".into());
    };
    for (mode, imp) in [
        ("impact_with_source", src_imp),
        ("snapshot impact", snap_imp),
    ] {
        let alias = imp
            .tests
            .items
            .iter()
            .find(|t| t.path == "src/alias.test.ts")
            .ok_or_else(|| format!("[{mode}] src/alias.test.ts missing: {:?}", imp.tests.items))?;
        assert_eq!(
            alias.chain,
            vec!["src/def.ts", "src/barrel.ts", "src/alias.test.ts"],
            "[{mode}] namespace import of other() must not shortcut barrel chain for alias.test.ts"
        );

        let same = imp
            .tests
            .items
            .iter()
            .find(|t| t.path == "src/same_name.test.ts")
            .ok_or_else(|| {
                format!(
                    "[{mode}] src/same_name.test.ts missing: {:?}",
                    imp.tests.items
                )
            })?;
        assert_eq!(
            same.chain,
            vec!["src/def.ts", "src/barrel_same.ts", "src/same_name.test.ts"],
            "[{mode}] namespace import of other() must not shortcut barrel chain for same_name.test.ts"
        );

        let direct = imp
            .tests
            .items
            .iter()
            .find(|t| t.path == "src/direct_ns.test.ts")
            .ok_or_else(|| {
                format!(
                    "[{mode}] src/direct_ns.test.ts missing: {:?}",
                    imp.tests.items
                )
            })?;
        assert_eq!(
            direct.chain,
            vec!["src/def.ts", "src/direct_ns.test.ts"],
            "[{mode}] genuine ns.orig() must keep 1-hop direct chain"
        );
    }
    Ok(())
}
