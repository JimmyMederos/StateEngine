//! Regression tests for Atlas v2 Round 2 graph truth findings:
//! - Lossless wildcard + explicit alias re-exports (JS/TS and Rust)
//! - Namespace re-exports (`export * as ns from './m'`)
//! - Named default declarations (`export default function` / `export default class`)
//!   through `export { default as Y } from './m'`
//! - 9-hop re-export chain truncation propagation into `refs` and `hooks`
//! - Single-pass multi-alias scanning in `refs`
//! - Import cap (>512), >4 KiB Rust statement, and >1 MiB non-minified source truncation flags
mod support;

use se_atlas::index::extract::{
    extract, flags,
    imports::{MAX_IMPORTS, MAX_STATEMENT},
};
use se_atlas::query::{
    Answer, Target,
    hooks::hooks,
    impact::{CallerVia, ImpactRequest, impact_with_source},
    refs::{RefAccuracy, RefsRequest, refs},
};
use support::{TestRepo, TestResult};

#[test]
fn js_wildcard_plus_named_alias_retains_both_and_scans_file_once() -> TestResult {
    let repo = TestRepo::build(
        "js-wildcard-plus-alias",
        &[
            (
                "src/m.ts",
                "export function alphaThing() { return 1; }\nexport function betaThing() { return 2; }\n",
            ),
            (
                "src/barrel.ts",
                "export * from './m';\nexport { alphaThing as renamedAlpha } from './m';\n",
            ),
            (
                "src/alias_caller.ts",
                "import { renamedAlpha } from './barrel';\nexport const a = renamedAlpha();\n",
            ),
            (
                "src/wildcard_caller.ts",
                "import { betaThing } from './barrel';\nexport const b = betaThing();\n",
            ),
            (
                "src/both_caller.ts",
                "import { alphaThing, renamedAlpha } from './barrel';\nexport const c = alphaThing() + renamedAlpha();\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;

    // alphaThing must traverse both wildcard (`alphaThing`) and explicit alias (`renamedAlpha`).
    let Answer::Found(alpha_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("alphaThing".into())),
    )?
    else {
        return Err("alphaThing refs must resolve".into());
    };
    let alias_group = alpha_refs
        .groups
        .iter()
        .find(|g| g.path == "src/alias_caller.ts")
        .ok_or("alias_caller.ts missing when barrel has wildcard + explicit alias")?;
    assert_eq!(alias_group.accuracy, RefAccuracy::ImportedFile);
    assert!(
        alias_group
            .lines
            .iter()
            .any(|l| l.text.contains("renamedAlpha()"))
    );

    // both_caller.ts uses both `alphaThing` and `renamedAlpha`: scanned in a single pass.
    let both_group = alpha_refs
        .groups
        .iter()
        .find(|g| g.path == "src/both_caller.ts")
        .ok_or("both_caller.ts missing from alphaThing refs")?;
    assert_eq!(both_group.accuracy, RefAccuracy::ImportedFile);
    assert_eq!(
        both_group.lines.len(),
        2,
        "import + call lines: {both_group:?}"
    );
    // Every candidate file is read at most once (single-pass multi-alias scan).
    assert_eq!(alpha_refs.files_read, alpha_refs.candidates);

    // betaThing must still traverse via the wildcard.
    let Answer::Found(beta_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("betaThing".into())),
    )?
    else {
        return Err("betaThing refs must resolve".into());
    };
    assert!(
        beta_refs
            .groups
            .iter()
            .any(|g| g.path == "src/wildcard_caller.ts" && g.accuracy == RefAccuracy::ImportedFile),
        "wildcard_caller.ts must resolve through wildcard alongside explicit alias: {:?}",
        beta_refs.groups
    );

    let Answer::Found(alpha_imp) = impact_with_source(
        &reader,
        Some(&repo.root),
        &ImpactRequest::new(Target::Auto("alphaThing".into())),
    )?
    else {
        return Err("alphaThing impact must resolve".into());
    };
    assert!(
        alpha_imp
            .callers
            .items
            .iter()
            .any(|c| c.path == "src/alias_caller.ts" && c.via == CallerVia::Imports),
        "alias_caller.ts must appear in impact: {:?}",
        alpha_imp.callers.items
    );
    Ok(())
}

#[test]
fn rust_wildcard_plus_named_alias_retains_both() -> TestResult {
    let repo = TestRepo::build(
        "rust-wildcard-plus-alias",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod m;\npub mod barrel;\npub mod user_alias;\npub mod user_glob;\n",
            ),
            ("src/m.rs", "pub struct AlphaType;\npub struct BetaType;\n"),
            (
                "src/barrel.rs",
                "pub use crate::m::*;\npub use crate::m::AlphaType as AliasedAlpha;\n",
            ),
            (
                "src/user_alias.rs",
                "use crate::barrel::AliasedAlpha;\npub fn make() -> AliasedAlpha { AliasedAlpha }\n",
            ),
            (
                "src/user_glob.rs",
                "use crate::barrel::BetaType;\npub fn make() -> BetaType { BetaType }\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;

    let Answer::Found(alpha_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("AlphaType".into())),
    )?
    else {
        return Err("AlphaType refs must resolve".into());
    };
    assert!(
        alpha_refs
            .groups
            .iter()
            .any(|g| g.path == "src/user_alias.rs" && g.accuracy == RefAccuracy::ImportedFile),
        "Rust pub use m::* + pub use m::AlphaType as AliasedAlpha must preserve AliasedAlpha: {:?}",
        alpha_refs.groups
    );

    let Answer::Found(beta_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("BetaType".into())),
    )?
    else {
        return Err("BetaType refs must resolve".into());
    };
    assert!(
        beta_refs
            .groups
            .iter()
            .any(|g| g.path == "src/user_glob.rs" && g.accuracy == RefAccuracy::ImportedFile),
        "Rust wildcard sibling BetaType must still resolve: {:?}",
        beta_refs.groups
    );
    Ok(())
}

const NS_REEXPORT_FIXTURE: &[(&str, &str)] = &[
    (
        "src/m.ts",
        "export function secretOp() { return 42; }\nexport function otherOp() { return 0; }\n",
    ),
    ("src/barrel.ts", "export * as ns from './m';\n"),
    (
        "src/rebarrel_wrong.ts",
        "export { secretOp } from './barrel';\n",
    ),
    (
        "src/rebarrel_right.ts",
        "export { ns as api } from './barrel';\n",
    ),
    (
        "app/wrong_direct.ts",
        "import { secretOp } from '../src/barrel';\nexport const x = secretOp();\n",
    ),
    (
        "app/wrong_chain.ts",
        "import { secretOp } from '../src/rebarrel_wrong';\nexport const y = secretOp();\n",
    ),
    (
        "app/right_ns.ts",
        "import { ns } from '../src/barrel';\nexport const ok = ns.secretOp();\n",
    ),
    (
        "app/right_chain.ts",
        "import { api } from '../src/rebarrel_right';\nexport const ok2 = api.secretOp();\n",
    ),
    (
        "app/unrelated_ns.ts",
        "import { ns } from '../src/barrel';\nexport const other = ns.otherOp();\n",
    ),
];

#[test]
fn js_namespace_reexport_binds_only_namespace_not_unrestricted_wildcard() -> TestResult {
    let repo = TestRepo::build("js-namespace-reexport", NS_REEXPORT_FIXTURE)?;
    let reader = repo.reader()?;

    let Answer::Found(found_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("secretOp".into())),
    )?
    else {
        return Err("secretOp refs must resolve".into());
    };
    let accuracy_of = |path: &str| {
        found_refs
            .groups
            .iter()
            .find(|g| g.path == path)
            .map(|g| g.accuracy)
    };
    assert_eq!(
        accuracy_of("app/right_ns.ts"),
        Some(RefAccuracy::ImportedFile)
    );
    assert_eq!(
        accuracy_of("app/right_chain.ts"),
        Some(RefAccuracy::ImportedFile)
    );
    assert_ne!(
        accuracy_of("app/wrong_direct.ts"),
        Some(RefAccuracy::ImportedFile),
        "export * as ns must not promote bare `import {{ secretOp }} from './barrel'` to ImportedFile"
    );
    assert_ne!(
        accuracy_of("app/wrong_chain.ts"),
        Some(RefAccuracy::ImportedFile),
        "export * as ns must not forward through `export {{ secretOp }} from './barrel'`"
    );
    assert_eq!(accuracy_of("app/unrelated_ns.ts"), None);

    // m.ts -> barrel.ts -> rebarrel_right.ts -> app/right_chain.ts is a 3-edge chain.
    let mut imp_req = ImpactRequest::new(Target::Auto("secretOp".into()));
    imp_req.depth = 3;
    let Answer::Found(imp) = impact_with_source(&reader, Some(&repo.root), &imp_req)? else {
        return Err("secretOp impact must resolve".into());
    };
    let imported_callers: Vec<&str> = imp
        .callers
        .items
        .iter()
        .filter(|c| c.via == CallerVia::Imports)
        .map(|c| c.path.as_str())
        .collect();
    assert!(
        imported_callers.contains(&"app/right_ns.ts"),
        "{imported_callers:?}"
    );
    assert!(
        imported_callers.contains(&"app/right_chain.ts"),
        "{imported_callers:?}"
    );
    assert!(
        !imported_callers.contains(&"app/wrong_direct.ts"),
        "{imported_callers:?}"
    );
    assert!(
        !imported_callers.contains(&"app/wrong_chain.ts"),
        "{imported_callers:?}"
    );
    Ok(())
}

#[test]
fn js_named_default_declarations_traverse_default_as_alias_reexports() -> TestResult {
    let repo = TestRepo::build(
        "js-named-default-reexport",
        &[
            (
                "src/fn_mod.ts",
                "export default function defaultFn() { return 1; }\n",
            ),
            (
                "src/cls_mod.ts",
                "export default class DefaultWidget { run() { return 2; } }\n",
            ),
            (
                "src/barrel.ts",
                "export { default as RenamedFn } from './fn_mod';\nexport { default as RenamedWidget } from './cls_mod';\n",
            ),
            ("src/wildcard_barrel.ts", "export * from './fn_mod';\n"),
            (
                "app/caller.ts",
                "import { RenamedFn, RenamedWidget } from '../src/barrel';\nexport const x = RenamedFn() + new RenamedWidget().run();\n",
            ),
            (
                "app/wildcard_caller.ts",
                "import { defaultFn } from '../src/wildcard_barrel';\nexport const w = defaultFn();\n",
            ),
        ],
    )?;
    let reader = repo.reader()?;

    let Answer::Found(fn_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("defaultFn".into())),
    )?
    else {
        return Err("defaultFn refs must resolve".into());
    };
    assert!(
        fn_refs
            .groups
            .iter()
            .any(|g| g.path == "app/caller.ts" && g.accuracy == RefAccuracy::ImportedFile),
        "export default function defaultFn must traverse export {{ default as RenamedFn }}: {:?}",
        fn_refs.groups
    );
    assert!(
        !fn_refs
            .groups
            .iter()
            .any(|g| g.path == "app/wildcard_caller.ts" && g.accuracy == RefAccuracy::ImportedFile),
        "export * must not forward default-only exports: {:?}",
        fn_refs.groups
    );

    let Answer::Found(cls_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("DefaultWidget".into())),
    )?
    else {
        return Err("DefaultWidget refs must resolve".into());
    };
    assert!(
        cls_refs
            .groups
            .iter()
            .any(|g| g.path == "app/caller.ts" && g.accuracy == RefAccuracy::ImportedFile),
        "export default class DefaultWidget must traverse export {{ default as RenamedWidget }}: {:?}",
        cls_refs.groups
    );
    Ok(())
}

#[test]
fn nine_hop_reexport_chain_surfaces_truncation_in_refs_and_hooks() -> TestResult {
    let mut files: Vec<(String, String)> = vec![(
        "src/leaf.ts".to_owned(),
        "export function deepTarget() { return 1; }\n".to_owned(),
    )];
    let mut prev = "./leaf".to_owned();
    for hop in 1..=9 {
        let path = format!("src/b{hop}.ts");
        files.push((path, format!("export * from '{prev}';\n")));
        prev = format!("./b{hop}");
    }
    files.push((
        "src/consumer.ts".to_owned(),
        "import { deepTarget } from './b9';\nexport const v = deepTarget();\n".to_owned(),
    ));
    let refs_slice: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    let repo = TestRepo::build("nine-hop-truncation", &refs_slice)?;
    let reader = repo.reader()?;

    let Answer::Found(found_refs) = refs(
        &reader,
        &repo.root,
        &RefsRequest::new(Target::Auto("deepTarget".into())),
    )?
    else {
        return Err("deepTarget refs must resolve".into());
    };
    assert!(
        found_refs.traversal_truncated,
        "9-hop re-export chain must report traversal_truncated in refs"
    );

    let Answer::Found(found_hooks) = hooks(&reader, &Target::Auto("deepTarget".into()), None)?
    else {
        return Err("deepTarget hooks must resolve".into());
    };
    assert!(
        found_hooks.importers.more_is_floor,
        "9-hop re-export chain must mark hooks.importers.more_is_floor"
    );
    Ok(())
}

#[test]
fn import_caps_long_rust_use_and_prefix_only_source_mark_truncated_not_minified() {
    // 1. More distinct imports than are kept marks TRUNCATED without MINIFIED.
    let many_distinct: String = (0..MAX_IMPORTS + 8)
        .map(|i| format!("import {{ x{i} }} from './m{i}';\n"))
        .collect();
    let ex_many = extract("src/many.ts", many_distinct.as_bytes(), false);
    assert_eq!(ex_many.imports.len(), MAX_IMPORTS);
    assert_ne!(ex_many.flags & flags::TRUNCATED, 0);
    assert_eq!(ex_many.flags & flags::MINIFIED, 0);

    // 600 duplicate imports of one module merge cleanly without false truncation.
    let many_dupes: String = (0..600)
        .map(|i| format!("export {{ f{i} as a{i} }} from './shared';\n"))
        .collect();
    let ex_dupes = extract("src/dupes.ts", many_dupes.as_bytes(), false);
    assert_eq!(ex_dupes.imports.len(), 1);
    assert_eq!(ex_dupes.flags & flags::TRUNCATED, 0);
    assert_eq!(ex_dupes.imports[0].reexport_spec.bindings.len(), 600);

    // 2. A Rust use statement of several KiB is read whole; one past the limit
    //    marks TRUNCATED without MINIFIED.
    let long_use = |items: usize| {
        let items: String = (0..items)
            .map(|i| format!("    item_number_{i:04},\n"))
            .collect();
        format!("use crate::big::{{\n{items}}};\n")
    };
    let whole = long_use(300);
    assert!(whole.len() > 4096);
    let ex_whole = extract("src/long_use.rs", whole.as_bytes(), false);
    assert_eq!(ex_whole.flags & flags::TRUNCATED, 0);
    assert_eq!(ex_whole.imports.len(), 300);
    let past = long_use(MAX_STATEMENT / 20);
    assert!(past.len() > MAX_STATEMENT);
    let ex_rust = extract("src/long_use.rs", past.as_bytes(), false);
    assert_ne!(ex_rust.flags & flags::TRUNCATED, 0);
    assert_eq!(ex_rust.flags & flags::MINIFIED, 0);

    // A JavaScript import of a generated client runs over many lines too.
    let names: String = (0..600)
        .map(|i| format!("  GeneratedName{i:04},\n"))
        .collect();
    let client = format!("import type {{\n{names}}} from './types';\n");
    let ex_client = extract("src/client.ts", client.as_bytes(), false);
    assert_eq!(ex_client.flags & flags::TRUNCATED, 0);
    assert_eq!(ex_client.imports[0].spelling, "./types");

    // 3. Ordinary multi-line prefix_only source marks TRUNCATED, NOT MINIFIED.
    let ordinary_prefix: String = (0..1000)
        .map(|i| format!("export const line_{i:04} = {i};\n"))
        .collect();
    let ex_prefix = extract("src/large.ts", ordinary_prefix.as_bytes(), true);
    assert_ne!(ex_prefix.flags & flags::TRUNCATED, 0);
    assert_eq!(
        ex_prefix.flags & flags::MINIFIED,
        0,
        "ordinary multi-line file read in part must not be misclassified as MINIFIED"
    );
}

const DEFAULT_REEXPORT_FILES: &[(&str, &str)] = &[
    (
        "src/def/m.ts",
        "export default function paint() { return 1; }\n",
    ),
    (
        "src/barrel/index.ts",
        "export { default } from '../def/m';\n",
    ),
    (
        "src/app/named.ts",
        "import paint from '../barrel/index';\nexport const v = paint();\n",
    ),
    (
        "src/app/ns.ts",
        "import * as mod from '../barrel/index';\nexport const w = mod.default();\n",
    ),
    (
        "src/app/multiline.ts",
        "import * as mod from '../barrel/index';\nexport const ml = mod.\n  default();\n",
    ),
    (
        "src/app/explicit_import.ts",
        "import { default as draw } from '../barrel/index';\nexport const d = draw();\n",
    ),
    (
        "src/app/multiline_import.ts",
        "import { default\n  as draw } from '../barrel/index';\nexport const md = draw();\n",
    ),
    (
        "src/app/unrelated.ts",
        "import { other } from '../barrel/index';\nexport default other;\n",
    ),
    (
        "src/other/mod.ts",
        "export default function unrelatedFn() { return 9; }\n",
    ),
    (
        "src/app/unrelated_default_import.ts",
        "import { other } from '../barrel/index';\nimport { default as draw } from '../other/mod';\nexport const z = draw();\n",
    ),
    (
        "src/ns_barrel/index.ts",
        "export * as ns from '../def/m';\n",
    ),
    (
        "src/app/ns_used.ts",
        "import { ns } from '../ns_barrel/index';\nexport const u = ns.default();\n",
    ),
    (
        "src/app/ns_unrelated.ts",
        "import { ns } from '../ns_barrel/index';\nns.other();\nexport default 42;\n",
    ),
    (
        "src/app/unrelated_ns_default.ts",
        "import * as a from '../barrel/index';\nimport * as b from '../other/mod';\nexport const u2 = b.default();\n",
    ),
    (
        "src/app/mixed_ns_receivers.ts",
        "import * as a from '../barrel/index';\nimport * as b from '../other/mod';\nexport const ok = a.default();\nexport const skip = b.default();\n",
    ),
    (
        "src/app/mixed_dynamic.ts",
        "import '../barrel/index';\nimport * as b from '../other/mod';\nexport async function run() {\n  const x = (await import('../barrel/index')).default();\n  const y = (await import('../other/mod')).default();\n  return x + y + b.default();\n}\n",
    ),
    (
        "src/app/dynamic_ns_used.ts",
        "export async function run() { const m = await import('../barrel/index'); return m.default(); }\n",
    ),
    (
        "src/app/dynamic_ns_other.ts",
        "export async function run() { const m = await import('../barrel/index'); return m.other(); }\n",
    ),
    (
        "src/app/dynamic_other_default.ts",
        "export async function run() { await import('../barrel/index'); return (await import('../other/mod')).default(); }\n",
    ),
    (
        "src/app/wrap_dynamic_default.ts",
        "declare function wrap(x: unknown): { default(): number };\nexport async function run() { return wrap(await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/multiline_dynamic_default.ts",
        "export async function run() {\n  return (await import(\n    '../barrel/index'\n  )).default();\n}\n",
    ),
    (
        "src/app/case_distinct_ns.ts",
        "import * as a from '../barrel/index';\nimport * as A from '../other/mod';\nexport const c = A.default();\n",
    ),
    (
        "src/app/dollar_alias.ts",
        "import { default as $draw } from '../barrel/index';\nexport const d2 = $draw();\n",
    ),
    (
        "src/app/optional_wrap_dynamic.ts",
        "declare const wrap: undefined | ((x: unknown) => { default(): number });\nexport async function run() { return wrap?.(await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/if_guard_dynamic.ts",
        "export async function run(ok: boolean) { if (ok) (await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/dynamic_default_value_ref.ts",
        "export async function run() { const paintFn = (await import('../barrel/index')).default; return paintFn; }\n",
    ),
    (
        "src/app/optional_generic_wrap_dynamic.ts",
        "declare const wrap: undefined | (<T>(x: T) => { default(): number });\nexport async function run() { return wrap?.<unknown>(await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/nested_generic_wrap_dynamic.ts",
        "declare const wrap: undefined | (<T>(x: unknown) => { default(): number });\nexport async function run() { return wrap?.<Record<string, unknown>>(await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/of_generic_wrap_dynamic.ts",
        "declare function of<T>(x: T): { default(): number };\nexport async function run() { return of<unknown>(await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/shift_expr_dynamic.ts",
        "export async function run(mask: number, bits: number) { return mask << bits >> (await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/for_of_dynamic.ts",
        "export async function run() { for (const x of (await import('../barrel/index')).default()) { void x; } }\n",
    ),
    (
        "src/app/for_of_call_dynamic.ts",
        "declare function of(x: unknown): { default(): number[] };\nexport async function run() { for (const x of of(await import('../barrel/index')).default()) { void x; } }\n",
    ),
    (
        "src/app/generic_fn_type_wrap_dynamic.ts",
        "declare function wrap<F>(x: unknown): { default(): number };\nexport async function run() { return wrap<<T>(x: T) => T>(await import('../barrel/index')).default(); }\n",
    ),
    (
        "src/app/for_of_destructure_dynamic.ts",
        "export async function run() { for (const {x} of (await import('../barrel/index')).default()) { void x; } }\n",
    ),
];

const EXPECTED_DEFAULT_CONSUMERS: &[&str] = &[
    "src/app/named.ts",
    "src/app/ns.ts",
    "src/app/multiline.ts",
    "src/app/explicit_import.ts",
    "src/app/multiline_import.ts",
    "src/app/ns_used.ts",
    "src/app/mixed_ns_receivers.ts",
    "src/app/mixed_dynamic.ts",
    "src/app/dynamic_ns_used.ts",
    "src/app/multiline_dynamic_default.ts",
    "src/app/if_guard_dynamic.ts",
    "src/app/dynamic_default_value_ref.ts",
    "src/app/shift_expr_dynamic.ts",
    "src/app/for_of_dynamic.ts",
    "src/app/for_of_destructure_dynamic.ts",
    "src/app/dollar_alias.ts",
];

const EXCLUDED_DEFAULT_CONSUMERS: &[&str] = &[
    "src/app/unrelated.ts",
    "src/app/unrelated_default_import.ts",
    "src/app/ns_unrelated.ts",
    "src/app/unrelated_ns_default.ts",
    "src/app/case_distinct_ns.ts",
    "src/app/dynamic_ns_other.ts",
    "src/app/dynamic_other_default.ts",
    "src/app/wrap_dynamic_default.ts",
    "src/app/optional_wrap_dynamic.ts",
    "src/app/optional_generic_wrap_dynamic.ts",
    "src/app/nested_generic_wrap_dynamic.ts",
    "src/app/of_generic_wrap_dynamic.ts",
    "src/app/for_of_call_dynamic.ts",
    "src/app/generic_fn_type_wrap_dynamic.ts",
];

#[test]
fn js_default_reexport_preserves_declared_name_and_namespace_default_across_dirs() -> TestResult {
    let repo = TestRepo::build("js-default-reexport-dirs", DEFAULT_REEXPORT_FILES)?;
    let mut req = ImpactRequest::new(Target::Symbol("paint".into()));
    req.include_name_only = false;
    let Answer::Found(impact) = impact_with_source(&repo.reader()?, Some(&repo.root), &req)? else {
        return Err("expected found impact".into());
    };

    for &consumer in EXPECTED_DEFAULT_CONSUMERS {
        assert!(
            impact
                .callers
                .items
                .iter()
                .any(|c| c.path == consumer && c.via == CallerVia::Imports),
            "strict impact missed {consumer}: {:?}",
            impact.callers.items
        );
    }
    let Answer::Found(found_refs) = refs(
        &repo.reader()?,
        &repo.root,
        &RefsRequest::new(Target::Symbol("paint".into())),
    )?
    else {
        return Err("expected found refs".into());
    };
    for &consumer in EXPECTED_DEFAULT_CONSUMERS {
        assert!(
            found_refs
                .groups
                .iter()
                .any(|g| g.path == consumer && g.accuracy == RefAccuracy::ImportedFile),
            "refs missed {consumer}: {:?}",
            found_refs.groups
        );
    }
    for &excluded in EXCLUDED_DEFAULT_CONSUMERS {
        assert!(
            !impact.callers.items.iter().any(|c| c.path == excluded),
            "{excluded} must not match paint in strict impact: {:?}",
            impact.callers.items
        );
        assert!(
            !found_refs.groups.iter().any(|g| g.path == excluded),
            "{excluded} must not appear in paint refs: {:?}",
            found_refs.groups
        );
    }
    let mixed = found_refs
        .groups
        .iter()
        .find(|g| g.path == "src/app/mixed_ns_receivers.ts")
        .ok_or("missing mixed_ns_receivers.ts ref group")?;
    assert!(
        mixed.lines.iter().any(|l| l.text.contains("a.default()"))
            && !mixed.lines.iter().any(|l| l.text.contains("b.default()")),
        "refs must report only a.default(), not unrelated b.default(): {:?}",
        mixed.lines
    );
    let dyn_group = found_refs
        .groups
        .iter()
        .find(|g| g.path == "src/app/mixed_dynamic.ts")
        .ok_or("missing mixed_dynamic.ts ref group")?;
    assert!(
        dyn_group
            .lines
            .iter()
            .any(|l| l.text.contains("../barrel/index')).default()"))
            && !dyn_group
                .lines
                .iter()
                .any(|l| l.text.contains("../other/mod"))
            && !dyn_group
                .lines
                .iter()
                .any(|l| l.text.contains("b.default()")),
        "dynamic import refs must report only target spelling's ).default(): {:?}",
        dyn_group.lines
    );
    Ok(())
}

#[test]
fn large_exported_js_function_not_truncated_and_adjacent_type_brace_reexport_kept() -> TestResult {
    let mut body = String::from("export function bigExport() {\n");
    for i in 0..200 {
        body.push_str(&format!(
            "  const value_{i:03} = {i} + 1; // padding line\n"
        ));
    }
    body.push_str("  return value_000;\n}\n");
    assert!(body.len() > 4096);
    let ex = extract("src/big.ts", body.as_bytes(), false);
    assert_eq!(
        ex.flags & flags::TRUNCATED,
        0,
        "ordinary >4 KiB exported function must not set TRUNCATED: {}",
        ex.flags
    );
    let ex_adj = extract("src/adj.ts", b"export type{Foo} from './m';\n", false);
    assert_eq!(ex_adj.imports.len(), 1, "{:?}", ex_adj.imports);
    assert_eq!(ex_adj.imports[0].spelling, "./m");
    assert_eq!(
        ex_adj.imports[0].reexport_spec.bindings,
        vec![("Foo".to_owned(), "Foo".to_owned())]
    );
    let ex_star = extract("src/adj_star.ts", b"export type* from './m';\n", false);
    assert_eq!(ex_star.imports.len(), 1, "{:?}", ex_star.imports);
    assert!(
        ex_star.imports[0].reexport_spec.wildcard,
        "{:?}",
        ex_star.imports[0]
    );
    Ok(())
}
