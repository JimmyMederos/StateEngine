//! TraceCall traces that named the wrong caller, called a guess certain, or left a
//! plain caller out without saying so. Each repository is the smallest one
//! that shows it.
mod support;

use se_atlas::query::{
    Target,
    trace::{Trace, TraceRequest, Traced, trace},
};
use se_types::code::{AtlasText, TraceCall};
use std::time::Duration;
use support::{TestRepo, TestResult};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const CARGO: (&str, &str) = ("Cargo.toml", "[package]\nname = \"app\"\n");

fn asked(repo: &TestRepo, from: Option<&str>, to: Option<&str>) -> Outcome<Trace> {
    let end = |name: Option<&str>| name.map(|name| Target::Auto(name.to_owned()));
    let request = TraceRequest {
        from: end(from),
        to: end(to),
        depth: 1,
        deadline: Duration::from_secs(30),
    };
    match trace(&repo.reader()?, &repo.root, &request)? {
        Traced::Found(found) => Ok(*found),
        other => Err(format!("the ends did not resolve: {other:?}").into()),
    }
}

/// `path:line caller>callee`, led by `?` when only possible.
fn listed(found: &Trace) -> Vec<String> {
    let show = |call: &TraceCall| {
        let place = |at: u32| found.told.places.get(at as usize);
        let path = place(call.from).map_or("", |from| from.path.as_str());
        let name = |at: u32| place(at).map_or("", |place| place.name.as_str());
        let doubt = if call.certain { "" } else { "?" };
        let (from, to) = (name(call.from), name(call.to));
        format!("{doubt}{path}:{} {from}>{to}", call.line)
    };
    let mut calls: Vec<String> = found.told.calls.iter().map(show).collect();
    calls.sort();
    calls
}

fn callers(repo: &TestRepo, to: &str) -> Outcome<Vec<String>> {
    Ok(listed(&asked(repo, None, Some(to))?))
}

fn calls(repo: &TestRepo, from: &str) -> Outcome<Vec<String>> {
    Ok(listed(&asked(repo, Some(from), None)?))
}

/// The lines of `calls` that are stated as fact.
fn certain(calls: &[String]) -> Vec<&str> {
    let sure = calls.iter().filter(|call| !call.starts_with('?'));
    sure.map(String::as_str).collect()
}

#[test]
fn two_functions_on_one_line_each_keep_their_own_calls() -> TestResult {
    let repo = TestRepo::build(
        "trace-one-line",
        &[
            CARGO,
            (
                "src/lib.rs",
                "fn target() {}\nfn other() {}\nfn first() { target() } fn second() { other() }\n",
            ),
            (
                "web/a.ts",
                "export const origin = () => 1\nexport const one = () => origin(); export const two = () => 2\n",
            ),
        ],
    )?;
    assert_eq!(callers(&repo, "target")?, ["src/lib.rs:3 first>target"]);
    assert_eq!(calls(&repo, "first")?, ["src/lib.rs:3 first>target"]);
    assert_eq!(calls(&repo, "second")?, ["src/lib.rs:3 second>other"]);
    assert_eq!(callers(&repo, "origin")?, ["web/a.ts:2 one>origin"]);
    Ok(())
}

#[test]
fn a_function_renamed_by_three_barrels_keeps_its_last_caller() -> TestResult {
    let repo = TestRepo::build(
        "trace-renames",
        &[
            ("web/a.ts", "export function origin() { return 1 }\n"),
            ("web/b.ts", "export { origin as stepB } from './a'\n"),
            ("web/c.ts", "export { stepB as stepC } from './b'\n"),
            ("web/d.ts", "export { stepC as stepD } from './c'\n"),
            (
                "web/use.ts",
                "import { stepD } from './d'\nexport function last() { return stepD() }\n",
            ),
        ],
    )?;
    assert_eq!(callers(&repo, "origin")?, ["web/use.ts:2 last>origin"]);
    Ok(())
}

#[test]
fn a_script_name_with_letters_outside_ascii_is_followed_to_its_importer() -> TestResult {
    let repo = TestRepo::build(
        "trace-wide-names",
        &[
            ("web/a.ts", "export function größe() { return 1 }\n"),
            (
                "web/b.ts",
                "import { größe } from './a'\nexport function user() { return größe() }\n",
            ),
        ],
    )?;
    assert_eq!(callers(&repo, "web/a.ts:1")?, ["web/b.ts:2 user>größe"]);
    Ok(())
}

#[test]
fn a_name_past_the_word_limit_is_not_reported_as_uncalled() -> TestResult {
    let name = format!("generated{}", "EndpointPart".repeat(12));
    let repo = TestRepo::build(
        "trace-long-name",
        &[
            (
                "web/a.ts",
                &format!("export function {name}() {{ return 1 }}\n"),
            ),
            (
                "web/b.ts",
                &format!(
                    "import {{ {name} }} from './a'\nexport function user() {{ return {name}() }}\n"
                ),
            ),
        ],
    )?;
    let found = callers(&repo, "web/a.ts:1")?;
    assert_eq!(found.len(), 1, "{found:?}");
    Ok(())
}

#[test]
fn a_call_written_after_a_minus_sign_is_found_in_another_file() -> TestResult {
    let repo = TestRepo::build(
        "trace-minus",
        &[
            ("go.mod", "module example.invalid/app\n"),
            (
                "svc/a.go",
                "package svc\n\nfunc headerLen() int { return 4 }\n",
            ),
            (
                "svc/b.go",
                "package svc\n\nfunc last(b []byte, n int) byte { return b[n-headerLen()] }\n",
            ),
        ],
    )?;
    assert_eq!(callers(&repo, "headerLen")?, ["svc/b.go:3 last>headerLen"]);
    Ok(())
}

#[test]
fn a_call_through_a_go_interface_is_offered_as_possible() -> TestResult {
    let repo = TestRepo::build(
        "trace-go-interface",
        &[
            ("go.mod", "module example.invalid/app\n"),
            (
                "svc/a.go",
                "package svc\n\ntype Runner interface {\n\tRunIt() int\n}\n\ntype One struct{}\n\nfunc (o One) RunIt() int { return 1 }\n\nfunc Drive(r Runner) int { return r.RunIt() }\n",
            ),
        ],
    )?;
    let found = callers(&repo, "svc/a.go:9")?;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("?svc/a.go:11 Drive>"), "{found:?}");
    Ok(())
}

#[test]
fn a_java_constructor_used_by_its_own_class_and_a_subclass_has_callers() -> TestResult {
    let repo = TestRepo::build(
        "trace-java-constructor",
        &[
            (
                "src/main/java/app/Alpha.java",
                "package app;\n\npublic class Alpha {\n    private final int size;\n\n    public Alpha(int size) {\n        this.size = size;\n    }\n\n    public static Alpha create(int size) {\n        return new Alpha(size);\n    }\n}\n",
            ),
            (
                "src/main/java/app/Child.java",
                "package app;\n\npublic class Child extends Alpha {\n    public Child() {\n        super(1);\n    }\n\n    Alpha parent() {\n        return new Alpha(2);\n    }\n}\n",
            ),
        ],
    )?;
    let found = callers(&repo, "src/main/java/app/Alpha.java:6")?;
    let from = |line: &str| found.iter().any(|call| call.contains(line));
    assert!(from("Alpha.java:11 "), "{found:?}");
    assert!(from("Child.java:9 "), "{found:?}");
    Ok(())
}

#[test]
fn an_overload_taking_another_number_of_arguments_is_no_certain_callee() -> TestResult {
    let repo = TestRepo::build(
        "trace-overloads",
        &[(
            "src/main/java/app/Scale.java",
            "package app;\n\nclass Scale {\n    static int scale(int by) {\n        return by;\n    }\n\n    static int scale(int by, int times) {\n        return by * times;\n    }\n\n    static int both() {\n        return scale(1, 2);\n    }\n}\n",
        )],
    )?;
    let one = callers(&repo, "src/main/java/app/Scale.java:4")?;
    assert!(certain(&one).is_empty(), "{one:?}");
    let two = callers(&repo, "src/main/java/app/Scale.java:8")?;
    assert_eq!(two.len(), 1, "{two:?}");
    Ok(())
}

#[test]
fn a_cpp_method_defined_in_a_namespace_belongs_to_its_class() -> TestResult {
    let repo = TestRepo::build(
        "trace-cpp-namespace",
        &[
            (
                "cc/vec.hpp",
                "#pragma once\nnamespace geo {\nclass Vec {\n public:\n  int twice() const;\n};\n}\n",
            ),
            (
                "cc/vec.cpp",
                "#include \"vec.hpp\"\nnamespace geo {\nint Vec::twice() const {\n  return 2;\n}\n}\n",
            ),
            (
                "cc/main.cpp",
                "#include \"vec.hpp\"\nint run(const geo::Vec& v) {\n  return v.twice();\n}\n",
            ),
        ],
    )?;
    let found = callers(&repo, "cc/vec.cpp:3")?;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("cc/main.cpp:3 run>"), "{found:?}");
    Ok(())
}

/// Each line of `web/use.ts` names a value of its own with the import's name.
#[test]
fn a_local_name_in_a_script_hides_the_import_it_shares_a_name_with() -> TestResult {
    let uses = [
        "export function typed(save: () => number) { return save() }",
        "export function taken(props: any) { const { other, save } = props; return save() }",
        "export function looped(list: any[]) { for (const save of list) { save() } }",
        "export function caught() { try { return 1 } catch (save) { return save() } }",
        "export function part({ save }: Props) { return 1 }",
        "export function each(list: any[]) { return list.forEach((save) => 1) }",
        "export type Props = { save(): void }",
    ];
    let mut wrong = Vec::new();
    for line in uses {
        let repo = TestRepo::build(
            "trace-script-shadow",
            &[
                ("web/api.ts", "export function save() { return 1 }\n"),
                (
                    "web/use.ts",
                    &format!("import {{ save }} from './api'\n{line}\n"),
                ),
            ],
        )?;
        let found = callers(&repo, "web/api.ts:1")?;
        if !certain(&found).is_empty() {
            wrong.push(format!("{line} -> {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}

#[test]
fn a_python_name_bound_in_the_function_hides_the_import() -> TestResult {
    let uses = [
        "def only_parameter(save):\n    return 1\n",
        "def one_letter(list):\n    return map(lambda save: save(1), list)\n",
        "def walrus(make):\n    if (save := make):\n        return save(1)\n",
    ];
    let mut wrong = Vec::new();
    for body in uses {
        let repo = TestRepo::build(
            "trace-python-shadow",
            &[
                ("api.py", "def save(x=0):\n    return x\n"),
                ("use.py", &format!("from api import save\n\n{body}")),
            ],
        )?;
        let found = callers(&repo, "api.py:1")?;
        if !certain(&found).is_empty() {
            wrong.push(format!("{body} -> {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}

#[test]
fn a_rust_pattern_or_closure_parameter_hides_the_import() -> TestResult {
    let uses = [
        "pub fn pattern(v: Option<u8>) -> u8 { if let Some(save) = v { 1 } else { 0 } }",
        "pub fn closure() -> u8 { let run = |save: fn(u8) -> u8| save(1); run(plain) }",
    ];
    let mut wrong = Vec::new();
    for line in uses {
        let repo = TestRepo::build(
            "trace-rust-shadow",
            &[
                CARGO,
                ("src/api.rs", "pub fn save(x: u8) -> u8 { x }\n"),
                (
                    "src/lib.rs",
                    &format!("mod api;\nuse api::save;\nfn plain(x: u8) -> u8 {{ x }}\n{line}\n"),
                ),
            ],
        )?;
        let found = callers(&repo, "src/api.rs:1")?;
        if !certain(&found).is_empty() {
            wrong.push(format!("{line} -> {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}

#[test]
fn a_method_called_on_another_librarys_value_is_no_certain_caller() -> TestResult {
    let repo = TestRepo::build(
        "trace-outside-receiver",
        &[
            CARGO,
            (
                "src/lib.rs",
                "pub struct Client;\nimpl Client {\n    pub fn fetch_rows(&self) {}\n}\npub fn outside(c: &reqwest::Client) { c.fetch_rows() }\n",
            ),
            (
                "web/store.ts",
                "export class Store {\n  loadRows() { return 1 }\n}\n",
            ),
            (
                "web/use.ts",
                "import axios from 'axios'\nexport function outside() {\n  const c = axios.create()\n  return c.loadRows()\n}\nexport function untyped(c: any) { return c.loadRows() }\n",
            ),
        ],
    )?;
    let rust = callers(&repo, "src/lib.rs:3")?;
    let script = callers(&repo, "web/store.ts:2")?;
    let sure = [certain(&rust), certain(&script)].concat();
    assert!(sure.is_empty(), "stated as fact: {sure:?}");
    Ok(())
}

#[test]
fn a_call_through_a_required_or_awaited_module_is_listed() -> TestResult {
    let uses = [
        "const api = require('./api')\nfunction user() { return api.save(1) }\n",
        "function user() { return require('./api').save(1) }\n",
        "async function user() { const m = await import('./api'); return m.save(1) }\n",
    ];
    let mut lost = Vec::new();
    for text in uses {
        let repo = TestRepo::build(
            "trace-required",
            &[
                (
                    "web/api.js",
                    "exports.other = 1\nexport function save(x) { return x }\n",
                ),
                ("web/use.js", text),
            ],
        )?;
        if callers(&repo, "web/api.js:2")?.is_empty() {
            lost.push(text);
        }
    }
    assert!(
        lost.is_empty(),
        "no caller listed for:\n{}",
        lost.join("\n")
    );
    Ok(())
}

#[test]
fn a_raw_rust_identifier_keeps_its_name_and_its_callers() -> TestResult {
    let repo = TestRepo::build(
        "trace-raw-name",
        &[
            CARGO,
            (
                "src/lib.rs",
                "pub fn r#match() {}\npub fn user() { r#match() }\n",
            ),
        ],
    )?;
    let found = callers(&repo, "src/lib.rs:1")?;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("match"), "{found:?}");
    Ok(())
}
