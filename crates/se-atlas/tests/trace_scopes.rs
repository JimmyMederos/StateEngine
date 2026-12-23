//! What a name means where it stands: the nearest variable, parameter or
//! pattern in effect hides what the file imports, and stops doing so where
//! its block ends. A guess is never stated as fact.
mod support;

use se_atlas::query::{
    Target,
    trace::{Call, Trace, TraceRequest, Traced, trace},
};
use std::time::Duration;
use support::{TestRepo, TestResult};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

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
    let show = |call: &Call| {
        let place = |at: usize| found.places.get(at);
        let path = place(call.from).map_or("", |from| from.path.as_str());
        let name = |at: usize| place(at).map_or("", |place| place.name.as_str());
        let doubt = if call.certain { "" } else { "?" };
        let (from, to) = (name(call.from), name(call.to));
        format!("{doubt}{path}:{} {from}>{to}", call.line)
    };
    let mut calls: Vec<String> = found.calls.iter().map(show).collect();
    calls.sort();
    calls
}

/// Every line of `text` marked `hit` and no other is a certain caller of the
/// function declared in `api`.
fn only_marked(api: (&str, &str), path: &str, text: &str) -> TestResult {
    let repo = TestRepo::build("trace-scopes", &[api, (path, text)])?;
    let found = asked(&repo, None, Some(&format!("{}:1", api.0)))?;
    let mut lines: Vec<u32> = Vec::new();
    for call in &found.calls {
        if call.certain && found.places.get(call.from).is_some_and(|p| p.path == path) {
            lines.push(call.line);
        }
    }
    lines.sort_unstable();
    let marked: Vec<u32> = text
        .lines()
        .zip(1..)
        .filter(|(line, _)| line.ends_with("hit"))
        .map(|(_, at)| at)
        .collect();
    assert_eq!(lines, marked, "{:#?}", listed(&found));
    Ok(())
}

#[test]
fn a_script_name_means_the_nearest_binding_in_effect() -> TestResult {
    only_marked(
        ("web/api.ts", "export function save() { return 1 }\n"),
        "web/use.ts",
        r"import { save } from './api'
export function plain() { return save() } // hit
export function typed(save: () => number) { return save() }
export function optional(save?: () => number) { return save?.() }
export function defaulted(save = () => 1) { return save() }
export function after(list: any[]) { list.map((save) => save()); return save() } // hit
export function lone(list: any[]) { list.map(save => save()); return save() } // hit
export function taken(props: any) { const { other, save } = props; return save() }
export function renamed(props: any) { const { save: mine } = props; return save() } // hit
export function given(props: any) { const { mine: save } = props; return save() }
export function listed(props: any) { const [first, save] = props; return save() }
export function inner(on: boolean) { if (on) { const save = pick(); save() } return save() } // hit
export function looped(list: any[]) { for (const save of list) { save() } }
export function past(list: any[]) { for (const save of list) { drop(1) } return save() } // hit
export function tried() { try { return save() } catch (save) { return 1 } } // hit
export function caught() { try { return 1 } catch (save) { return save() } }
export const arrow = (save: any) => save()
export const nested = ({ a: { save } }: any) => save()
export const other = ({ a: { b } }: any) => save() // hit
export class Panel { save() { return 1 } }
export class Caller { run() { return save() } } // hit
export class Taker { run(save: any) { return save() } }
export function passes() { return run(save) } // hit
export type Props = { save(): void; other: (save: number) => void }
",
    )
}

#[test]
fn a_rust_name_means_the_nearest_binding_in_effect() -> TestResult {
    only_marked(
        ("src/api.rs", "pub fn save(x: u8) -> u8 { x }\n"),
        "src/lib.rs",
        r"mod api;
use api::save;
pub fn plain() -> u8 { save(1) } // hit
pub fn param(save: fn(u8) -> u8) -> u8 { save(1) }
pub fn shown(v: Option<F>) -> u8 { if let Some(save) = v { return save(1); } 0 }
pub fn after(v: Option<F>) -> u8 { if let Some(save) = v { drop(v); } save(1) } // hit
pub fn closure() -> u8 { let run = |save: u8| save + 1; run(1) + save(1) } // hit
pub fn shadowed() -> u8 { let run = |save: F| save(1); run(plain) }
pub fn itself() -> u8 { let save = save(1); save } // hit
pub fn later() -> u8 { let save = pick(); save(1) }
pub fn arms(v: K) -> u8 { match v { K::A(save) => save(1), K::B => 0 } }
pub fn other(v: K) -> u8 { match v { K::A(save) => 1, K::B => save(1) } } // hit
pub fn looped(v: Vec<F>) -> u8 { for save in v { save(1); } 0 }
pub fn past(v: Vec<F>) -> u8 { for save in v { drop(1); } save(1) } // hit
",
    )
}

#[test]
fn a_python_name_means_the_binding_of_its_function() -> TestResult {
    only_marked(
        ("api.py", "def save(x=0):\n    return x\n"),
        "use.py",
        r"from api import save

def plain():
    return save()  # hit

def param(save):
    return save()

def typed(save: int = 1):
    return save()

def one(xs):
    return map(lambda save: save(1), xs)

def beside(xs):
    return [map(lambda save: 1, xs), save(2)]  # hit

def walrus(make):
    if (save := make):
        return save(1)

def looped(xs):
    for save in xs:
        save()

def pair(xs):
    a, save = xs
    return save()

def opened(xs):
    with xs as save:
        return save()

def passes(xs):
    return map(save, xs)  # hit
",
    )
}

#[test]
fn an_overload_is_chosen_by_the_count_of_its_arguments() -> TestResult {
    let repo = TestRepo::build(
        "trace-overload-count",
        &[(
            "app/Scale.java",
            r"package app;
class Scale {
    static int scale(int by) { return by; }
    static int scale(int by, int times) { return by * times; }
    static int scale(int by, String unit) { return by; }
    static int most(int by, int... rest) { return by; }
    static int one() { return scale(1); }
    static int two() { return scale(1, 2); }
    static int many() { return most(1, 2, 3); }
    static int none() { return scale(1, 2, 3); }
}
",
        )],
    )?;
    let callers = |line: u32| -> Outcome<Vec<String>> {
        let to = format!("app/Scale.java:{line}");
        Ok(listed(&asked(&repo, None, Some(&to))?))
    };
    // Arguments of one count but other types stay possible, and so does a
    // count no declaration takes.
    let sure = |calls: Vec<String>| -> Vec<String> {
        calls.into_iter().filter(|c| !c.starts_with('?')).collect()
    };
    assert_eq!(
        callers(3)?.first().map(String::as_str),
        Some("?app/Scale.java:10 Scale.none>Scale.scale")
    );
    assert_eq!(
        sure(callers(3)?),
        ["app/Scale.java:7 Scale.one>Scale.scale"]
    );
    assert_eq!(sure(callers(4)?), Vec::<String>::new());
    assert!(callers(4)?.contains(&"?app/Scale.java:8 Scale.two>Scale.scale".to_owned()));
    assert_eq!(callers(6)?, ["app/Scale.java:9 Scale.many>Scale.most"]);
    Ok(())
}

#[test]
fn an_overload_header_answers_for_the_function_it_announces() -> TestResult {
    let repo = TestRepo::build(
        "trace-overload-header",
        &[(
            "web/a.ts",
            r"export function load(id: string): { name: string }
export function load(id: number): { name: string }
export function load(id: any) {
  return { name: id }
}
export function user() { return load(1) }
",
        )],
    )?;
    for line in 1..=3 {
        let found = asked(&repo, None, Some(&format!("web/a.ts:{line}")))?;
        assert_eq!(listed(&found), ["web/a.ts:6 user>load"], "line {line}");
    }
    assert_eq!(
        listed(&asked(&repo, Some("user"), None)?),
        ["web/a.ts:6 user>load"]
    );
    let by_name = asked(&repo, None, Some("load"))?;
    assert_eq!(by_name.to.map(|end| end.declarations), Some(1));
    Ok(())
}

/// The one method of the name here is offered, but whose value it is called
/// on is not known, and never the method of a type with a known other home.
#[test]
fn a_method_of_a_value_nothing_types_is_only_possible() -> TestResult {
    let repo = TestRepo::build(
        "trace-untyped-receiver",
        &[
            (
                "web/store.ts",
                "export class Store {\n  loadRows() { return 1 }\n}\n",
            ),
            (
                "web/use.ts",
                r"import { Store } from './store'
import axios from 'axios'
export function known(store: Store) { return store.loadRows() }
export function untyped(store) { return store.loadRows() }
export function made() { return new Store().loadRows() }
export function foreign() { const c = axios.create(); return c.loadRows() }
export function theirs(c: axios.Client) { return c.loadRows() }
",
            ),
        ],
    )?;
    assert_eq!(
        listed(&asked(&repo, None, Some("loadRows"))?),
        [
            "?web/use.ts:4 untyped>Store.loadRows",
            "web/use.ts:3 known>Store.loadRows",
            "web/use.ts:5 made>Store.loadRows",
        ]
    );
    Ok(())
}
