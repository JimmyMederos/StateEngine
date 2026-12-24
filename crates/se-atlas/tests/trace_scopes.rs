//! What a name means where it stands: the nearest variable, parameter or
//! pattern in effect hides what the file imports, and stops doing so where
//! its block ends. A guess is never stated as fact.
mod support;

use se_atlas::query::{
    Target,
    trace::{Trace, TraceRequest, Traced, trace},
};
use se_types::code::{AtlasText, TraceCall};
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

/// Every line of `text` marked `hit` and no other is a certain caller of the
/// function declared in `api`.
fn only_marked(api: (&str, &str), path: &str, text: &str) -> TestResult {
    let repo = TestRepo::build("trace-scopes", &[api, (path, text)])?;
    let found = asked(&repo, None, Some(&format!("{}:1", api.0)))?;
    let mut lines: Vec<u32> = Vec::new();
    for call in &found.told.calls {
        if call.certain
            && found
                .told
                .places
                .get(call.from as usize)
                .is_some_and(|p| p.path.as_str() == path)
        {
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
export function rest(...save: any[]) { return save() }
export function kept({ save: mine }: any) { return save() } // hit
export function shaped(o?: { save?: boolean }) { return save() } // hit
export function shapes(o: { a: number, save: Other }) { return save() } // hit
export function filled() { drop({ a: 1, save: Other }); return save() } // hit
export function pairs([first, save]: any[]) { return save() }
export function preset({ first = save }: any) { return first } // hit
export function usual({ first, save = 1 }: any) { return save() }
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
pub fn taken() -> u8 { let Some((a, save)) = save(1) else { return 0 }; a } // hit
pub fn tested() -> u8 { if let Some((a, save)) = save(1) { return a; } 0 } // hit
pub fn within() -> u8 { if let Some((a, save)) = pick() { return save(1); } 0 }
pub fn valued() -> u8 { let a = if let Some((b, save)) = pick() { save(1) } else { 0 }; a }
pub fn named() -> u8 { let Kept { save } = save(1); 0 } // hit
pub fn typed() -> u8 { let (a, save): (u8, u8) = save(1); a } // hit
pub fn paired() -> u8 { let (a, b) = save(1); a } // hit
pub fn either(on: bool) -> u8 { let (save, b) = if on { (1, 1) } else { (save(3), 1) }; b } // hit
pub fn walked() -> u8 { for (a, save) in save(1) { drop(a); } 0 } // hit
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

def keyed(xs, by=None):
    return save(xs, key=by)  # hit

def after(xs, by=None):
    drop(xs, key=by)
    return save(xs)  # hit

def spread(xs):
    drop(
        save, key=xs)  # hit

def beyond(xs):
    drop(
        save.name, key=xs)
    return save(xs)  # hit

def grouped(xs):
    (first, save) = xs
    return save()

def compared(xs):
    drop(xs), save == 1
    return save(xs)  # hit

def swapped(make):
    global save
    save = make()
    return save()  # hit
",
    )
}

/// The defaults of a function's own header give its name no other meaning.
#[test]
fn a_python_function_with_defaults_calls_itself() -> TestResult {
    let repo = TestRepo::build(
        "trace-itself",
        &[(
            "walk.py",
            "def walk(node, depth=0):\n    for child in node:\n        walk(child, depth + 1)\n",
        )],
    )?;
    let found = asked(&repo, None, Some("walk"))?;
    assert_eq!(listed(&found), ["walk.py:3 walk>walk"]);
    Ok(())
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
    assert_eq!(by_name.told.to.map(|end| end.declarations), Some(1));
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

/// What one call builds and several names take apart is the code of the one
/// name whose lines hold it.
#[test]
fn a_value_taken_apart_keeps_the_calls_that_build_it() -> TestResult {
    let repo = TestRepo::build(
        "trace-taken-apart",
        &[(
            "web/file.ts",
            r"export function load() { return 1 }
export const { use: useFile, provider: FileProvider } = make({
  init: () => {
    return load()
  },
})
",
        )],
    )?;
    let into = asked(&repo, None, Some("load"))?;
    assert_eq!(listed(&into), ["web/file.ts:4 useFile>load"]);
    let out = asked(&repo, Some("useFile"), None)?;
    assert_eq!(listed(&out), ["web/file.ts:4 useFile>load"]);
    Ok(())
}

/// A file that several others hold as a module sees each one's names, and
/// hands none of them to another.
#[test]
fn a_shared_module_passes_no_private_names_on() -> TestResult {
    let shared = "mod shared;\nuse shared::*;\n";
    let repo = TestRepo::build(
        "trace-shared-module",
        &[
            ("src/lib.rs", ""),
            (
                "tests/one.rs",
                &format!("{shared}fn kernel() -> u8 {{ 1 }}\nfn uses_one() {{ kernel(); }}\n"),
            ),
            (
                "tests/two.rs",
                &format!("{shared}mod own;\nuse own::*;\nfn uses_two() {{ kernel(); help(); }}\n"),
            ),
            ("tests/own.rs", "pub fn kernel() -> u8 { 2 }\n"),
            (
                "tests/shared/mod.rs",
                "use super::*;\npub fn help() { kernel(); }\nfn kept() {}\n",
            ),
            (
                "src/main.rs",
                "mod inner;\nuse std::fmt::*;\nuse inner::*;\nfn hidden() {}\nfn main() { step(); }\n",
            ),
            (
                "src/inner.rs",
                "use crate::*;\npub fn step() { hidden(); }\n",
            ),
        ],
    )?;
    let callers = |of: &str| -> Outcome<Vec<String>> { Ok(listed(&asked(&repo, None, Some(of))?)) };
    assert_eq!(
        callers("tests/one.rs:3")?,
        [
            "?tests/shared/mod.rs:2 help>kernel",
            "tests/one.rs:4 uses_one>kernel",
        ]
    );
    assert_eq!(
        callers("tests/own.rs:1")?,
        [
            "?tests/shared/mod.rs:2 help>kernel",
            "tests/two.rs:5 uses_two>kernel",
        ]
    );
    assert_eq!(callers("help")?, ["tests/two.rs:5 uses_two>help"]);
    assert_eq!(callers("hidden")?, ["src/inner.rs:2 step>hidden"]);
    Ok(())
}

/// A value wrapped by a constructor of the standard library, or bound beside
/// others, keeps its type.
#[test]
fn a_wrapped_rust_value_keeps_its_type() -> TestResult {
    let repo = TestRepo::build(
        "trace-wrapped",
        &[(
            "src/lib.rs",
            r"use std::sync::{Arc, Mutex};
#[derive(Clone)]
/// Holds the rows, and says so at a length that leaves no place in the stored
/// header for the name of what it describes.
pub struct RowStore { rows: Mutex<Part> }
pub struct Part { size: u8 }
impl RowStore { pub fn load(&self) -> u8 { 1 } pub fn make() -> Self { todo!() } }
impl Part { pub fn grow(&self) {} }
pub fn shared() { let store = Arc::new(RowStore { rows: make() }); store.load(); }
pub fn locked() { let part = Mutex::new(Part { size: 1 }); part.lock().unwrap().grow(); }
pub fn by_path() -> RowStore { RowStore::make() }
pub fn beside(store: &RowStore) { let (a, b) = store.load(); store.load(); }
pub fn chosen(part: &Mutex<Part>) { let got = match part.lock() { Ok(got) => got, Err(e) => e.into_inner() }; got.grow(); }
pub fn again(store: &Arc<RowStore>) { let store = Arc::clone(store); store.load(); }
pub enum Pick { One, Two }
pub fn part() -> Option<Part> { None }
pub fn deep(pick: Pick) { let got = match pick { Pick::One => { let got = match part() { Some(got) => got, None => return }; got } Pick::Two => return }; got.grow(); }
pub fn given(part: &Part) -> Result<(), Mutex<u8>> { part.grow(); let part = 1; Ok(()) }
",
        )],
    )?;
    let callers = |of: &str| -> Outcome<Vec<String>> { Ok(listed(&asked(&repo, None, Some(of))?)) };
    assert_eq!(
        callers("load")?,
        [
            "src/lib.rs:12 beside>RowStore::load",
            "src/lib.rs:14 again>RowStore::load",
            "src/lib.rs:9 shared>RowStore::load",
        ]
    );
    assert_eq!(
        callers("grow")?,
        [
            "?src/lib.rs:17 deep>Part::grow",
            "src/lib.rs:10 locked>Part::grow",
            "src/lib.rs:13 chosen>Part::grow",
            "src/lib.rs:18 given>Part::grow",
        ]
    );
    assert_eq!(callers("make")?, ["src/lib.rs:11 by_path>RowStore::make"]);
    Ok(())
}

/// A generic parameter stands for any type, so the one method of the name is
/// offered instead of nothing.
#[test]
fn a_value_of_a_generic_type_may_have_the_method() -> TestResult {
    let repo = TestRepo::build(
        "trace-generic-value",
        &[(
            "src/lib.rs",
            r"pub enum Read<T> { Present { value: T }, Absent }
pub struct Page { size: u8 }
impl Page { pub fn window(&self) -> u8 { 1 } }
pub fn show(read: &Read<Page>) { match read { Read::Present { value } => { value.window(); } Read::Absent => {} } }
",
        )],
    )?;
    assert_eq!(
        listed(&asked(&repo, None, Some("window"))?),
        ["?src/lib.rs:4 show>Page::window"]
    );
    Ok(())
}

/// A script file can export all it exports once more, under one name.
#[test]
fn a_module_that_exports_itself_is_followed() -> TestResult {
    let repo = TestRepo::build(
        "trace-self-export",
        &[
            (
                "web/tools/index.ts",
                "export * as Tools from '.'\nexport function start() { return 1 }\n",
            ),
            (
                "web/log.ts",
                "export * as Log from './log'\nexport function write() { return 1 }\n",
            ),
            (
                "web/use.ts",
                r"import { Tools } from './tools'
import { Log } from './log'
export function run() { Log.write(); return Tools.start() }
",
            ),
        ],
    )?;
    for (of, wanted) in [("start", "run>start"), ("write", "run>write")] {
        let wanted = format!("web/use.ts:3 {wanted}");
        assert_eq!(listed(&asked(&repo, None, Some(of))?), [wanted]);
    }
    Ok(())
}
