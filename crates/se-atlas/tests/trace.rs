//! Call traces: who calls a function, what it calls and how one function
//! reaches another, with each call's definition chosen by scope, imports and
//! written types, and everything else marked possible.
mod support;

use se_atlas::query::{
    Target,
    trace::{Trace, TraceRequest, Traced, trace},
};
use se_types::code::{AtlasText, TraceCall, TraceRole, TraceWays};
use std::time::Duration;
use support::{TestRepo, TestResult};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

struct Ask<'a> {
    from: Option<&'a str>,
    to: Option<&'a str>,
    depth: u32,
}

fn asked(repo: &TestRepo, ask: &Ask<'_>) -> Outcome<Trace> {
    let end = |name: Option<&str>| name.map(|name| Target::Auto(name.to_owned()));
    let request = TraceRequest {
        from: end(ask.from),
        to: end(ask.to),
        depth: ask.depth,
        // A loaded machine must not turn a whole answer into a late one.
        deadline: Duration::from_secs(30),
    };
    match trace(&repo.reader()?, &repo.root, &request)? {
        Traced::Found(found) => Ok(*found),
        other => Err(format!("the ends did not resolve: {other:?}").into()),
    }
}

/// `path:line caller>callee`, led by `?` when only possible.
fn shown(found: &Trace, call: &TraceCall) -> String {
    let place = |at: u32| found.told.places.get(at as usize);
    let path = place(call.from).map_or("", |from| from.path.as_str());
    let name = |at: u32| place(at).map_or("", |place| place.name.as_str());
    let doubt = if call.certain { "" } else { "?" };
    let (from, to) = (name(call.from), name(call.to));
    format!("{doubt}{path}:{} {from}>{to}", call.line)
}

fn listed(found: &Trace) -> Vec<String> {
    let mut calls: Vec<String> = found
        .told
        .calls
        .iter()
        .map(|call| shown(found, call))
        .collect();
    calls.sort();
    calls
}

fn callers(repo: &TestRepo, to: &str, depth: u32) -> Outcome<Vec<String>> {
    let ask = Ask {
        from: None,
        to: Some(to),
        depth,
    };
    Ok(listed(&asked(repo, &ask)?))
}

fn calls(repo: &TestRepo, from: &str, depth: u32) -> Outcome<Vec<String>> {
    let ask = Ask {
        from: Some(from),
        to: None,
        depth,
    };
    Ok(listed(&asked(repo, &ask)?))
}

fn between(repo: &TestRepo, from: &str, to: &str) -> Outcome<Trace> {
    asked(
        repo,
        &Ask {
            from: Some(from),
            to: Some(to),
            depth: 0,
        },
    )
}

/// Each way as the functions it passes through.
fn ways(found: &Trace) -> Vec<Vec<&str>> {
    let Some(TraceWays::Found(ways)) = &found.told.ways else {
        return Vec::new();
    };
    let name = |at: u32| {
        found
            .told
            .places
            .get(at as usize)
            .map_or("", |place| place.name.as_str())
    };
    ways.iter()
        .map(|way| {
            let calls: Vec<&TraceCall> = way
                .iter()
                .filter_map(|at| found.told.calls.get(*at as usize))
                .collect();
            let first = calls.first().map(|call| name(call.from));
            first
                .into_iter()
                .chain(calls.iter().map(|call| name(call.to)))
                .collect()
        })
        .collect()
}

const CARGO: (&str, &str) = ("Cargo.toml", "[package]\nname = \"app\"\n");

#[test]
fn a_rust_caller_is_the_one_whose_path_or_import_names_the_definition() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            CARGO,
            (
                "src/lib.rs",
                "pub mod a;\npub mod b;\npub mod c;\npub use a::load as fetch;\n",
            ),
            ("src/a.rs", "pub fn load() {}\n"),
            ("src/b.rs", "pub fn load() {}\npub fn local() { load() }\n"),
            (
                "src/c.rs",
                "use crate::a::load;\nfn imported() { load() }\nfn spelled() { crate::a::load() }\nfn other() { crate::b::load() }\nfn renamed() { crate::fetch() }\nfn shadowed(load: fn()) { load() }\n",
            ),
        ],
    )?;
    assert_eq!(
        callers(&repo, "src/a.rs:1", 1)?,
        [
            "src/c.rs:2 imported>load",
            "src/c.rs:3 spelled>load",
            "src/c.rs:5 renamed>load",
        ]
    );
    assert_eq!(
        callers(&repo, "src/b.rs:1", 1)?,
        ["src/b.rs:2 local>load", "src/c.rs:4 other>load"]
    );
    Ok(())
}

#[test]
fn a_method_call_follows_the_receivers_written_type() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            CARGO,
            (
                "src/lib.rs",
                "pub struct Store;\nimpl Store {\n    pub fn open() -> Self { Self }\n    pub fn put(&self) {}\n}\npub struct Cache { inner: Store }\nimpl Cache {\n    pub fn put(&self) { self.inner.put() }\n}\n",
            ),
            (
                "src/user.rs",
                "use crate::{Cache, Store};\nfn typed(s: &Store) { s.put() }\nfn made() { let s = Store::open(); s.put() }\nfn cached(c: &Cache) { c.put() }\nfn unsure(x: &dyn std::any::Any) { x.borrow().put() }\n",
            ),
        ],
    )?;
    let found = callers(&repo, "Store::put", 1)?;
    for expected in [
        "src/lib.rs:8 Cache::put>Store::put",
        "src/user.rs:2 typed>Store::put",
        "src/user.rs:3 made>Store::put",
    ] {
        assert!(found.iter().any(|call| call == expected), "{found:?}");
    }
    assert!(
        !found.iter().any(|call| call.contains("cached")),
        "another type's method is not this one: {found:?}"
    );
    assert!(
        !found
            .iter()
            .any(|call| !call.starts_with('?') && call.contains("unsure")),
        "a receiver of unknown type is never certain: {found:?}"
    );
    Ok(())
}

#[test]
fn a_wrapped_value_and_a_generic_bound_have_their_types_read() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            CARGO,
            (
                "src/lib.rs",
                "pub mod imp;\npub struct Handle(pub(crate) imp::Inner);\nimpl Handle {\n    pub fn stop(&self) { self.0.stop() }\n}\npub trait Read { fn take(n: u32) -> Self; }\npub fn value<T: Read>() -> T { T::take(1) }\n",
            ),
            (
                "src/imp.rs",
                "pub struct Inner;\nimpl Inner { pub fn stop(&self) {} }\npub struct Other;\nimpl Other { pub fn stop(&self) {} }\n",
            ),
        ],
    )?;
    assert_eq!(
        callers(&repo, "Inner::stop", 1)?,
        ["src/lib.rs:4 Handle::stop>Inner::stop"]
    );
    assert_eq!(callers(&repo, "Other::stop", 1)?, [""; 0]);
    assert_eq!(
        callers(&repo, "Read::take", 1)?,
        ["src/lib.rs:7 value>Read::take"]
    );
    Ok(())
}

#[test]
fn a_call_through_a_trait_is_only_possible() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            CARGO,
            (
                "src/lib.rs",
                "pub trait Sink { fn write(&self); }\npub struct Disk;\nimpl Sink for Disk { fn write(&self) {} }\npub struct Net;\nimpl Sink for Net { fn write(&self) {} }\npub fn flush(sink: &dyn Sink) { sink.write() }\n",
            ),
        ],
    )?;
    assert_eq!(
        callers(&repo, "Disk::write", 1)?,
        ["?src/lib.rs:6 flush>Disk::write"]
    );
    Ok(())
}

#[test]
fn a_tree_follows_callers_marks_entry_points_and_shows_a_cycle_once() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            CARGO,
            (
                "src/main.rs",
                "fn main() { serve() }\nfn serve() { step(3) }\nfn step(n: u32) { if n > 0 { again(n) } }\nfn again(n: u32) { step(n - 1) }\n#[test]\nfn steps() { step(1) }\n",
            ),
        ],
    )?;
    let ask = Ask {
        from: None,
        to: Some("step"),
        depth: 4,
    };
    let found = asked(&repo, &ask)?;
    assert_eq!(
        listed(&found),
        [
            "src/main.rs:1 main>serve",
            "src/main.rs:2 serve>step",
            "src/main.rs:3 step>again",
            "src/main.rs:4 again>step",
            "src/main.rs:6 steps>step",
        ]
    );
    let role = |name: &str| {
        let place = found.told.places.iter().find(|place| place.name == name);
        place.and_then(|place| place.role.clone())
    };
    assert_eq!(role("main"), Some(TraceRole::Main));
    assert_eq!(role("steps"), Some(TraceRole::Test));
    let cut = asked(&repo, &Ask { depth: 1, ..ask })?;
    assert_eq!(cut.told.calls.len(), 3);
    assert!(
        cut.told
            .places
            .iter()
            .any(|place| place.name == "serve" && place.unfollowed),
        "a caller at the depth asked for says it was not followed: {:?}",
        cut.told.places
    );
    Ok(())
}

#[test]
fn python_calls_follow_imports_instances_and_base_classes() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            ("pkg/__init__.py", ""),
            (
                "pkg/store.py",
                "class Base:\n    def close(self):\n        pass\n\nclass Store(Base):\n    def save(self):\n        self.close()\n\ndef connect():\n    return Store()\n",
            ),
            (
                "pkg/app.py",
                "from pkg import store\nfrom .store import connect as link\n\ndef run():\n    s = store.Store()\n    s.save()\n\ndef again():\n    link().save()\n\ndef other(connect):\n    connect()\n",
            ),
        ],
    )?;
    let saved = callers(&repo, "Store::save", 1)?;
    assert!(
        saved.contains(&"pkg/app.py:6 run>Store.save".to_owned()),
        "{saved:?}"
    );
    assert_eq!(
        callers(&repo, "connect", 1)?,
        ["pkg/app.py:9 again>connect"]
    );
    let made = callers(&repo, "Store", 1)?;
    assert!(
        made.contains(&"pkg/app.py:5 run>Store".to_owned()),
        "{made:?}"
    );
    let closed = callers(&repo, "Base::close", 1)?;
    assert!(
        closed.contains(&"pkg/store.py:7 Store.save>Base.close".to_owned()),
        "{closed:?}"
    );
    Ok(())
}

#[test]
fn typescript_calls_follow_barrels_aliases_packages_and_components() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            (
                "package.json",
                "{\"name\":\"root\",\"workspaces\":[\"packages/*\"]}",
            ),
            (
                "packages/core/package.json",
                "{\"name\":\"@acme/core\",\"exports\":{\"./*\":\"./src/*.ts\",\".\":\"./src/index.ts\"}}",
            ),
            (
                "packages/core/src/index.ts",
                "export * from \"./load\"\nexport * as Tools from \"./tools\"\n",
            ),
            ("packages/core/src/load.ts", "export function load() {}\n"),
            (
                "packages/core/src/tools.ts",
                "export const sharpen = () => 1\n",
            ),
            (
                "packages/web/tsconfig.json",
                "{\"compilerOptions\":{\"paths\":{\"@/*\":[\"./src/*\"]}}}",
            ),
            ("packages/web/package.json", "{\"name\":\"@acme/web\"}"),
            (
                "packages/web/src/button.tsx",
                "export function Button() { return null }\n",
            ),
            (
                "packages/web/src/page.tsx",
                "import { load, Tools } from \"@acme/core\"\nimport { load as deep } from \"@acme/core/load\"\nimport { Button } from \"@/button\"\nexport function Page() {\n  load()\n  Tools.sharpen()\n  return <Button />\n}\nexport function Deep() { deep() }\n",
            ),
        ],
    )?;
    assert_eq!(
        calls(&repo, "Page", 1)?,
        [
            "packages/web/src/page.tsx:5 Page>load",
            "packages/web/src/page.tsx:6 Page>sharpen",
            "packages/web/src/page.tsx:7 Page>Button",
        ]
    );
    assert_eq!(
        callers(&repo, "load", 1)?,
        [
            "packages/web/src/page.tsx:5 Page>load",
            "packages/web/src/page.tsx:9 Deep>load",
        ]
    );
    Ok(())
}

#[test]
fn a_typescript_caller_of_a_javascript_function_is_found() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            ("src/old.js", "export function legacy() {}\n"),
            (
                "src/new.ts",
                "import { legacy } from \"./old.js\"\nexport const modern = () => legacy()\n",
            ),
            (
                "src/same.py",
                "def legacy():\n    pass\n\ndef python():\n    legacy()\n",
            ),
        ],
    )?;
    assert_eq!(
        callers(&repo, "src/old.js:1", 1)?,
        ["src/new.ts:2 modern>legacy"]
    );
    Ok(())
}

#[test]
fn other_languages_follow_packages_types_and_their_own_methods() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            ("go.mod", "module acme\n"),
            (
                "store/store.go",
                "package store\n\ntype Store struct{}\n\nfunc Open() *Store { return &Store{} }\n\nfunc (s *Store) Save() { s.sync() }\n\nfunc (s *Store) sync() {}\n",
            ),
            (
                "main.go",
                "package main\n\nimport \"acme/store\"\n\nfunc main() {\n\ts := store.Open()\n\ts.Save()\n}\n",
            ),
            (
                "java/app/Cart.java",
                "package app;\npublic class Cart {\n    public void add() { total(); }\n    int total() { return 1; }\n}\n",
            ),
            (
                "java/app/Shop.java",
                "package app;\npublic class Shop {\n    void sell(Cart cart) { cart.add(); }\n}\n",
            ),
            ("c/util.h", "int twice(int n);\n"),
            (
                "c/util.c",
                "#include \"util.h\"\nint twice(int n) {\n    return n * 2;\n}\n",
            ),
            (
                "c/main.c",
                "#include \"util.h\"\nint run(void) {\n    return twice(4);\n}\n",
            ),
        ],
    )?;
    assert_eq!(callers(&repo, "Open", 1)?, ["main.go:6 main>Open"]);
    assert_eq!(
        callers(&repo, "Store::Save", 1)?,
        ["main.go:7 main>Store.Save"]
    );
    assert_eq!(
        callers(&repo, "Store::sync", 1)?,
        ["store/store.go:7 Store.Save>Store.sync"]
    );
    assert_eq!(
        callers(&repo, "Cart::total", 2)?,
        [
            "java/app/Cart.java:3 Cart.add>Cart.total",
            "java/app/Shop.java:3 Shop.sell>Cart.add",
        ]
    );
    // The header only announces it: both lines ask about the one function.
    for line in ["c/util.c:2", "c/util.h:1"] {
        assert_eq!(callers(&repo, line, 1)?, ["c/main.c:3 run>twice"], "{line}");
    }
    Ok(())
}

#[test]
fn patterns_lent_names_and_modules_in_inline_modules_are_followed() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            CARGO,
            (
                "src/lib.rs",
                "pub mod ops;\npub mod wire {\n    pub mod kit;\n    pub(crate) mod plan;\n    pub(crate) use plan::draw;\n}\n#[path = \".\"]\npub mod home {\n    pub(crate) mod plan;\n    pub(crate) use plan::build;\n}\nuse ops::{Op, Read, Write};\nuse wire::kit::pack;\nfn run(op: Op) {\n    match op {\n        Op::Read(op) => op.id(),\n        Op::Write { to, .. } => to.id(),\n    }\n}\nfn find() -> Option<Write> { None }\nfn arm() {\n    match find() {\n        Some(it) => it.id(),\n        None => pack(),\n    }\n}\nfn lend() {\n    let mut it = Read;\n    touch(&mut it, 1);\n    it.id()\n}\nfn touch(_: &mut Read, _: u8) {}\n",
            ),
            (
                "src/ops.rs",
                "pub struct Read;\nimpl Read {\n    pub fn id(&self) {}\n}\npub struct Write;\nimpl Write {\n    pub fn id(&self) {}\n}\npub enum Op {\n    Read(Read),\n    Write { to: Write, at: u8 },\n}\n",
            ),
            (
                "src/wire/kit.rs",
                "pub fn pack() {\n    crate::wire::draw();\n    crate::home::build()\n}\n",
            ),
            ("src/wire/plan.rs", "pub fn draw() {}\n"),
            ("src/plan.rs", "pub fn build() {}\n"),
        ],
    )?;
    assert_eq!(
        callers(&repo, "Read::id", 1)?,
        ["src/lib.rs:16 run>Read::id", "src/lib.rs:30 lend>Read::id"]
    );
    assert_eq!(
        callers(&repo, "Write::id", 1)?,
        ["src/lib.rs:17 run>Write::id", "src/lib.rs:23 arm>Write::id"]
    );
    assert_eq!(callers(&repo, "pack", 1)?, ["src/lib.rs:24 arm>pack"]);
    // Two inline modules each keep a file of the same name.
    let kit = |line: u8, name: &str| format!("src/wire/kit.rs:{line} pack>{name}");
    assert_eq!(callers(&repo, "draw", 1)?, [kit(2, "draw")]);
    assert_eq!(callers(&repo, "build", 1)?, [kit(3, "build")]);
    Ok(())
}

#[test]
fn one_name_can_be_a_function_and_then_a_method() -> TestResult {
    let repo = TestRepo::build(
        "trace",
        &[
            CARGO,
            (
                "src/lib.rs",
                "mod far;\nfn goal() {}\nfn run() { goal() }\npub struct Job;\nimpl Job {\n    pub fn run(&self) { run() }\n}\n",
            ),
            (
                "src/far.rs",
                "use crate::Job;\nfn start(job: &Job) { job.run() }\n",
            ),
        ],
    )?;
    assert_eq!(
        callers(&repo, "goal", 3)?,
        [
            "src/far.rs:2 start>Job::run",
            "src/lib.rs:3 run>goal",
            "src/lib.rs:6 Job::run>run",
        ]
    );
    Ok(())
}

const LADDER: &str = "pub fn top() { left(); right() }\nfn left() { goal() }\nfn right() { middle() }\nfn middle() { goal() }\npub fn goal() {}\nfn island() { shore() }\nfn shore() {}\n";

#[test]
fn ways_come_shortest_first_and_differ() -> TestResult {
    let repo = TestRepo::build("trace", &[CARGO, ("src/lib.rs", LADDER)])?;
    let found = between(&repo, "top", "goal")?;
    assert_eq!(
        ways(&found),
        [
            vec!["top", "left", "goal"],
            vec!["top", "right", "middle", "goal"]
        ]
    );
    Ok(())
}

#[test]
fn ends_that_share_a_function_look_for_ways_from_the_rest() -> TestResult {
    let own =
        "struct Job;\nimpl Job {\n    fn start(&self) { self.run() }\n    fn run(&self) {}\n}\n";
    let own = TestRepo::build("trace", &[CARGO, ("src/lib.rs", own)])?;
    let inside = between(&own, "Job::start", "Job")?;
    assert_eq!(ways(&inside), [vec!["Job::start", "Job::run"]]);
    let repo = TestRepo::build("trace", &[CARGO, ("src/lib.rs", LADDER)])?;
    let within = between(&repo, "src/lib.rs", "goal")?;
    assert_eq!(ways(&within).first(), Some(&vec!["left", "goal"]));
    let same = between(&repo, "goal", "goal")?;
    let Some(TraceWays::None(gap)) = &same.told.ways else {
        return Err("one function is no way to itself".into());
    };
    assert_eq!(gap.from.places, 0);
    Ok(())
}

#[test]
fn no_way_says_how_far_it_looked_and_when_the_other_direction_has_one() -> TestResult {
    let repo = TestRepo::build("trace", &[CARGO, ("src/lib.rs", LADDER)])?;
    let found = between(&repo, "goal", "top")?;
    let Some(TraceWays::None(gap)) = &found.told.ways else {
        return Err("goal calls nothing".into());
    };
    assert!(gap.from.whole, "goal has no calls left to follow: {gap:?}");
    assert_eq!(gap.reversed.len(), 2, "top does reach goal in two calls");
    let apart = between(&repo, "island", "goal")?;
    let Some(TraceWays::None(gap)) = &apart.told.ways else {
        return Err("nothing joins them".into());
    };
    assert!(gap.reversed.is_empty());
    Ok(())
}

#[test]
fn a_spent_deadline_and_unreadable_sources_are_said() -> TestResult {
    let repo = TestRepo::build("trace", &[CARGO, ("src/lib.rs", LADDER)])?;
    let request = TraceRequest {
        from: None,
        to: Some(Target::Auto("goal".to_owned())),
        depth: 2,
        deadline: Duration::ZERO,
    };
    let Traced::Found(late) = trace(&repo.reader()?, &repo.root, &request)? else {
        return Err("the end is indexed".into());
    };
    assert!(late.deadline_reached);
    std::fs::remove_file(repo.repo.join("src/lib.rs"))?;
    let ask = Ask {
        from: None,
        to: Some("goal"),
        depth: 2,
    };
    let gone = asked(&repo, &ask)?;
    assert_eq!(gone.told.calls, []);
    assert!(
        gone.reads.unreadable + gone.reads.moved > 0,
        "{:?}",
        gone.reads
    );
    Ok(())
}

#[test]
fn a_name_that_is_no_code_is_refused_by_kind() -> TestResult {
    let repo = TestRepo::build("trace", &[CARGO, ("src/lib.rs", "pub type Id = u32;\n")])?;
    let request = TraceRequest {
        from: None,
        to: Some(Target::Auto("Id".to_owned())),
        depth: 1,
        deadline: Duration::from_secs(30),
    };
    let found = trace(&repo.reader()?, &repo.root, &request)?;
    assert!(matches!(found, Traced::NotCode { .. }), "{found:?}");
    Ok(())
}

#[test]
fn a_member_or_a_macro_argument_of_the_name_hides_no_call() -> TestResult {
    let repo = TestRepo::build(
        "trace-members",
        &[
            (
                "web/load.ts",
                "export function load(): number {\n  return 1;\n}\n\
                 export const page = { load: load() };\n\
                 export interface Loader { load: () => number }\n",
            ),
            (
                "src/lib.rs",
                "macro_rules! show {\n    ($name:ident) => { impl Display for $name {} };\n}\n\
                 pub struct Gate { pub open: Door }\n\
                 pub struct Door;\n\
                 impl Door {\n    pub fn swing(&self) {}\n}\n\
                 show!(Door);\n\
                 fn push(gate: &Gate) {\n    gate.open.swing();\n}\n",
            ),
        ],
    )?;
    assert_eq!(callers(&repo, "load", 1)?, ["web/load.ts:4 page>load"]);
    assert_eq!(
        callers(&repo, "Door::swing", 1)?,
        ["src/lib.rs:11 push>Door::swing"]
    );
    Ok(())
}
