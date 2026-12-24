//! Who uses a function or method: every line that does, by what the code says
//! each means, and what nothing settles as a possibility that is counted.
mod support;

use se_atlas::query::{
    Answer, Target,
    refs::{RefAccuracy, Refs, RefsRequest, refs},
};
use se_types::code::ReferenceKind;
use std::time::Duration;
use support::{TestRepo, TestResult, refs_request};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// Two types with a method of one name, called in every way at once.
const LABELS: &[(&str, &str)] = &[
    (
        "Cargo.toml",
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    ),
    (
        "src/lib.rs",
        "pub mod phase;\npub mod plan;\npub mod tier;\n",
    ),
    (
        "src/tier.rs",
        concat!(
            "pub enum Tier { Local, Fleet }\n",
            "impl Tier {\n",
            "    pub fn label(&self) -> &'static str { \"tier\" }\n",
            "    pub fn from_label(label: &str) -> Option<Self> {\n",
            "        let _ = Self::Local.label();\n",
            "        (label == Self::Fleet.label()).then_some(Self::Fleet)\n",
            "    }\n",
            "}\n",
        ),
    ),
    (
        "src/phase.rs",
        "pub struct Phase;\nimpl Phase { pub fn label(&self) -> &'static str { \"phase\" } }\n",
    ),
    (
        "src/plan.rs",
        concat!(
            "use crate::{phase::Phase, tier::Tier};\n",
            "pub struct Plan { tier: Tier, phase: Phase }\n",
            "impl Plan {\n",
            "    pub fn show(&self) -> String {\n",
            "        format!(\"{} {}\", self.tier.label(),\n",
            "            self.phase.label())\n",
            "    }\n",
            "}\n",
            "pub fn each() {\n",
            "    for one in unseen() { println!(\"{}\", one.label()); }\n",
            "}\n",
            "#[derive(Debug, thiserror::Error)]\n",
            "pub enum Refusal {\n",
            "    #[error(\"refused {}\", tier.label())]\n",
            "    Tier { tier: Tier },\n",
            "}\n",
        ),
    ),
];

fn found(repo: &TestRepo, request: &RefsRequest) -> Outcome<Refs> {
    match refs(&repo.reader()?, &repo.root, request)? {
        Answer::Found(found) => Ok(found),
        other => Err(format!("{request:?} did not resolve: {other:?}").into()),
    }
}

/// `path:line`, led by `?` where nothing settles that it means the target.
fn listed(found: &Refs) -> Vec<String> {
    let mut out = Vec::new();
    for group in &found.groups {
        let doubt = match group.accuracy {
            RefAccuracy::ImportedFile => "",
            RefAccuracy::NameOnly => "?",
        };
        let lines = group.lines.iter();
        out.extend(lines.map(|line| format!("{doubt}{}:{}", group.path, line.line)));
    }
    out
}

fn asked(target: &str) -> RefsRequest {
    refs_request(Target::Auto(target.to_owned()))
}

#[test]
fn a_method_is_not_credited_with_calls_of_another_types() -> TestResult {
    let repo = TestRepo::build("shared-method-name", LABELS)?;
    // By name and by line: both lines of one caller, the field's type, the
    // call inside an attribute, and the one nobody can tell.
    let own = [
        "src/tier.rs:5",
        "src/tier.rs:6",
        "src/plan.rs:5",
        "src/plan.rs:14",
        "?src/plan.rs:10",
    ];
    for target in ["Tier::label", "src/tier.rs:3"] {
        assert_eq!(listed(&found(&repo, &asked(target))?), own, "{target}");
    }
    let other = ["src/plan.rs:6", "?src/plan.rs:10"];
    assert_eq!(listed(&found(&repo, &asked("Phase::label"))?), other);
    let within = found(&repo, &asked("Tier::label"))?;
    let names = within.groups.iter().flat_map(|group| &group.lines);
    let names: Vec<_> = names
        .map(|line| line.enclosing.as_ref().map(|within| within.name.as_str()))
        .collect();
    assert_eq!(
        names[..3],
        [Some("Tier::from_label"); 2]
            .into_iter()
            .chain([Some("Plan::show")])
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn what_there_was_no_time_to_judge_is_listed_as_possible() -> TestResult {
    let repo = TestRepo::build("late-uses", LABELS)?;
    let mut request = asked("Tier::label");
    request.deadline = Duration::ZERO;
    let late = found(&repo, &request)?;
    assert!(late.deadline_reached);
    assert!(listed(&late).iter().all(|line| line.starts_with('?')));
    Ok(())
}

#[test]
fn uses_that_are_no_calls_are_kept() -> TestResult {
    let repo = TestRepo::build(
        "function-values",
        &[
            (
                "src/save.ts",
                "export function save(n: number) { return n; }\nexport { save as store };\n",
            ),
            ("src/index.ts", "export { save } from './save';\n"),
            (
                "src/app.ts",
                concat!(
                    "import { save } from './index';\n",
                    "[1, 2].map(save);\n",
                    "if (globalThis.hook === save) console.log(typeof save);\n",
                    "save.bind(null)(1);\n",
                    "function other(save: number) { return save + 1; }\n",
                    "const keys = { save: 1 };\n",
                ),
            ),
            (
                "src/far.ts",
                "import { store } from './save';\nstore(1); store(2);\n",
            ),
            ("src/loose.js", "save(3);\nobject.save(4);\n"),
            ("src/model.py", "def save(n):\n    return n\n"),
        ],
    )?;
    let uses = found(&repo, &asked("src/save.ts::save"))?;
    assert_eq!(
        listed(&uses),
        [
            "src/save.ts:2",
            "src/app.ts:1",
            "src/app.ts:2",
            "src/app.ts:3",
            "src/app.ts:4",
            "src/far.ts:1",
            "src/far.ts:2",
            "src/index.ts:1",
            "?src/loose.js:1",
        ]
    );
    // A member of something else is only counted, as is every other line that
    // says the name.
    assert_eq!(uses.said, Some((13, false)));
    let kind_at = |path: &str, line: u32| {
        let group = uses.groups.iter().find(|group| group.path == path)?;
        let line = group.lines.iter().find(|found| found.line == line)?;
        Some(line.kind)
    };
    assert_eq!(kind_at("src/app.ts", 1), Some(ReferenceKind::Import));
    assert_eq!(kind_at("src/app.ts", 2), Some(ReferenceKind::ValueUse));
    assert_eq!(kind_at("src/index.ts", 1), Some(ReferenceKind::Export));
    assert_eq!(kind_at("src/far.ts", 2), Some(ReferenceKind::Call));

    let mut calls = asked("src/save.ts::save");
    calls.kinds = vec![ReferenceKind::Call];
    let calls = found(&repo, &calls)?;
    assert_eq!(listed(&calls), ["src/far.ts:2", "?src/loose.js:1"]);
    Ok(())
}

#[test]
fn pages_of_uses_neither_repeat_nor_lose_a_line() -> TestResult {
    let repo = TestRepo::build("paged-uses", LABELS)?;
    let whole = listed(&found(&repo, &asked("Tier::label"))?);
    for limit in 1..=whole.len() {
        let mut request = asked("Tier::label");
        request.limit = limit;
        let mut paged = Vec::new();
        for _ in 0..=whole.len() {
            let page = found(&repo, &request)?;
            paged.extend(listed(&page));
            request.cursor = page.next_cursor;
            request.cursor_lines = page.next_lines;
            if page.next_cursor.is_none() {
                break;
            }
        }
        assert_eq!(paged, whole, "{limit} lines a page");
    }
    Ok(())
}

/// A callback's first parameter is one of the values its method goes through.
#[test]
fn a_callback_is_given_what_the_collection_holds() -> TestResult {
    let repo = TestRepo::build(
        "callback-parameters",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                concat!(
                    "pub struct Row;\n",
                    "pub struct Other;\n",
                    "impl Row { pub const ALL: [Row; 1] = [Row]; pub fn show(&self) {} }\n",
                    "impl Other { pub fn show(&self) {} }\n",
                    "pub fn typed(rows: &[Row]) {\n",
                    "    rows.iter().for_each(|row| row.show());\n",
                    "    Row::ALL.into_iter().find(|row| row.show());\n",
                    "    rows.iter().map(make).for_each(|made| made.show());\n",
                    "    run(|row| row.show());\n",
                    "}\n",
                ),
            ),
            (
                "web/rows.ts",
                concat!(
                    "export class Line { draw() {} }\n",
                    "export class Area { draw() {} }\n",
                    "export function all(lines: Line[]) {\n",
                    "  lines.map(line => line.draw());\n",
                    "  lines.forEach((line, at) => line.draw());\n",
                    "  run(line => line.draw());\n",
                    "}\n",
                ),
            ),
        ],
    )?;
    let settled = |target: &str| -> Outcome<Vec<String>> {
        let mut lines = listed(&found(&repo, &asked(target))?);
        lines.retain(|line| !line.starts_with('?'));
        Ok(lines)
    };
    assert_eq!(settled("Row::show")?, ["src/lib.rs:6", "src/lib.rs:7"]);
    assert_eq!(settled("Line.draw")?, ["web/rows.ts:4", "web/rows.ts:5"]);
    Ok(())
}

/// More files than are read one by one, in a crate no manifest names.
#[test]
fn every_file_that_calls_is_found_without_a_crate_root() -> TestResult {
    let call = "pub fn run() {\n    crate::zz::shared_goal();\n}\n";
    let paths: Vec<String> = (0..150).map(|at| format!("src/m{at:03}.rs")).collect();
    let mut files: Vec<(&str, &str)> = paths.iter().map(|path| (path.as_str(), call)).collect();
    files.push(("src/zz.rs", "pub fn shared_goal() {}\n"));
    let repo = TestRepo::build("no-crate-root", &files)?;
    let uses = found(
        &repo,
        &RefsRequest {
            limit: 200,
            ..asked("shared_goal")
        },
    )?;
    assert_eq!(listed(&uses).len(), 150, "{uses:?}");
    Ok(())
}

type Case = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static [&'static str],
);

/// Each language has its own way to name a function without calling it.
const VALUES: &[Case] = &[
    (
        "python-class-body",
        "Store.read",
        &[(
            "p/store.py",
            "class Store:\n    def read(self):\n        return 1\n    size = property(read)\n\ndef read():\n    pass\n\nhook = read\n",
        )],
        &["p/store.py:4"],
    ),
    (
        "script-values",
        "src/open.ts::open",
        &[
            ("src/open.ts", "export function open() {}\n"),
            (
                "src/use.ts",
                "const { open } = await import('./open');\nopen();\nimport('./open').then((m) => m.open());\n",
            ),
            (
                "src/lib.ts",
                "import { open } from 'fs';\nimport { open as shut } from './gone';\nopen();\nshut();\n",
            ),
            ("src/lost.ts", "import { open } from './gone';\nopen();\n"),
        ],
        &[
            "src/use.ts:3",
            "?src/use.ts:2",
            "?src/lib.ts:2",
            "?src/lib.ts:4",
            "?src/lost.ts:1",
            "?src/lost.ts:2",
        ],
    ),
    (
        "script-objects",
        "src/api.ts::shut",
        &[
            ("src/api.ts", "export const api = {\n  shut: () => 1,\n};\n"),
            ("src/use.ts", "await window.api.shut();\n"),
        ],
        &["?src/use.ts:1"],
    ),
    (
        "vue-templates",
        "src/orders.ts::saveOrder",
        &[
            (
                "src/orders.ts",
                "export function saveOrder() { return 1; }\n",
            ),
            (
                "src/Order.vue",
                "<template>\n  <button :title=\"label\" @click=\"saveOrder\">a</button>\n  <button @click.prevent=\"saveOrder\" class=\"b\">b</button>\n  <form v-on:submit=\"saveOrder\"><i>c</i></form>\n  <Child :on-save=\"saveOrder\" :done=\"label\" />\n</template>\n<script setup lang=\"ts\">\nimport { saveOrder } from './orders';\nconst label = 'x';\n</script>\n",
            ),
        ],
        &[
            "src/Order.vue:2",
            "src/Order.vue:3",
            "src/Order.vue:4",
            "src/Order.vue:5",
            "src/Order.vue:8",
        ],
    ),
    (
        "vue-own-handlers",
        "saveOrder",
        &[(
            "src/Order.vue",
            "<template>\n  <button :title=\"label\" @click=\"saveOrder\">a</button>\n</template>\n<script setup>\nfunction saveOrder() { return 1 }\nconst label = 'x'\n</script>\n",
        )],
        &["src/Order.vue:2"],
    ),
    (
        "vue-component-methods",
        "saveOrder",
        &[(
            "src/Order.vue",
            "<template>\n  <button @click=\"saveOrder\">a</button>\n</template>\n<script>\nexport default {\n  methods: {\n    saveOrder() { return 1 },\n  },\n}\n</script>\n",
        )],
        &["?src/Order.vue:2"],
    ),
    (
        "svelte-templates",
        "saveCart",
        &[(
            "src/Cart.svelte",
            "<script>\n  function saveCart() { return 1 }\n</script>\n<button on:click={saveCart}>a</button>\n<button class=\"b\" onclick={saveCart} title=\"b\">b</button>\n<form use:action={saveCart}><i>c</i></form>\n<Child {saveCart} />\n<div use:saveCart>d</div>\n",
        )],
        &[
            "src/Cart.svelte:4",
            "src/Cart.svelte:5",
            "src/Cart.svelte:6",
            "src/Cart.svelte:7",
            "src/Cart.svelte:8",
        ],
    ),
    // Nothing says what these paths lead to, so they may lead to it.
    (
        "unread-imports",
        "src/node.ts::loadIt",
        &[
            ("src/node.ts", "export function loadIt() { return 1; }\n"),
            (
                "src/entry.ts",
                "export { loadIt } from \"#loader\";\nexport const loaded = { loadIt: 1 };\n",
            ),
        ],
        &["?src/entry.ts:1", "?src/entry.ts:2"],
    ),
    (
        "rust-unread-imports",
        "deep::walk_all",
        &[
            (
                "crates/one/Cargo.toml",
                "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/one/src/lib.rs",
                "mod store {\n    pub use elsewhere::deep::{\n        other, walk_all,\n    };\n}\n",
            ),
            ("crates/one/src/store/deep.rs", "pub fn walk_all() {}\n"),
        ],
        &["?crates/one/src/lib.rs:3"],
    ),
    // A method is not imported by its name: with no certain use these lines are
    // listed all the same, as they say it.
    (
        "rust-imported-namesake",
        "Read.absent",
        &[
            (
                "src/read.rs",
                "pub struct Read;\nimpl Read {\n    pub fn absent() -> Self { Read }\n}\n",
            ),
            (
                "src/unix.rs",
                "use crate::read::Read;\nuse super::{absent, other};\npub fn unix(one: Read) { absent(one) }\n",
            ),
        ],
        &["?src/unix.rs:2", "?src/unix.rs:3"],
    ),
    (
        "rust-held-self",
        "Store.refill",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                "pub mod other;\npub struct Store;\nimpl Store { pub fn refill(&self) {} }\npub trait Reads { fn all(&self); }\nimpl Reads for std::sync::Arc<Store> {\n    fn all(&self) {\n        self.refill();\n    }\n}\nfn pass(store: &Store) {\n    forward!(store, refill());\n}\nuse other::Made;\nfn last(made: &Made) {\n    made.refill();\n    String::refill();\n}\n",
            ),
            (
                "src/other.rs",
                "pub struct Other;\nimpl Other { pub fn refill(&self) {} }\npub struct Held;\npub fn some(other: &Other, held: &Held) {\n    other.refill();\n    \"text\".refill();\n    held.refill();\n}\nmade! { pub struct Made; }\n",
            ),
        ],
        &[
            "src/lib.rs:7",
            "?src/lib.rs:11",
            "?src/lib.rs:15",
            "?src/other.rs:7",
        ],
    ),
    (
        "rust-macro-methods",
        "src/lib.rs::shown",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                "macro_rules! row {\n    ($name:ident) => {\n        pub struct $name;\n        impl $name {\n            pub fn shown(&self) {}\n        }\n    };\n}\nrow!(Line);\nfn run(line: &Line) {\n    line.shown();\n}\n",
            ),
        ],
        &["?src/lib.rs:11"],
    ),
    (
        "kotlin-values",
        "twice",
        &[
            ("k/A.kt", "fun twice(n: Int): Int = n * 2\n"),
            (
                "k/B.kt",
                "val hook = listOf(1).map(::twice)\nfun use() {\n    run(3, ::twice)\n}\n",
            ),
        ],
        &["k/B.kt:1", "k/B.kt:3"],
    ),
    (
        "kotlin-methods",
        "Store.save",
        &[
            (
                "k/Store.kt",
                "class Store {\n    fun save(n: Int) { }\n    fun all() { each(this::save) }\n}\n",
            ),
            (
                "k/Use.kt",
                "fun use(store: Store) {\n    each(store::save)\n    each(Store::save)\n}\n",
            ),
        ],
        &["k/Store.kt:3", "k/Use.kt:2", "k/Use.kt:3"],
    ),
    (
        "java-methods",
        "Store.save",
        &[
            (
                "j/Store.java",
                "class Store {\n    void save(int n) { }\n    void all() { each(this::save); }\n}\n",
            ),
            (
                "j/Use.java",
                "class Use {\n    void use(Store store) {\n        each(store::save);\n        each(Store::save);\n    }\n}\n",
            ),
        ],
        &["j/Store.java:3", "j/Use.java:3", "j/Use.java:4"],
    ),
    (
        "zig-values",
        "twice",
        &[
            (
                "z/calc.zig",
                "pub fn twice(n: u32) u32 {\n    return n * 2;\n}\n",
            ),
            (
                "z/use.zig",
                "const math = @import(\"calc.zig\");\nconst four = math.twice(2);\nconst hook = math.twice;\nconst own = @import(\"calc.zig\").twice;\nfn use(any: anytype) void {\n    any.twice();\n}\n",
            ),
        ],
        &["z/use.zig:2", "z/use.zig:3", "z/use.zig:4", "?z/use.zig:6"],
    ),
    (
        "cpp-values",
        "twice",
        &[
            (
                "c/calc.hpp",
                "namespace calc { int twice(int n) { return n * 2; } }\nint plain(int n) { return n; }\n",
            ),
            (
                "c/use.cpp",
                "#include \"calc.hpp\"\nint (*hook)(int) = calc::twice;\nvoid use() {\n    each(&calc::twice);\n    each(::calc::twice);\n}\n",
            ),
        ],
        &["c/use.cpp:2", "c/use.cpp:4", "c/use.cpp:5"],
    ),
    (
        "cpp-global",
        "plain",
        &[
            ("c/calc.hpp", "int plain(int n) { return n; }\n"),
            (
                "c/use.cpp",
                "#include \"calc.hpp\"\nvoid use() {\n    each(::plain);\n    ::plain(2);\n}\n",
            ),
        ],
        &["c/use.cpp:3", "c/use.cpp:4"],
    ),
    (
        "go-values",
        "Store.Save",
        &[
            ("go.mod", "module app\n"),
            (
                "store/store.go",
                "package store\n\ntype Store struct{}\n\nfunc (s *Store) Save(n int) {}\n",
            ),
            (
                "use.go",
                "package main\n\nimport \"app/store\"\n\nfunc use(s *store.Store) {\n\teach(s.Save)\n\thook := s.Save\n}\n",
            ),
        ],
        &["?use.go:6", "?use.go:7"],
    ),
    // Modules, patterns and imports of the name of a function.
    (
        "rust-other-namesakes",
        "src/lib.rs::wire",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                "pub mod all;\npub mod net;\npub fn wire() {}\nfn sure(n: Got) {\n    {\n        n.map_err(wire);\n    }\n    if true {}\n}\n",
            ),
            ("src/net/mod.rs", "pub mod wire;\n"),
            ("src/net/wire.rs", "pub fn send() {}\n"),
            (
                "src/all.rs",
                "use crate::net::wire;\nuse crate::net::{self, wire as other};\nuse wire::Far;\npub fn all(n: u8) {\n    crate::net::wire::send();\n    let _ = n.map(|mut wire| 1);\n    match n {\n        wire => 1,\n    };\n    crate::wire::<u8>();\n    crate::wire();\n    wire!(n);\n    if let (Some(wire), None) = n {}\n    for (at, wire) in n {}\n}\nfn pair((at, wire): (u8, u8)) {}\n",
            ),
        ],
        &["src/lib.rs:6", "src/all.rs:10", "src/all.rs:11"],
    ),
    // One that never leaves its file is used in no other.
    (
        "script-kept-in-file",
        "href",
        &[
            (
                "src/page.ts",
                "import { props } from './props';\nexport function page() {\n  const href = () => props.at;\n  return href();\n}\n",
            ),
            (
                "src/other.ts",
                "export const one = (link) => link.href();\n",
            ),
        ],
        &["src/page.ts:4"],
    ),
    (
        "script-handed-out-of-file",
        "href",
        &[
            (
                "src/page.ts",
                "import { props } from './props';\nexport function page() {\n  const href = () => props.at;\n  return { href };\n}\n",
            ),
            (
                "src/other.ts",
                "export const one = (link) => link.href();\n",
            ),
        ],
        &["src/page.ts:4"],
    ),
    // Asked for another type, it is one no longer sure to be a `Store`.
    (
        "script-asked-types",
        "Store.fetch",
        &[(
            "src/use.ts",
            "class Cache { fetch() {} }\nclass Store { fetch() {} }\nexport function one(x: Store) {\n  x.fetch()\n}\nexport function two(x: Store) {\n  if (x instanceof Cache) x.fetch()\n}\n",
        )],
        &["src/use.ts:4", "?src/use.ts:7"],
    ),
    (
        "csharp-values",
        "Calc.Twice",
        &[
            (
                "cs/Calc.cs",
                "class Calc {\n    public static int Twice(int n) { return n * 2; }\n}\n",
            ),
            (
                "cs/Use.cs",
                "class Use {\n    void All() {\n        Each(Calc.Twice);\n        Calc.Twice(2);\n    }\n}\n",
            ),
        ],
        &["cs/Use.cs:3", "cs/Use.cs:4"],
    ),
];

/// Uses that are certain lead; the rest follow, the nearest folder first.
#[test]
fn uses_keep_one_order_over_every_page() -> TestResult {
    let far: Vec<(String, &str)> = (0..30)
        .map(|n| (format!("a/noise{n:02}.js"), "dispatch();\n"))
        .collect();
    let mut files: Vec<(&str, &str)> = far.iter().map(|(path, text)| (&**path, *text)).collect();
    files.extend([
        ("lib/core.js", "export function dispatch() {}\n"),
        ("lib/sibling.js", "dispatch();\n"),
        (
            "z/importer.js",
            "import { dispatch } from '../lib/core.js';\ndispatch();\n",
        ),
    ]);
    let repo = TestRepo::build("ordered-uses", &files)?;
    let mut wanted: Vec<String> = ["z/importer.js:1", "z/importer.js:2", "?lib/sibling.js:1"]
        .map(str::to_owned)
        .to_vec();
    wanted.extend(far.iter().map(|(path, _)| format!("?{path}:1")));
    let mut request = asked("dispatch");
    request.limit = 7;
    let mut paged = Vec::new();
    for _ in 0..wanted.len() {
        let page = found(&repo, &request)?;
        assert!(listed(&page).len() <= 7, "{page:?}");
        assert_eq!(page.imported_candidates, 1, "{page:?}");
        paged.extend(listed(&page));
        request.cursor = page.next_cursor;
        request.cursor_lines = page.next_lines;
        if page.next_cursor.is_none() {
            break;
        }
    }
    assert_eq!(paged, wanted);
    Ok(())
}

#[test]
fn the_likeliest_files_are_read_first_when_time_is_short() -> TestResult {
    let far =
        "pub fn show(id: &Unknown) {\n    id.as_str();\n    id.other().as_str();\n}\n".repeat(8);
    let far: Vec<(String, &str)> = (0..400)
        .map(|n| (format!("crates/api/src/far{n}.rs"), far.as_str()))
        .collect();
    let mut files: Vec<(&str, &str)> = far.iter().map(|(path, text)| (&**path, *text)).collect();
    files.extend([
        (
            "crates/tools/src/value.rs",
            "pub struct Tool(String);\nimpl Tool {\n    pub fn as_str(&self) -> &str { &self.0 }\n}\n",
        ),
        (
            "crates/tools/src/pin.rs",
            "use crate::value::Tool;\npub fn pin(tool: &Tool) {\n    tool.as_str();\n}\n",
        ),
    ]);
    let repo = TestRepo::build("short-of-time", &files)?;
    let near = |found: &Refs| {
        let group = found.groups.first();
        group.is_some_and(|group| group.path == "crates/tools/src/pin.rs")
    };
    let mut cut = 0;
    for wait in [1, 2, 5, 10, 20, 50, 100, 30_000] {
        let request = RefsRequest {
            deadline: Duration::from_millis(wait),
            ..asked("Tool.as_str")
        };
        let found = found(&repo, &request)?;
        let certain = found.imported_candidates > 0;
        // A word search cut short lists what it read, and says it was cut.
        let whole = certain || !found.deadline_reached;
        assert!(!whole || near(&found), "{wait} ms: {found:?}");
        assert!(certain || found.type_read.is_none(), "{wait} ms: {found:?}");
        assert!(certain || found.deadline_reached, "{wait} ms: {found:?}");
        cut += usize::from(found.deadline_reached);
    }
    assert!(cut > 0, "no wait was short enough to tell anything");
    Ok(())
}

#[test]
fn a_function_handed_on_as_a_value_is_used_in_every_language() -> TestResult {
    for (label, target, files, wanted) in VALUES {
        let repo = TestRepo::build(label, files)?;
        assert_eq!(&listed(&found(&repo, &asked(target))?), wanted, "{label}");
    }
    Ok(())
}
