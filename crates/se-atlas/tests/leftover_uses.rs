//! What a renamed or removed name leaves behind: every line that still means
//! it, told apart from lines that only spell the same word.
mod support;

use se_atlas::{
    index::extract::SymbolKind,
    query::{
        leftovers::{Leftovers, OldImports, Place, leftovers},
        names::{Change, NameDelta},
    },
};
use std::time::{Duration, Instant};
use support::{TestRepo, TestResult};

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

fn removed(path: &str, name: &str, kind: SymbolKind, container: Option<&str>) -> NameDelta {
    NameDelta {
        path: path.into(),
        name: name.into(),
        kind,
        container: container.map(str::to_owned),
        private: false,
        alias: None,
        change: Change::Removed,
    }
}

fn moved(path: &str, name: &str, to: &str) -> NameDelta {
    let change = Change::Moved {
        path: to.into(),
        line: 1,
    };
    NameDelta {
        change,
        ..removed(path, name, SymbolKind::Function, None)
    }
}

fn left(
    repo: &TestRepo,
    delta: &NameDelta,
    deadline: Instant,
) -> Result<Leftovers, Box<dyn std::error::Error>> {
    let reader = repo.reader()?;
    let old = &mut OldImports::default();
    Ok(leftovers(&reader, &repo.root, delta, old, deadline)?)
}

fn places(found: &Leftovers) -> Vec<(&str, u32, Place)> {
    let uses = found.uses.iter();
    uses.map(|one| (one.path.as_str(), one.line, one.place))
        .collect()
}

#[test]
fn a_lost_function_is_found_in_code_then_in_text_and_never_in_a_namesake() -> TestResult {
    let repo = TestRepo::build(
        "leftovers-function",
        &[
            ("Cargo.toml", "[package]\nname = \"example\"\n"),
            (
                "src/lib.rs",
                "pub mod guard;\npub mod other;\npub mod user;\n",
            ),
            (
                "src/guard.rs",
                "pub fn host_matches() -> bool {\n    true\n}\n",
            ),
            (
                "src/user.rs",
                concat!(
                    "use crate::guard::exact_host;\n",
                    "\n",
                    "pub fn admit() -> bool {\n",
                    "    // exact_host decides\n",
                    "    let said = \"exact_host failed\";\n",
                    "    exact_host() && !said.is_empty()\n",
                    "}\n",
                ),
            ),
            (
                "src/other.rs",
                concat!(
                    "struct Seat;\n",
                    "impl Seat {\n",
                    "    fn exact_host(&self) -> bool { true }\n",
                    "    fn sits(&self) -> bool { self.exact_host() }\n",
                    "}\n",
                ),
            ),
            ("docs/guide.md", "Call `exact_host` first.\n"),
            ("ci.yml", "run: check exact_host\n"),
        ],
    )?;
    let delta = removed("src/guard.rs", "exact_host", SymbolKind::Function, None);
    let found = left(&repo, &delta, soon())?;
    assert_eq!(
        places(&found),
        [
            ("src/user.rs", 1, Place::Code),
            ("src/user.rs", 6, Place::Code),
            ("src/user.rs", 4, Place::Comment),
            ("src/user.rs", 5, Place::String),
            ("docs/guide.md", 1, Place::Docs),
            ("ci.yml", 1, Place::Config),
        ],
        "{found:?}"
    );
    assert_eq!((found.code.lines, found.code.files), (2, 1));
    assert_eq!((found.text.lines, found.text.files), (4, 3));
    // The method of the same name is counted, not listed.
    assert_eq!((found.others.lines, found.others.files), (2, 1));
    assert!(found.complete, "{found:?}");
    let call = found.uses.iter().find(|one| one.line == 6);
    let within = call.and_then(|one| one.enclosing.as_deref());
    assert_eq!(within, Some("admit"));
    Ok(())
}

#[test]
fn a_lost_enum_value_is_known_by_the_type_before_it() -> TestResult {
    let repo = TestRepo::build(
        "leftovers-variant",
        &[(
            "src/lib.rs",
            concat!(
                "pub enum Reason { TimeLimit, HistoryGap }\n",
                "pub enum Other { RetentionGap }\n",
                "pub fn say(reason: Reason) -> bool {\n",
                "    matches!(reason, Reason::RetentionGap)\n",
                "}\n",
                "pub fn else_where() -> Other {\n",
                "    Other::RetentionGap\n",
                "}\n",
            ),
        )],
    )?;
    let variant = removed(
        "src/lib.rs",
        "RetentionGap",
        SymbolKind::Variant,
        Some("Reason"),
    );
    let found = left(&repo, &variant, soon())?;
    assert_eq!(
        places(&found),
        [("src/lib.rs", 4, Place::Code)],
        "{found:?}"
    );
    assert_eq!(found.others.lines, 2, "{found:?}");
    Ok(())
}

#[test]
fn an_attribute_or_another_declaration_is_not_the_lost_function() -> TestResult {
    let repo = TestRepo::build(
        "leftovers-python",
        &[
            ("colors.py", "def supports_color():\n    return True\n"),
            (
                "console.py",
                concat!(
                    "import colors\n",
                    "\n",
                    "class Console:\n",
                    "    def __init__(self):\n",
                    "        self.can_colorize = colors.can_colorize()\n",
                    "\n",
                    "    def show(self):\n",
                    "        return self.can_colorize\n",
                    "\n",
                    "    def nested(self):\n",
                    "        def can_colorize():\n",
                    "            return False\n",
                ),
            ),
        ],
    )?;
    let lost = removed("colors.py", "can_colorize", SymbolKind::Function, None);
    let found = left(&repo, &lost, soon())?;
    let lines: Vec<u32> = found.uses.iter().map(|one| one.line).collect();
    assert_eq!(lines, [5], "{found:?}");
    assert_eq!(found.others.lines, 2, "{found:?}");
    Ok(())
}

#[test]
fn a_private_function_is_sought_only_in_its_own_module() -> TestResult {
    let call = "pub fn go() -> bool { ready() }\n";
    let repo = TestRepo::build(
        "leftovers-private",
        &[
            ("src/gate.rs", call),
            (
                "src/gate/inner.rs",
                "use super::*;\nfn check() { ready(); }\n",
            ),
            ("src/other.rs", call),
        ],
    )?;
    let lost = NameDelta {
        private: true,
        ..removed("src/gate.rs", "ready", SymbolKind::Function, None)
    };
    let found = left(&repo, &lost, soon())?;
    let lines = [
        ("src/gate.rs", 1, Place::Code),
        ("src/gate/inner.rs", 2, Place::Code),
    ];
    assert_eq!(places(&found), lines, "{found:?}");
    assert_eq!(found.others.lines, 1, "{found:?}");
    Ok(())
}

#[test]
fn a_search_cut_by_its_deadline_or_an_unreadable_file_is_incomplete() -> TestResult {
    let repo = TestRepo::build(
        "leftovers-incomplete",
        &[("a.py", "x = 1\n"), ("b.py", "from a import lost_name\n")],
    )?;
    let lost = removed("a.py", "lost_name", SymbolKind::Const, None);
    let late = left(&repo, &lost, Instant::now())?;
    assert!(late.uses.is_empty() && !late.complete, "{late:?}");
    // `[Lost]` in C#, and a template may say `<lost-name/>`.
    let attribute = removed("Lost.cs", "LostAttribute", SymbolKind::Class, None);
    assert!(!left(&repo, &attribute, soon())?.complete);
    let component = removed("LostName.vue", "LostName", SymbolKind::Class, None);
    assert!(!left(&repo, &component, soon())?.complete);
    let plain = removed("LostName.vue", "lostName", SymbolKind::Function, None);
    assert!(left(&repo, &plain, soon())?.complete);
    Ok(())
}

/// Kotlin, Dart and shells write the value of `title` in a text as `$title`.
#[test]
fn a_lost_name_in_a_text_is_never_said_to_be_gone() -> TestResult {
    let files = [
        ("a.kt", "val other = 1\n"),
        (
            "b.kt",
            "fun header() = \"Now$title!\"\nfun no() = \"$titles\"\n",
        ),
    ];
    let repo = TestRepo::build("leftovers-dollar", &files)?;
    let lost = removed("a.kt", "title", SymbolKind::Const, None);
    let found = left(&repo, &lost, soon())?;
    let near: Vec<u32> = found.near.iter().map(|one| one.line).collect();
    assert!(found.uses.is_empty(), "{found:?}");
    assert_eq!((found.others.lines, near), (1, vec![1]));
    Ok(())
}

#[test]
fn a_leftover_is_found_whatever_the_encoding_or_when_the_word_list_was_cut() -> TestResult {
    let wide = |text: &str| -> Vec<u8> {
        let units = text.encode_utf16().flat_map(u16::to_le_bytes);
        b"\xff\xfe".iter().copied().chain(units).collect()
    };
    let script = wide("one\nrun exact_host now\n");
    let repo = TestRepo::build_bytes(
        "leftovers-encoding",
        &[
            ("src/guard.rs", b"pub fn host_matches() {}\n"),
            ("setup.ps1", &script),
            ("notes.txt", b"nothing yet\n"),
        ],
    )?;
    let lost = removed("src/guard.rs", "exact_host", SymbolKind::Function, None);
    let found = left(&repo, &lost, soon())?;
    let paths = |found: &Leftovers| -> Vec<(String, u32)> {
        let uses = found.uses.iter();
        uses.map(|one| (one.path.clone(), one.line)).collect()
    };
    assert_eq!(paths(&found), [("setup.ps1".to_owned(), 2)]);
    assert!(found.complete);

    // The index no longer vouches for this file's words, so it is read.
    repo.repo.write("notes.txt", "ask exact_host\n")?;
    repo.store.connection().execute(
        "UPDATE files SET flags = flags | ?1 WHERE path = 'notes.txt'",
        [i64::from(se_atlas::index::extract::flags::TRUNCATED)],
    )?;
    let found = left(&repo, &lost, soon())?;
    let mut paths = paths(&found);
    paths.sort();
    assert_eq!(
        paths,
        [("notes.txt".to_owned(), 1), ("setup.ps1".to_owned(), 2)]
    );
    Ok(())
}

#[test]
fn a_data_file_keeps_two_lines_around_the_name_and_counts_the_rest() -> TestResult {
    let row = |n: usize| {
        let before = "x".repeat(300);
        format!(
            "  {{\"note\": \"{before}\", \"function\": \"guard::exact_host\", \"line\": {n}}},\n"
        )
    };
    let inventory = format!("[\n{}  {{}}\n]\n", (0..5).map(row).collect::<String>());
    let calls = "    guard::exact_host();\n".repeat(5);
    let user = format!("use crate::guard;\npub fn go() {{\n{calls}}}\n");
    let repo = TestRepo::build(
        "leftovers-data",
        &[
            ("src/lib.rs", "pub mod guard;\npub mod user;\n"),
            ("src/guard.rs", "pub fn host_matches() {}\n"),
            ("src/user.rs", &user),
            ("inventory.json", &inventory),
            ("table.csv", "exact_host,1\nexact_host,2\nexact_host,3\n"),
            (
                "guard.ini",
                "[guard]\na = exact_host\nb = exact_host\nc = exact_host\n",
            ),
            // Styles call nothing either, but every line was written by hand.
            (
                "look.scss",
                ".a { @include exact_host; }\n.b { @include exact_host; }\n.c { @include exact_host; }\n",
            ),
        ],
    )?;
    let lost = removed("src/guard.rs", "exact_host", SymbolKind::Function, None);
    let found = left(&repo, &lost, soon())?;
    let of = |path: &str| -> Vec<(u32, u32)> {
        let uses = found.uses.iter().filter(|one| one.path == path);
        uses.map(|one| (one.line, one.more_in_file)).collect()
    };
    // Every line of code is work; one line of data shows what the rest say.
    assert_eq!(
        of("src/user.rs"),
        (3..8).map(|n| (n, 0)).collect::<Vec<_>>()
    );
    assert_eq!(of("inventory.json"), [(2, 0), (3, 3)]);
    assert_eq!(of("table.csv"), [(1, 0), (2, 1)]);
    assert_eq!(of("guard.ini"), [(2, 0), (3, 1)]);
    assert_eq!(of("look.scss"), [(1, 0), (2, 0), (3, 0)]);
    assert_eq!((found.code.lines, found.code.files), (5, 1));
    assert_eq!((found.text.lines, found.text.files), (14, 4));
    let long = found.uses.iter().find(|one| one.path == "inventory.json");
    let text = &long.ok_or("no data line")?.text;
    assert!(
        text.len() <= 240 && text.contains("\"guard::exact_host\", \"line\": 0"),
        "{text}"
    );
    Ok(())
}

#[test]
fn a_stale_use_is_told_from_a_rivals_line_by_line() -> TestResult {
    // `renamed`: the re-export already says the new name, or still the old.
    for renamed in [true, false] {
        let export = if renamed {
            "remove_session"
        } else {
            "delete_session"
        };
        let lib = format!(
            "//! See [`delete_session`].\nmod cleanup;\nmod context;\nmod life;\nmod port;\nmod screen;\npub use life::{export};\npub fn close() {{\n    crate::delete_session();\n}}\n"
        );
        let repo = TestRepo::build(
            "leftovers-re-export",
            &[
                ("Cargo.toml", "[package]\nname = \"example\"\n"),
                ("src/lib.rs", &lib),
                ("src/life.rs", "pub fn remove_session() -> bool { true }\n"),
                (
                    "src/cleanup.rs",
                    "pub fn sweep() -> bool {\n    crate::delete_session()\n}\n",
                ),
                // Another function of the name, in a file that calls the lost
                // one too.
                (
                    "src/context.rs",
                    "pub fn delete_session() {\n    crate::delete_session();\n}\npub fn all() {\n    delete_session();\n}\n",
                ),
                (
                    "src/screen.rs",
                    "use crate::{context::delete_session, life};\npub fn go() {\n    delete_session();\n    life::delete_session();\n    crate::sweep();\n}\n",
                ),
                (
                    "src/port.rs",
                    "pub fn run(port: &Port) {\n    crate::context::delete_session();\n    port.delete_session();\n    Port::delete_session(port);\n}\n",
                ),
            ],
        )?;
        let lost = removed("src/life.rs", "delete_session", SymbolKind::Function, None);
        let found = left(&repo, &lost, soon())?;
        // The files that import the old one come first. A file that only says
        // the name, or calls it, gives it to no one.
        let mut expected = Vec::new();
        if !renamed {
            expected.push(("src/lib.rs", 7, Place::Code));
        }
        expected.push(("src/lib.rs", 9, Place::Code));
        expected.push(("src/screen.rs", 4, Place::Code));
        expected.push(("src/cleanup.rs", 2, Place::Code));
        expected.push(("src/context.rs", 2, Place::Code));
        expected.push(("src/lib.rs", 1, Place::Comment));
        assert_eq!(places(&found), expected, "{renamed}: {found:?}");
        assert_eq!(
            (found.others.lines, found.others.files),
            (7, 3),
            "{found:?}"
        );
    }
    Ok(())
}

#[test]
fn an_index_file_that_says_the_new_name_leaves_its_old_importers_stale() -> TestResult {
    let repo = TestRepo::build(
        "leftovers-index-ts",
        &[
            ("app/package.json", "{\"name\": \"@example/app\"}\n"),
            (
                "app/view/index.ts",
                "export { FreshView } from \"./view\"\n",
            ),
            (
                "app/view/view.tsx",
                "export function FreshView() { return null }\n",
            ),
            ("web/package.json", "{\"name\": \"@example/web\"}\n"),
            (
                "web/page.tsx",
                "export function NewView() { return null }\n",
            ),
            (
                "app/one.tsx",
                "import { NewView } from \"./view\"\nexport const One = () => <NewView />\n",
            ),
            (
                "web/two.tsx",
                "import { NewView } from \"./page\"\nexport const Two = () => <NewView />\n",
            ),
            // Known by its package alone, then one that is not here.
            (
                "web/three.tsx",
                "import { NewView } from \"@example/app/view\"\nexport const Three = () => <NewView />\n",
            ),
            (
                "web/four.tsx",
                "import { NewView } from \"elsewhere\"\nexport const Four = () => <NewView />\n",
            ),
        ],
    )?;
    let lost = removed("app/view/view.tsx", "NewView", SymbolKind::Function, None);
    let found = left(&repo, &lost, soon())?;
    let expected = ["app/one.tsx", "web/three.tsx"]
        .map(|path| [(path, 1, Place::Code), (path, 2, Place::Code)])
        .concat();
    assert_eq!(places(&found), expected, "{found:?}");
    assert_eq!(
        (found.others.lines, found.others.files),
        (5, 3),
        "{found:?}"
    );
    Ok(())
}

/// The repository after each file moved: the old ones are gone.
#[test]
fn a_moved_name_is_stale_wherever_its_old_file_is_still_imported() -> TestResult {
    let repo = TestRepo::build(
        "leftovers-moved",
        &[
            ("Cargo.toml", "[package]\nname = \"example\"\n"),
            (
                "src/lib.rs",
                "pub mod geometry;\npub mod user;\npub mod good;\n",
            ),
            ("src/geometry.rs", "pub fn area_of(x: u8) -> u8 { x }\n"),
            (
                "src/user.rs",
                "use crate::shapes::{\n    area_of,\n};\npub fn go() -> u8 { area_of(1) }\n",
            ),
            (
                "src/good.rs",
                "use crate::geometry::{\n    area_of,\n};\npub fn go() -> u8 { area_of(1) }\n",
            ),
            (
                "ts/formatting.ts",
                "export function formatDate(n: number) { return n }\n",
            ),
            (
                "ts/multi.ts",
                "import {\n  formatDate,\n} from \"./format\"\nexport const a = formatDate(2)\n",
            ),
            (
                "ts/space.ts",
                "import * as fmt from \"./format\"\nexport const b = fmt.formatDate(1)\n",
            ),
            (
                "ts/good.ts",
                "import {\n  formatDate,\n} from \"./formatting\"\nexport const a = formatDate(2)\n",
            ),
            ("py/readers.py", "def parse_row(x):\n    return x\n"),
            (
                "py/use.py",
                "from parsing import (\n    parse_row,\n)\nprint(parse_row(1))\n",
            ),
            (
                "py/good.py",
                "from readers import (\n    parse_row,\n)\nparse_row(1)\n",
            ),
        ],
    )?;
    for (old, name, new, expected) in [
        (
            "src/shapes.rs",
            "area_of",
            "src/geometry.rs",
            vec![("src/user.rs", 2)],
        ),
        (
            "ts/format.ts",
            "formatDate",
            "ts/formatting.ts",
            vec![("ts/multi.ts", 2), ("ts/space.ts", 2)],
        ),
        (
            "py/parsing.py",
            "parse_row",
            "py/readers.py",
            vec![("py/use.py", 2)],
        ),
    ] {
        let found = left(&repo, &moved(old, name, new), soon())?;
        let uses = found.uses.iter().map(|one| (one.path.as_str(), one.line));
        assert_eq!(uses.collect::<Vec<_>>(), expected, "{name}: {found:?}");
        // The call below a stale import, and both lines of the file that
        // follows: their imports settle them, so they are only counted.
        assert_eq!(found.others.lines, 3, "{name}: {found:?}");
        assert!(found.near.is_empty(), "{name}: {found:?}");
        assert!(found.importers.is_empty(), "{name}: {found:?}");
    }
    Ok(())
}

/// What takes a file whole or its default export under another name never
/// says the lost name, and is broken all the same.
#[test]
fn an_import_that_does_not_say_the_name_still_keeps_a_gone_file_in_use() -> TestResult {
    let mut repo = TestRepo::build(
        "leftovers-importers",
        &[
            ("ui/Card.tsx", "const Card = () => 1\nexport default Card\n"),
            (
                "ui/new/Card.tsx",
                "const Card = () => 1\nexport default Card\n",
            ),
            (
                "ui/page.tsx",
                "import MyCard from \"./Card\"\nexport const C = () => <MyCard/>\n",
            ),
            ("ui/index.ts", "export * from \"./Card\"\n"),
            ("ui/names.ts", "import { other } from \"./Card\"\nother()\n"),
            (
                "ui/right.tsx",
                "import MyCard from \"./new/Card\"\nexport const C = () => <MyCard/>\n",
            ),
        ],
    )?;
    // The links are worked out again, and `names.ts` still names one thing.
    repo.remove_and_index("ui/Card.tsx")?;
    repo.store.relink(&repo.resolver)?;
    let card = moved("ui/Card.tsx", "Card", "ui/new/Card.tsx");
    let found = left(&repo, &card, soon())?;
    assert_eq!(found.importers, ["ui/index.ts", "ui/page.tsx"], "{found:?}");
    let code = found.uses.iter().filter(|one| one.place == Place::Code);
    assert_eq!(code.count(), 0, "{found:?}");
    let lost = removed("ui/Card.tsx", "default", SymbolKind::Function, None);
    let found = left(&repo, &lost, soon())?;
    assert_eq!(found.importers, ["ui/index.ts", "ui/page.tsx"], "{found:?}");
    Ok(())
}

#[test]
fn a_name_that_its_barrel_or_package_still_gives_is_not_called_stale() -> TestResult {
    let barrel = "import { formatDate } from \"./all\"\nexport const a = formatDate(2)\n";
    let repo = TestRepo::build(
        "leftovers-passed-on",
        &[
            ("ts/format.ts", "export const x = 1\n"),
            (
                "ts/dates.ts",
                "export function formatDate(n: number) { return n }\n",
            ),
            (
                "ts/all.ts",
                "export * from \"./format\"\nexport * from \"./dates\"\n",
            ),
            ("ts/barrel.ts", barrel),
            ("go.mod", "module example.invalid/app\n"),
            (
                "util/b.go",
                "package util\n\nfunc Trim() int { return 1 }\n",
            ),
            ("text/c.go", "package text\n\nfunc Cut() int { return 1 }\n"),
            (
                "app/main.go",
                "package app\n\nimport \"example.invalid/app/util\"\n\nvar n = util.Trim() + util.Cut()\n",
            ),
        ],
    )?;
    for (old, name, new, lines) in [
        ("ts/format.ts", "formatDate", "ts/dates.ts", 2),
        ("util/a.go", "Trim", "util/b.go", 1),
    ] {
        let found = left(&repo, &moved(old, name, new), soon())?;
        assert!(found.uses.is_empty(), "{name}: {found:?}");
        assert_eq!(found.others.lines, lines, "{name}: {found:?}");
        assert!(found.importers.is_empty(), "{name}: {found:?}");
    }
    // Go names no function in an import, so this one can only be counted.
    let found = left(&repo, &moved("util/a.go", "Cut", "text/c.go"), soon())?;
    assert_eq!(
        (found.others.lines, found.others.files),
        (1, 1),
        "{found:?}"
    );
    Ok(())
}

/// Generated data can say a field's name all along one line; reading it takes
/// time that follows its length.
#[test]
fn a_huge_line_of_data_does_not_keep_a_moved_field_from_an_answer() -> TestResult {
    let huge = format!("[{}0]\n", "{\"limit\":1},".repeat(90_000));
    let repo = TestRepo::build(
        "leftovers-huge-line",
        &[
            ("src/lib.rs", "mod bounds;\n"),
            (
                "src/bounds.rs",
                "pub struct Bounds {\n    pub limit: u8,\n}\n",
            ),
            ("data/models.json", huge.as_str()),
        ],
    )?;
    let field = NameDelta {
        kind: SymbolKind::Field,
        container: Some("Bounds".into()),
        ..moved("src/decode.rs", "limit", "src/bounds.rs")
    };
    let start = Instant::now();
    let found = left(&repo, &field, start + Duration::from_secs(60))?;
    assert_eq!(places(&found), []);
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    Ok(())
}

fn field(path: &str, name: &str, container: &str) -> NameDelta {
    removed(path, name, SymbolKind::Field, Some(container))
}

/// A class says its fields bare, or by `this`; whatever a line is taken for,
/// it is told of.
#[test]
fn a_lost_field_its_own_class_still_says_is_never_without_a_line() -> TestResult {
    let files = [
        (
            "c/a.h",
            "class A {\n public:\n  int a();\n private:\n  int count2 = 0;\n};\n",
        ),
        (
            "c/a.cpp",
            "#include \"a.h\"\nint A::a() { count_++; return count_; }\n",
        ),
        (
            "s/A.cs",
            "class A {\n  int _orders2 = 1;\n  int B() => _orders + 1;\n}\n",
        ),
        (
            "j/A.java",
            "class A {\n  int hits2 = 1;\n  int a() { return hits + 1; }\n  void b() { this.hits = 2; }\n}\n",
        ),
        (
            "k/A.kt",
            "class A(private val seen2: Int) {\n    fun a() = seen + 1\n}\n",
        ),
        (
            "w/A.swift",
            "class A {\n    private var total2 = 0\n    func a() -> Int { total + 1 }\n}\n",
        ),
    ];
    let repo = TestRepo::build("leftovers-fields", &files)?;
    for (path, name, said) in [
        ("c/a.h", "count_", vec![("c/a.cpp", 2)]),
        ("s/A.cs", "_orders", vec![("s/A.cs", 3)]),
        ("j/A.java", "hits", vec![("j/A.java", 3), ("j/A.java", 4)]),
        ("k/A.kt", "seen", vec![("k/A.kt", 2)]),
        ("w/A.swift", "total", vec![("w/A.swift", 3)]),
    ] {
        let found = left(&repo, &field(path, name, "A"), soon())?;
        let lines = found.uses.iter().chain(&found.near);
        let mut lines: Vec<_> = lines.map(|one| (one.path.as_str(), one.line)).collect();
        lines.sort_unstable();
        assert_eq!(lines, said, "{found:?}");
        let counted = found.code.lines + found.text.lines + found.others.lines;
        assert_eq!(counted as usize, said.len(), "{found:?}");
    }
    Ok(())
}

/// A package can be called like a field, and every file under it says so.
#[test]
fn the_name_of_a_package_is_no_line_of_a_field() -> TestResult {
    let repo = TestRepo::build(
        "leftovers-package",
        &[
            (
                "a/notes/Model.kt",
                "package com.acme.notes\n\nimport com.acme.notes.data.Note\n\nclass Model { val all = 1 }\n",
            ),
            (
                "a/notes/Use.kt",
                "package com.acme.notes.ui\n\nfun use(m: Model) = m.notes\n",
            ),
            (
                "a/cs/Page.cs",
                "namespace Acme.notes;\nusing Acme.notes.Data;\nclass Page { }\n",
            ),
            // The same words also open a statement and a declaration.
            (
                "a/cs/Open.cs",
                "class Open {\n  void Go(Model m) {\n    using var x = m.notes.Open();\n    using (m.notes.Open()) { }\n  }\n}\n",
            ),
            ("a/swift/Show.swift", "package let shown = Model().notes\n"),
            (
                "a/notes/Top.java",
                "package com.acme.top;\nimport static com.acme.Model.notes;\nclass Top { }\n",
            ),
        ],
    )?;
    let found = left(&repo, &field("a/notes/Model.kt", "notes", "Model"), soon())?;
    let lines = found.uses.iter().chain(&found.near);
    let mut lines: Vec<_> = lines.map(|one| (one.path.as_str(), one.line)).collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            ("a/cs/Open.cs", 3),
            ("a/cs/Open.cs", 4),
            ("a/notes/Top.java", 2),
            ("a/notes/Use.kt", 3),
            ("a/swift/Show.swift", 1),
        ],
        "{found:?}"
    );
    assert_eq!(found.code.lines + found.others.lines, 5, "{found:?}");
    Ok(())
}

/// Half a project says `get`: a number and the nearest five lines, the file
/// itself first, then who imports it.
#[test]
fn a_common_name_is_counted_whole_and_shown_five_times_at_most() -> TestResult {
    let other = "export class Other { get() { return 1 } }\nexport const o = new Other().get()\n";
    let names: Vec<String> = (0..60).map(|at| format!("ts/a{at:02}.ts")).collect();
    let mut files: Vec<(&str, &str)> = names.iter().map(|path| (path.as_str(), other)).collect();
    files.push((
        "ts/store.ts",
        "export class Store { read() { return 1 } }\n// get\n",
    ));
    files.push((
        "ts/zed.ts",
        "import { Store } from \"./store\"\nconst get = 1\n",
    ));
    let repo = TestRepo::build("leftovers-common", &files)?;
    let lost = removed("ts/store.ts", "get", SymbolKind::Method, Some("Store"));
    let found = left(&repo, &lost, soon())?;
    let said = found.code.lines + found.text.lines + found.others.lines;
    assert_eq!(said, 122, "{found:?}");
    let shown = found.uses.iter().chain(&found.near);
    let shown: Vec<&str> = shown.map(|one| one.path.as_str()).collect();
    assert_eq!(shown.len(), 5, "{found:?}");
    let own = |path: &&str| ["ts/store.ts", "ts/zed.ts"].contains(path);
    assert_eq!(shown.into_iter().filter(own).count(), 2, "{found:?}");
    Ok(())
}
