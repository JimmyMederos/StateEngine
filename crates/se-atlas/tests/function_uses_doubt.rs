//! An object that may be one of two types proves nothing about either: the
//! line is told of for both, and is certain for neither.
mod support;

use se_atlas::query::{
    Answer, Target,
    refs::{RefAccuracy, Refs, refs},
};
use support::{TestRepo, TestResult, refs_request};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const PYTHON: &str =
    "class Std:\n    def go(self): pass\nclass Own:\n    def go(self): pass\nclass App(object):\n";
const SCRIPT: &str = "class Std {\n  go() {}\n}\nclass Own {\n  go() {}\n}\n";

/// Code that may run the `go` of either class.
const EITHER: &[(&str, &str)] = &[
    (
        "py",
        "    def __init__(self, h=None):\n        self.h = h or Std()\n    def run(self):\n        self.h.go()\n",
    ),
    (
        "py",
        "    def __init__(self):\n        self.h = Std()\n    def use(self, h):\n        self.h = h\n    def run(self):\n        self.h.go()\n",
    ),
    (
        "py",
        "    pass\ndef run(h=None):\n    if h is None:\n        h = Std()\n    h.go()\n",
    ),
    (
        "py",
        "    pass\ndef run(k):\n    h = Std() if k else Own()\n    h.go()\n",
    ),
    (
        "py",
        "    pass\ndef run(k):\n    try:\n        h = Std()\n    except OSError:\n        h = Own()\n    h.go()\n",
    ),
    ("py", "    pass\ndef run(h: Std | Own):\n    h.go()\n"),
    ("py", "    pass\ndef run(h):\n    (h or Std()).go()\n"),
    (
        "js",
        "class App {\n  constructor(h) { this.h = h ?? new Std() }\n  run() { this.h.go() }\n}\n",
    ),
    (
        "js",
        "class App {\n  constructor(h = new Std()) { this.h = h }\n  run() { this.h.go() }\n}\n",
    ),
    (
        "js",
        "let h = new Std()\nif (process.env.X) h = new Own()\nh.go()\n",
    ),
    (
        "ts",
        "export function run(k: boolean) {\n  const h = k ? new Own() : new Std()\n  h.go()\n}\n",
    ),
    (
        "ts",
        "export function run(hs: (Std | Own)[]) { hs.map((h) => h.go()) }\n",
    ),
];

/// Code that runs the `go` of `Std` and no other.
const ONE: &[(&str, &str)] = &[
    (
        "py",
        "    def __init__(self):\n        self.h = None\n    def open(self):\n        self.h = Std()\n    def run(self):\n        self.h.go()\n",
    ),
    (
        "py",
        "    pass\ndef run(k):\n    h = Own()\n    if k:\n        h = Std()\n        h.go()\n",
    ),
    ("py", "    pass\ndef run(h: Std | None):\n    h.go()\n"),
    (
        "js",
        "class App {\n  h = null\n  open() { this.h = new Std() }\n  run() { this.h.go() }\n}\n",
    ),
    (
        "ts",
        "export function run(h: Std | undefined) {\n  h?.go()\n}\n",
    ),
];

fn found(repo: &TestRepo, target: &str) -> Outcome<Refs> {
    match refs(
        &repo.reader()?,
        &repo.root,
        &refs_request(Target::Auto(target.to_owned())),
    )? {
        Answer::Found(found) => Ok(found),
        other => Err(format!("{target}: {other:?}").into()),
    }
}

/// How many lines are certain, and how many may be a use.
fn lines(found: &Refs) -> (usize, usize) {
    let count = |sure: bool| {
        let groups = found.groups.iter();
        let of = groups.filter(|group| (group.accuracy == RefAccuracy::ImportedFile) == sure);
        of.map(|group| group.lines.len()).sum()
    };
    (count(true), count(false))
}

#[test]
fn an_object_of_one_of_two_types_is_certain_for_neither() -> TestResult {
    for (cases, either) in [(EITHER, true), (ONE, false)] {
        for (language, body) in cases {
            let head = if *language == "py" { PYTHON } else { SCRIPT };
            let path = format!("src/app.{language}");
            let repo = TestRepo::build("either-type", &[(&path, &format!("{head}{body}"))])?;
            let std = lines(&found(&repo, "Std.go")?);
            let own = lines(&found(&repo, "Own.go")?);
            match either {
                // The other's declaration says the name too.
                true => assert_eq!((std, own), ((0, 2), (0, 2)), "{body}"),
                false => assert_eq!((std.0, own.0), (1, 0), "{body}"),
            }
        }
    }
    Ok(())
}

#[test]
fn what_is_overridden_twice_stands_in_for_the_first() -> TestResult {
    let classes = "class A {\n  size() {}\n}\nclass B extends A {\n  size() {}\n}\nclass C extends B {\n  size() {}\n}\n";
    let used = format!("{classes}export function use(a: A) {{ a.size() }}\n");
    let repo = TestRepo::build("overridden-twice", &[("src/a.ts", &used)])?;
    for (target, certain) in [("A.size", 1), ("B.size", 0), ("C.size", 0)] {
        let found = found(&repo, target)?;
        let mut all = found.groups.iter().flat_map(|group| &group.lines);
        assert!(all.any(|line| line.line == 10), "{target}: {found:?}");
        assert_eq!(lines(&found).0, certain, "{target}");
    }
    Ok(())
}

#[test]
fn names_that_only_look_like_uses_are_not_certain() -> TestResult {
    let repo = TestRepo::build(
        "looks-like",
        &[
            // The `>` of `=>` ends no type.
            (
                "cs/A.cs",
                "class R {\n  public List<int> One() => Make();\n  private List<int> Make() => null;\n}\n",
            ),
            // Something else's `close`.
            (
                "rb/a.rb",
                "class Gateway\n  def close\n    1\n  end\n  def stop\n    self.close\n  end\n  def write(path)\n    File.open(path).close\n  end\nend\n",
            ),
            (
                "ph/Cart.php",
                "<?php\nclass Cart {\n  public function total() { return 1; }\n  public function show() { return $this->total(); }\n}\n",
            ),
            (
                "src/main/java/app/Money.java",
                "package app;\npublic class Money {\n  public static int round() { return 1; }\n  public static int zero() { return 0; }\n}\n",
            ),
            (
                "src/main/java/web/Page.java",
                "package web;\nimport app.Money;\nimport static app.Money.zero;\npublic class Page {\n  int show() {\n    return Money.round() + zero();\n  }\n}\n",
            ),
            (
                "lua/a.lua",
                "local Door = {}\nfunction Door.shut() end\nDoor.shut()\nio.shut()\n",
            ),
            (
                "lib/a.dart",
                "class Door {\n  static void remake() {}\n}\nvoid go() {\n  Door.remake();\n  Req.remake();\n}\n",
            ),
            (
                "kt/com/acme/notes/Store.kt",
                "package com.acme.notes\n\nclass Store {\n  val notes = 1\n}\n",
            ),
        ],
    )?;
    let at = |found: &Refs| -> Vec<u32> {
        let sure = found.groups.iter();
        let sure = sure.filter(|group| group.accuracy == RefAccuracy::ImportedFile);
        let lines = sure.flat_map(|group| &group.lines);
        lines.map(|line| line.line).collect()
    };
    assert_eq!(at(&found(&repo, "R.Make")?), [2]);
    let close = found(&repo, "Gateway.close")?;
    assert_eq!((at(&close), lines(&close)), (vec![6], (1, 1)), "{close:?}");
    // The class itself, and a class imported beside one of its methods.
    assert_eq!(at(&found(&repo, "Cart.total")?), [4]);
    assert_eq!(at(&found(&repo, "Money.round")?), [6]);
    assert_eq!(at(&found(&repo, "lua/a.lua:2")?), [3]);
    // Asked by name too, a call on its own line is told of.
    let made = found(&repo, "remake")?;
    assert_eq!((lines(&made), made.open), ((0, 2), 2), "{made:?}");
    assert_eq!(at(&found(&repo, "Store.notes")?), [0u32; 0]);
    Ok(())
}
