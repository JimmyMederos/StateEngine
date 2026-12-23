//! A name written against a minus sign, a scope, a number or a sigil is the
//! same name as anywhere else, and `a-b` stays one name where a language
//! writes names that way.
mod support;

use se_atlas::{
    query::{
        Answer, Target,
        refs::{RefsRequest, refs},
    },
    search::{SearchRequest, search},
};
use std::time::Duration;
use support::{TestRepo, TestResult};

/// The files, then for each name the lines that use it.
type Case<'a> = (&'a [(&'a str, &'a str)], &'a [(&'a str, &'a [&'a str])]);

const CASES: &[Case<'_>] = &[
    (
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
        &[("headerLen", &["svc/b.go:3"])],
    ),
    (
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                "pub mod size;\npub mod r#type;\nuse size::header_len;\nfn cut(n: usize) -> usize {\n    n-header_len()\n}\nfn all(n: usize) {\n    for _ in 0..n-header_len() {}\n    r#type::r#match(1.max(n));\n}\nfn kind(n: u8) -> u8 { match n { _ => 1 } }\n",
            ),
            ("src/size.rs", "pub fn header_len() -> usize { 4 }\n"),
            (
                "src/type.rs",
                "pub fn r#match(n: usize) {}\npub fn r#plain() {}\nfn go() { plain() }\n",
            ),
        ],
        &[
            (
                "header_len",
                &["src/lib.rs:3", "src/lib.rs:5", "src/lib.rs:8"],
            ),
            ("match", &["src/lib.rs:9"]),
            ("r#match", &["src/lib.rs:9"]),
            ("plain", &["src/type.rs:3"]),
            ("src/type.rs", &["src/lib.rs:2", "src/lib.rs:9"]),
        ],
    ),
    (
        &[
            (
                "web/a.ts",
                "export function größe() { return 1 }\nexport function $el_wrap() { return 1 }\nexport const Ärger = 2\n",
            ),
            (
                "web/b.ts",
                "import { größe, $el_wrap, Ärger } from './a'\nexport const rest = (n: number) => n-größe()\nexport const less = (n: number) => n-$el_wrap()\nexport const more = Ärger-1\n",
            ),
        ],
        &[
            ("größe", &["web/b.ts:1", "web/b.ts:2"]),
            ("$el_wrap", &["web/b.ts:1", "web/b.ts:3"]),
            ("Ärger", &["web/b.ts:1", "web/b.ts:4"]),
        ],
    ),
    (
        &[
            ("app/size.py", "def header_len():\n    return 4\n"),
            (
                "app/cut.py",
                "from app.size import header_len\n\ndef cut(n):\n    return n-header_len()\n",
            ),
        ],
        &[("header_len", &["app/cut.py:1", "app/cut.py:4"])],
    ),
    (
        &[
            ("lib/size.sh", "make_name() {\n  echo x\n}\n"),
            (
                "lib/run.sh",
                ". lib/size.sh\nmake_name\nx=$(make_name)-$(make_name)\n",
            ),
        ],
        &[("make_name", &["lib/run.sh:2", "lib/run.sh:3"])],
    ),
    (
        &[
            ("size.php", "<?php\nfunction headerLen() { return 4; }\n"),
            (
                "cut.php",
                "<?php\nrequire 'size.php';\necho $n-headerLen();\n",
            ),
        ],
        &[("headerLen", &["cut.php:3"])],
    ),
    (
        &[(
            "lib/Out.pm",
            "package Out;\nour $build_dir = 'out';\nsub path { return $build_dir.$file; }\nsub rest { return $size-$build_dir; }\n",
        )],
        &[("build_dir", &["lib/Out.pm:3", "lib/Out.pm:4"])],
    ),
    (
        &[(
            "page.html",
            "<p>sizes</p>\n<script>\nfunction headerLen() { return 1 }\nlet last = 9-headerLen()\n</script>\n",
        )],
        &[("headerLen", &["page.html:4"])],
    ),
    // `-` belongs to the name in the languages below.
    (
        &[(
            "site.css",
            ":root { --brand-color: red; }\n.card-title { color: var(--brand-color); }\n.card { color: var(--x-brand-color); }\n",
        )],
        &[("--brand-color", &["site.css:2"])],
    ),
    (
        &[
            (
                "shop.lisp",
                "(defun header-len (x)\n  x)\n(defun total-header-len (x)\n  x)\n(defun cut (n)\n  (- n (header-len n)))\n",
            ),
            ("use.lisp", "(defun other (n)\n  (total-header-len n))\n"),
        ],
        &[
            ("header-len", &["shop.lisp:6"]),
            ("total-header-len", &["use.lisp:2"]),
        ],
    ),
    (
        &[
            (
                "src/shop/pay.clj",
                "(ns shop.pay)\n(defn run-job [x] x)\n(defn re-run-job [x] (run-job x))\n",
            ),
            (
                "src/shop/web.clj",
                "(ns shop.web (:require [shop.pay :as pay]))\n(pay/run-job 1)\n(pay/re-run-job 1)\n",
            ),
        ],
        &[("run-job", &["src/shop/pay.clj:3", "src/shop/web.clj:2"])],
    ),
    (
        &[(
            "lib/names.sh",
            "run-job() {\n  echo x\n}\nre-run-job() {\n  run-job\n}\n",
        )],
        &[("run-job", &["lib/names.sh:5"])],
    ),
    (
        &[(
            "pkg.nix",
            "let\n  build-dir = \"out\";\n  my-build-dir = \"x\";\nin {\n  a = build-dir;\n  b = my-build-dir;\n}\n",
        )],
        &[("build-dir", &["pkg.nix:5"])],
    ),
    (
        &[(
            "pay.cob",
            "       PROCEDURE DIVISION.\n       MAIN-PART.\n           PERFORM CALC-TOTAL.\n           PERFORM SUB-CALC-TOTAL.\n       CALC-TOTAL.\n           DISPLAY 'X'.\n       SUB-CALC-TOTAL.\n           DISPLAY 'Y'.\n",
        )],
        &[("CALC-TOTAL", &["pay.cob:3"])],
    ),
];

#[test]
fn a_name_is_found_whatever_is_written_against_it() -> TestResult {
    let mut wrong = Vec::new();
    for (at, (files, names)) in CASES.iter().enumerate() {
        let repo = TestRepo::build(&format!("joined-{at}"), files)?;
        for (name, expected) in *names {
            let request = RefsRequest::new(Target::Auto((*name).into()));
            let mut found = match refs(&repo.reader()?, &repo.root, &request)? {
                Answer::Found(found) => found
                    .groups
                    .iter()
                    .flat_map(|group| {
                        let line = |line: &se_atlas::query::refs::RefLine| {
                            format!("{}:{}", group.path, line.line)
                        };
                        group.lines.iter().map(line)
                    })
                    .collect(),
                _ => vec!["not found".to_owned()],
            };
            found.sort();
            if found != *expected {
                wrong.push(format!(
                    "{} {name}: {found:?}, not {expected:?}",
                    files[0].0
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    Ok(())
}

/// A search for a hyphenated word finds it whole wherever it stands, and a
/// search for one half finds it too.
#[test]
fn a_search_for_a_hyphenated_word_finds_it_in_every_language() -> TestResult {
    let files = [
        (
            "compose.yaml",
            "services:\n  app-server:\n    image: x\n  web:\n    depends_on: [app-server]\n",
        ),
        (
            "deploy.sh",
            "docker restart app-server\nsystemctl stop app-server-2\n",
        ),
        ("notes.md", "The app-server listens on one port.\n"),
        ("site.css", ".app-server { color: red; }\n"),
        (
            "main.go",
            "package main\n\nconst unit = \"app-server\"\n\nvar left = app-server\n",
        ),
    ];
    let repo = TestRepo::build("hyphenated", &files)?;
    let reader = repo.reader()?;
    let find = |word: &str| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let mut request = SearchRequest::new(word);
        request.deadline = Duration::from_secs(60);
        let found = search(&reader, &repo.root, &request)?;
        let mut lines: Vec<String> = found
            .hits
            .iter()
            .map(|hit| format!("{}:{}", hit.path, hit.line))
            .collect();
        lines.sort();
        lines.dedup();
        Ok(lines)
    };
    let everywhere = [
        "compose.yaml:2",
        "compose.yaml:5",
        "deploy.sh:1",
        "deploy.sh:2",
        "main.go:3",
        "main.go:5",
        "notes.md:1",
        "site.css:1",
    ];
    assert_eq!(find("app-server")?, everywhere);
    assert_eq!(find("server")?, everywhere);
    Ok(())
}

/// Letters written with marks of their own (Hindi, Thai, a decomposed `ö`)
/// stay in one word in the index and in a query alike.
#[test]
fn a_word_with_combining_marks_is_found_in_text_and_as_a_name() -> TestResult {
    let long = "กำหนดค่าเซิร์ฟเวอร์".repeat(4);
    let docs = format!("यह सेटिंग्स बदलें।\nเปิด การตั้งค่า ใหม่\n{long}\nDie gro\u{308}\u{df}e zählt.\n");
    let files = [
        ("docs/guide.md", docs.as_str()),
        (
            "web/size.ts",
            "export function gro\u{308}\u{df}e() { return 1 }\nexport const last = 9-gro\u{308}\u{df}e()\n",
        ),
    ];
    let repo = TestRepo::build("marks", &files)?;
    let reader = repo.reader()?;
    for (query, expected) in [
        ("सेटिंग्स", vec!["docs/guide.md:1"]),
        ("\"सेटिंग्स बदलें\"", vec!["docs/guide.md:1"]),
        ("การตั้งค่า", vec!["docs/guide.md:2"]),
        (long.as_str(), vec!["docs/guide.md:3"]),
        (
            "gro\u{308}\u{df}e",
            vec!["docs/guide.md:4", "web/size.ts:1", "web/size.ts:2"],
        ),
    ] {
        let mut request = SearchRequest::new(query);
        request.deadline = Duration::from_secs(60);
        let found = search(&reader, &repo.root, &request)?;
        let mut lines: Vec<String> = found
            .hits
            .iter()
            .map(|hit| format!("{}:{}", hit.path, hit.line))
            .collect();
        lines.sort();
        lines.dedup();
        assert_eq!(lines, expected, "{query}");
    }
    let name = Target::Auto("gro\u{308}\u{df}e".into());
    let Answer::Found(uses) = refs(&reader, &repo.root, &RefsRequest::new(name))? else {
        return Err("the name is not found".into());
    };
    let lines = uses.groups.iter().flat_map(|group| &group.lines);
    assert_eq!(lines.map(|line| line.line).collect::<Vec<_>>(), [2]);
    Ok(())
}
