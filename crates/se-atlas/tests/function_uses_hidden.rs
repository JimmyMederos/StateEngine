//! A use the trace cannot tie to a function is never dropped in silence: it
//! is listed, or counted, and the answer says that it is not complete.
mod support;

use se_atlas::{
    query::{
        Answer, Target,
        refs::{RefAccuracy, RefGroup, Refs, RefsRequest, refs},
    },
    search::stop::stoppable,
};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use support::{TestRepo, TestResult, refs_request};

/// A project, and for each function its uses: `?` for one that is not certain.
type Case = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static [(&'static str, &'static [&'static str])],
);

const CASES: &[Case] = &[
    (
        "python-roots",
        &[
            ("backend/app/__init__.py", ""),
            (
                "backend/app/svc.py",
                "def sub_frm():\n    return 1\ndef sub_mod():\n    return 1\n",
            ),
            (
                "backend/app/main.py",
                "from app.svc import sub_frm\nfrom app import svc\nsub_frm()\nsvc.sub_mod()\n",
            ),
            (
                "services/api/src/api/core.py",
                "def deep_frm():\n    return 1\ndef deep_mod():\n    return 1\n",
            ),
            (
                "services/api/tests/test_core.py",
                "from api.core import deep_frm\nfrom api import core\ndef test_a():\n    deep_frm()\n    core.deep_mod()\n",
            ),
        ],
        &[
            (
                "sub_frm",
                &["backend/app/main.py:1", "backend/app/main.py:3"],
            ),
            ("sub_mod", &["backend/app/main.py:4"]),
            (
                "deep_frm",
                &[
                    "services/api/tests/test_core.py:1",
                    "services/api/tests/test_core.py:4",
                ],
            ),
            ("deep_mod", &["services/api/tests/test_core.py:5"]),
        ],
    ),
    (
        "rust-crates",
        &[
            ("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n"),
            (
                "crates/core/Cargo.toml",
                "[package]\nname = \"app-core\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/core/src/lib.rs",
                "pub mod m;\n#[macro_export]\nmacro_rules! shout { ($x:expr) => { $crate::m::by_macro($x) } }\n",
            ),
            (
                "crates/core/src/m.rs",
                "pub fn inline() {}\npub fn by_macro(x: u8) {}\npub struct Kept;\nimpl Kept { pub fn made() {} pub fn method(&self) {} }\n",
            ),
            (
                "crates/user/Cargo.toml",
                "[package]\nname = \"user\"\nversion = \"0.1.0\"\n",
            ),
            (
                "crates/user/src/lib.rs",
                "pub fn u(t: &app_core::m::Kept) {\n    app_core::m::inline();\n    app_core::m::Kept::made();\n    t.method();\n}\n",
            ),
        ],
        &[
            ("inline", &["crates/user/src/lib.rs:2"]),
            ("by_macro", &["?crates/core/src/lib.rs:3"]),
            ("made", &["crates/user/src/lib.rs:3"]),
            ("method", &["crates/user/src/lib.rs:4"]),
        ],
    ),
    (
        "rust-shapes",
        &[
            ("Cargo.toml", "[package]\nname = \"shapes\"\n"),
            ("src/lib.rs", "pub mod ext;\npub mod uses;\n"),
            (
                "src/ext.rs",
                "pub trait Ext {\n    fn on_text(&self) {}\n    fn on_list(&self) {}\n}\nimpl<T: ?Sized> Ext for T {}\npub fn lent() -> u8 { 1 }\npub fn picked() {}\npub trait Backend {\n    fn begin(&self);\n}\npub struct Disk;\nimpl Backend for Disk {\n    fn begin(&self) {}\n}\n",
            ),
            (
                "src/uses.rs",
                "use crate::ext::{lent, picked, Disk, Ext};\npub fn go(list: Vec<u8>, disk: &Disk) {\n    \"x\".on_text();\n    list.on_list();\n    take(&mut lent());\n    let f = if list.is_empty() { picked } else { other };\n    disk.begin();\n}\n",
            ),
        ],
        &[
            ("on_text", &["?src/uses.rs:3"]),
            ("on_list", &["?src/uses.rs:4"]),
            ("lent", &["src/uses.rs:1", "src/uses.rs:5"]),
            ("picked", &["src/uses.rs:1", "?src/uses.rs:6"]),
            ("Backend::begin", &["?src/uses.rs:7"]),
        ],
    ),
    (
        "rust-systems",
        &[
            ("Cargo.toml", "[package]\nname = \"systems\"\n"),
            (
                "src/lib.rs",
                "#[cfg(target_os = \"linux\")]\nmod linux;\n#[cfg(target_os = \"linux\")]\nuse linux as os;\n#[cfg(windows)]\nmod windows;\n#[cfg(windows)]\nuse windows as os;\npub fn go() {\n    let pin = os::Pin::open();\n    pin.birth();\n}\n",
            ),
            (
                "src/linux.rs",
                "pub struct Pin;\nimpl Pin {\n    pub fn open() -> Self { Self }\n    pub fn birth(&self) {}\n}\n",
            ),
            (
                "src/windows.rs",
                "pub struct Pin;\nimpl Pin {\n    pub fn open() -> Self { Self }\n    pub fn birth(&self) {}\n}\n",
            ),
        ],
        &[
            ("src/linux.rs:3", &["?src/lib.rs:10"]),
            ("src/linux.rs:4", &["?src/lib.rs:11"]),
            ("src/windows.rs:3", &["?src/lib.rs:10"]),
            ("src/windows.rs:4", &["?src/lib.rs:11"]),
        ],
    ),
    (
        "packages",
        &[
            (
                "app/kotlin/com/ex/util/Text.kt",
                "package com.ex.util\n\nfun shorten(s: String) = s\nfun String.slugify() = this\nclass Repo {\n    companion object { fun create() = Repo() }\n}\n",
            ),
            (
                "app/kotlin/com/ex/ui/Main.kt",
                "package com.ex.ui\n\nimport com.ex.util.shorten\nimport com.ex.util.slugify\nimport com.ex.util.Repo\nfun show() = shorten(\"abc\").slugify() + \"x\".slugify()\nfun made() = Repo.create()\n",
            ),
            (
                "svc/com/ex/Checks.java",
                "package com.ex;\n\npublic final class Checks {\n    public static int requireSet(int value) {\n        return value;\n    }\n}\n",
            ),
            (
                "svc/com/ex/api/Api.java",
                "package com.ex.api;\n\nimport static com.ex.Checks.requireSet;\n\npublic class Api {\n    int go() {\n        return requireSet(1);\n    }\n}\n",
            ),
            (
                "cs/Text.cs",
                "namespace App.Util;\npublic static class Text\n{\n    public static string Trimmed(this string s) => s;\n    public static string Plain(string s) => s;\n}\n",
            ),
            (
                "cs/Page.cs",
                "using App.Util;\nusing static App.Util.Text;\nnamespace App.Ui;\npublic class Page\n{\n    public string Show() { return \"x\".Trimmed() + Plain(\"y\"); }\n}\n",
            ),
            ("go/go.mod", "module ex\n"),
            ("go/a/a.go", "package a\n\nfunc Dotted() {}\n"),
            (
                "go/b/b.go",
                "package b\n\nimport . \"ex/a\"\n\nfunc Run() {\n\tDotted()\n}\n",
            ),
        ],
        &[
            (
                "shorten",
                &[
                    "app/kotlin/com/ex/ui/Main.kt:3",
                    "app/kotlin/com/ex/ui/Main.kt:6",
                ],
            ),
            ("slugify", &["?app/kotlin/com/ex/ui/Main.kt:6"]),
            ("create", &["?app/kotlin/com/ex/ui/Main.kt:7"]),
            ("requireSet", &["svc/com/ex/api/Api.java:7"]),
            ("Trimmed", &["?cs/Page.cs:6"]),
            ("Plain", &["?cs/Page.cs:6"]),
            ("Dotted", &["?go/b/b.go:6"]),
        ],
    ),
    (
        "script-shapes",
        &[
            (
                "src/errors.ts",
                "export function showToast(e: any) {}\nexport function chosen() {}\nexport function sealed(x: any) { return (t: any) => t }\nexport function makeOld(this: any) {}\nexport function given(this: any) {}\n",
            ),
            (
                "src/page.ts",
                "import { showToast, chosen, sealed, makeOld, given } from \"./errors\"\napi.save().catch(showToast)\nconst pick = cond ? chosen : other\n@sealed(1)\nexport class Q {\n  #priv() { return 1 }\n  pub() { return this.#priv() }\n}\nconst made = new makeOld()\nconst late = cond\n  ? given\n  : null\n",
            ),
        ],
        &[
            ("showToast", &["src/page.ts:1", "?src/page.ts:2"]),
            ("chosen", &["src/page.ts:1", "src/page.ts:3"]),
            ("sealed", &["src/page.ts:1", "src/page.ts:4"]),
            ("#priv", &["?src/page.ts:7"]),
            ("makeOld", &["src/page.ts:1", "?src/page.ts:9"]),
            ("given", &["src/page.ts:1", "src/page.ts:11"]),
        ],
    ),
];

#[test]
fn what_nothing_ties_to_a_function_is_listed_or_counted() -> TestResult {
    let mut wrong = Vec::new();
    for (label, files, targets) in CASES {
        let repo = TestRepo::build(label, files)?;
        for (target, wanted) in *targets {
            let request = RefsRequest {
                limit: 500,
                ..refs_request(Target::Auto((*target).to_owned()))
            };
            let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
                return Err(format!("{label}: {target} must resolve").into());
            };
            let mut listed = Vec::new();
            for group in &found.groups {
                for line in &group.lines {
                    let sure = group.accuracy == RefAccuracy::ImportedFile;
                    listed.push((format!("{}:{}", group.path, line.line), sure));
                }
            }
            let mut missing = Vec::new();
            for want in *wanted {
                let place = want.trim_start_matches('?');
                match listed.iter().find(|(known, _)| known == place) {
                    Some((_, sure)) if *sure || want.starts_with('?') => {}
                    _ => missing.push(*want),
                }
            }
            if !missing.is_empty() {
                wrong.push(format!("{label} {target}: {missing:?} of {listed:?}"));
            }
            let loose = listed.iter().filter(|(_, sure)| !sure).count();
            assert_eq!(found.loose, loose, "{label} {target}");
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}

/// What a framework finds by its name, and what is said of it in prose, is
/// listed: "no uses" is for a name that stands nowhere else.
#[test]
fn a_name_in_strings_templates_and_parameters_is_counted() -> TestResult {
    let repo = TestRepo::build(
        "said-names",
        &[
            (
                "app/views.py",
                "def shown_by_name():\n    return 1\ndef fixture_value():\n    return 1\ndef in_template():\n    return 1\ndef told_of():\n    return 1\n",
            ),
            (
                "app/urls.py",
                "# shown_by_name is served here\nURLS = [\"app.views.shown_by_name\"]\n",
            ),
            (
                "pyproject.toml",
                "[tool]\nrun = \"app.views:shown_by_name\"\n",
            ),
            (
                "tests/test_app.py",
                "def test_one(fixture_value):\n    assert fixture_value\n",
            ),
            ("app/page.html", "<p>{{ user.in_template }}</p>\n"),
            ("README.md", "`told_of` is not used.\n"),
            (
                "web/list.php",
                "<?php\nfunction php_cb($x) { return $x; }\n$b = array_map('php_cb', $a);\nusort($a, \"php_cb\");\n",
            ),
            (
                "app/loose.py",
                "class Loose:\n    def dyn_attr(self):\n        return 1\n    def run(self):\n        return getattr(self, \"dyn_attr\")()\n",
            ),
        ],
    )?;
    for (target, lines) in [
        ("shown_by_name", 3),
        ("fixture_value", 2),
        ("in_template", 1),
        ("told_of", 1),
        ("php_cb", 2),
        ("dyn_attr", 1),
    ] {
        let request = refs_request(Target::Auto(target.to_owned()));
        let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
            return Err(format!("{target} must resolve").into());
        };
        let sure = |group: &RefGroup| group.accuracy == RefAccuracy::ImportedFile;
        assert!(!found.groups.iter().any(sure), "{target}: {found:?}");
        assert_eq!(found.loose, lines, "{target}");
    }
    Ok(())
}

/// A busy machine: no time at all to judge anything in the usual time. A
/// caller that waits gets the files that name the type all the same, and is
/// told how many were left; no other caller waits any longer than before.
#[test]
fn the_files_that_name_the_type_are_read_on_for_while_the_caller_waits() -> TestResult {
    let sure = "use tools::Tool;\npub fn pin(tool: &Tool) { tool.as_str(); }\n";
    let other = format!(
        "pub struct Tool;\n{}",
        "pub fn show(tool: &Tool) { tool.name().as_str(); }\n".repeat(20)
    );
    let mut files: Vec<(String, &str)> = (0..100)
        .map(|n| (format!("api/src/other{n:03}.rs"), &*other))
        .collect();
    let value =
        "pub struct Tool(String);\nimpl Tool {\n    pub fn as_str(&self) -> &str { &self.0 }\n}\n";
    files.push(("tools/src/lib.rs".to_owned(), value));
    files.push((
        "tools/Cargo.toml".to_owned(),
        "[package]\nname = \"tools\"\n",
    ));
    files.push(("web/src/pin.rs".to_owned(), sure));
    let files: Vec<(&str, &str)> = files.iter().map(|(path, text)| (&**path, *text)).collect();
    let repo = TestRepo::build("no-time", &files)?;
    let mut request = refs_request(Target::Auto("tools/src/lib.rs:3".to_owned()));
    request.deadline = Duration::ZERO;
    let reader = repo.reader()?;
    let ask = || match refs(&reader, &repo.root, &request) {
        Ok(Answer::Found(found)) => Ok(found),
        other => Err(format!("{other:?}")),
    };
    let certain = |found: &Refs| {
        let mut groups = found.groups.iter();
        groups.any(|group| {
            group.accuracy == RefAccuracy::ImportedFile && group.path == "web/src/pin.rs"
        })
    };
    let within = |wait: Duration, left: bool| {
        stoppable(Arc::new(AtomicBool::new(left)), Instant::now() + wait, ask)
    };
    let long = Duration::from_secs(60);
    // Nobody is known to wait, as for a paired machine, or the caller left.
    for found in [ask()?, within(long, true)?, within(Duration::ZERO, false)?] {
        assert!(!certain(&found) && found.deadline_reached, "{found:?}");
        assert_eq!(found.type_read, None);
    }
    let found = within(long, false)?;
    assert!(certain(&found), "{:?}", found.type_read);
    assert_eq!(found.type_read, Some(("Tool".to_owned(), 0)));
    assert!(found.deadline_reached, "the other files were not read");
    // A caller with little time gets half of it, and is told what is left.
    let mut told = 0;
    for wait in (0..12).map(|step| Duration::from_millis(2 << step)) {
        let found = within(wait, false)?;
        if let Some((name, left)) = &found.type_read {
            assert_eq!(name, "Tool");
            assert!(*left > 0 || certain(&found), "{wait:?}: {found:?}");
            told += usize::from(*left > 0);
        }
    }
    assert!(told > 0, "no wait was short enough to leave some of them");
    Ok(())
}
