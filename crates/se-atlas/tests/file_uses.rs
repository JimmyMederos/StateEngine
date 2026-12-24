//! Who uses a file: whoever imports it, and where its language needs no
//! import, every line that says its name or one it declares. Only a file that
//! nothing speaks of has no use.
mod support;

use se_atlas::query::{
    Answer, Target,
    refs::{RefAccuracy, Refs, refs},
};
use support::{TestRepo, TestResult, refs_request};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

fn uses(files: &[(&str, &str)], target: &str) -> Outcome<Refs> {
    let repo = TestRepo::build("file-uses", files)?;
    let request = refs_request(Target::Auto(target.into()));
    match refs(&repo.reader()?, &repo.root, &request)? {
        Answer::Found(found) => Ok(found),
        other => Err(format!("{target}: {other:?}").into()),
    }
}

/// The lines found, as `path:line`, that are certain or that are not.
fn lines(found: &Refs, certain: bool) -> Vec<String> {
    let groups = found.groups.iter();
    let groups = groups.filter(|group| (group.accuracy == RefAccuracy::ImportedFile) == certain);
    let lines = groups.flat_map(|group| {
        let at = |line: &se_atlas::query::refs::RefLine| format!("{}:{}", group.path, line.line);
        group.lines.iter().map(at)
    });
    lines.collect()
}

/// A file, one that uses it without an import Atlas follows, and the line.
const SPOKEN_OF: &[(&str, &str, &str, &str, u32)] = &[
    (
        "app/tasks.py",
        "def go():\n    pass\n",
        "settings.py",
        "DEBUG = True\nCELERY = 'app.tasks.go'\n",
        2,
    ),
    (
        "app/user_service.rb",
        "class UserService\nend\n",
        "web/home.rb",
        "class Home\n  def go\n    UserService.new\n  end\nend\n",
        3,
    ),
    (
        "src/Mailer.php",
        "<?php\nclass Mailer {}\n",
        "src/Page.php",
        "<?php\nfunction show(Mailer $m) {}\n",
        2,
    ),
    (
        "Things.cs",
        "class Engine { }\n",
        "Program.cs",
        "class Program {\n  static void Main() { new Engine(); }\n}\n",
        2,
    ),
    (
        "x/Tool.java",
        "package x;\nclass Tool {}\n",
        "x/App.java",
        "package x;\nclass App { Tool t; }\n",
        2,
    ),
    (
        "Helpers.swift",
        "func greet() {}\n",
        "App.swift",
        "func run() { greet() }\n",
        1,
    ),
    (
        "store/cache.go",
        "package store\nfunc warm() {}\n",
        "store/load.go",
        "package store\nfunc Load() { warm() }\n",
        2,
    ),
    (
        "ui/SideNav.vue",
        "<template><i/></template>\n",
        "ui/App.vue",
        "<template>\n<side-nav/>\n</template>\n",
        2,
    ),
    (
        "ship.sh",
        "echo hi\n",
        "Makefile",
        "deploy:\n\tbash ship.sh\n",
        2,
    ),
    (
        "mail/hello.html",
        "<p>hi</p>\n",
        "send.py",
        "render('hello.html')\n",
        1,
    ),
];

#[test]
fn a_file_used_without_an_import_is_never_said_to_have_no_use() -> TestResult {
    for (path, text, user, using, line) in SPOKEN_OF {
        let found = uses(&[(path, text), (user, using)], path)?;
        assert_eq!(lines(&found, true), [""; 0], "{path}");
        assert_eq!(lines(&found, false), [format!("{user}:{line}")], "{path}");
        assert_eq!(found.loose, 1, "{path}");
    }
    Ok(())
}

#[test]
fn a_vue_component_is_found_by_its_tag_when_asked_for_by_name() -> TestResult {
    let files = [
        ("ui/SideNav.vue", "<template><i/></template>\n"),
        ("ui/App.vue", "<template>\n<side-nav/>\n</template>\n"),
    ];
    let found = uses(&files, "SideNav")?;
    assert_eq!(lines(&found, false), ["ui/App.vue:2"], "{found:?}");
    Ok(())
}

/// What a file says of itself is no use of it, nor is another file's `main`.
#[test]
fn a_file_nothing_speaks_of_has_no_use() -> TestResult {
    let old = "def old_way():\n    pass\n\ndef main():\n    old_way()\n";
    let other = "def main():\n    pass\n\nmain()\n";
    let found = uses(&[("old_tool.py", old), ("other.py", other)], "old_tool.py")?;
    assert!(found.groups.is_empty(), "{found:?}");
    assert_eq!((found.loose, found.open, found.said), (0, 0, None));
    Ok(())
}

/// The lines that name the file come before those that say what it declares.
#[test]
fn the_name_of_the_file_comes_first() -> TestResult {
    let files = [
        ("web/theme.css", ".card { color: red }\n"),
        ("a/list.js", "const card = 1\n"),
        ("web/page.html", "<p></p>\n<link href=\"theme.css\">\n"),
    ];
    let found = uses(&files, "web/theme.css")?;
    assert_eq!(lines(&found, false), ["web/page.html:2", "a/list.js:1"]);
    Ok(())
}

const MODULE: &str = "config = {}\n\ndef load():\n    pass\n";

#[test]
fn a_python_module_is_used_by_whoever_takes_it_from_its_package() -> TestResult {
    let user = "from pkg import config\nconfig.load()\n";
    for package in [Some("pkg/__init__.py"), None] {
        let mut files = vec![("pkg/config.py", MODULE), ("use.py", user)];
        files.extend(package.map(|path| (path, "")));
        let found = uses(&files, "pkg/config.py")?;
        assert_eq!(lines(&found, true), ["use.py:1", "use.py:2"], "{package:?}");
        // The name taken is the module's, not that of what it holds.
        let found = uses(&files, "pkg/config.py:1")?;
        assert_eq!(lines(&found, true), [""; 0], "{package:?}");
        let found = uses(&files, "pkg/config.py:3")?;
        assert_eq!(lines(&found, true), ["use.py:2"], "{package:?}");
    }
    // The project lies in a folder of its own.
    let files = [
        ("back/pkg/__init__.py", ""),
        ("back/pkg/config.py", MODULE),
        ("back/pkg/web/view.py", user),
    ];
    let found = uses(&files, "back/pkg/config.py")?;
    let both = ["back/pkg/web/view.py:1", "back/pkg/web/view.py:2"];
    assert_eq!(lines(&found, true), both);
    Ok(())
}

/// A name taken from a package that has a module of another name is the
/// package's own.
#[test]
fn a_name_of_the_package_is_no_use_of_its_modules() -> TestResult {
    let files = [
        ("pkg/__init__.py", "def load():\n    pass\n"),
        ("pkg/config.py", "SIZE = 1\n"),
        ("use.py", "from pkg import load\nload()\n"),
    ];
    let found = uses(&files, "pkg/config.py")?;
    assert!(found.groups.is_empty() && found.loose == 0, "{found:?}");
    let found = uses(&files, "pkg/__init__.py")?;
    assert_eq!(lines(&found, true), ["use.py:1"]);
    Ok(())
}

/// More files take on what a file passes on than one page reads.
#[test]
fn who_imports_a_file_comes_before_who_takes_it_on() -> TestResult {
    let user = "import { go } from '../z/all'\ngo()\n";
    let users: Vec<String> = (0..40).map(|n| format!("a/user{n:02}.ts")).collect();
    let mut files: Vec<(&str, &str)> = users.iter().map(|path| (&**path, user)).collect();
    files.push(("z/all.ts", "export * from './leaf'\n"));
    files.push(("z/leaf.ts", "export function go() {}\n"));
    let found = uses(&files, "z/leaf.ts")?;
    assert_eq!(lines(&found, true), ["z/all.ts:1"]);
    Ok(())
}
