//! How each language names and places its tests, beyond the conventions the
//! built-in languages use.
use super::listed;

/// Endings that mark a test file, as `(suffix of the stem, extensions)`.
const SUFFIXES: &[(&str, &str)] = &[
    ("_spec", "rb lua cr"),
    (
        "_test",
        "rb exs ex dart clj cljs cljc jl nim zig odin v hs erl ml",
    ),
    ("Test", "php scala groovy kt java swift apex cls hs dart"),
    ("Tests", "swift cs fs vb php scala groovy m mm hs"),
    ("Spec", "scala groovy hs swift purs php"),
    ("Suite", "scala"),
    ("_SUITE", "erl"),
    ("_tests", "erl"),
    (".Tests", "ps1"),
    (".t", "sol"),
    ("_tb", "v sv vhd vhdl"),
    ("-test", "el rkt scm lisp fish"),
    ("-tests", "el rkt lisp"),
    ("Test", "elm res"),
];

/// Beginnings that mark one.
const PREFIXES: &[(&str, &str)] = &[
    ("test-", "r el lua scm"),
    ("test_", "r jl nim rb php"),
    ("Test", "hs pas"),
    ("tst-", "scm"),
];

const FOLDERS: &str = "t testing test tests spec specs";

fn split(path: &str) -> (&str, &str, &str) {
    let (dir, name) = path
        .rfind('/')
        .map_or(("", path), |at| path.split_at(at + 1));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    (dir, stem, ext)
}

/// What is left of a test's stem once its mark is taken off.
fn subject<'x>(stem: &'x str, ext: &str) -> Option<&'x str> {
    let ext = ext.to_ascii_lowercase();
    let suffix = SUFFIXES
        .iter()
        .find(|(suffix, exts)| listed(exts, &ext) && stem.ends_with(suffix))
        .and_then(|(suffix, _)| stem.strip_suffix(suffix));
    let subject = suffix.or_else(|| {
        PREFIXES
            .iter()
            .find(|(prefix, exts)| listed(exts, &ext) && stem.starts_with(prefix))
            .and_then(|(prefix, _)| stem.strip_prefix(prefix))
    })?;
    (!subject.is_empty()).then_some(subject)
}

/// Whether a file's name marks it as a test in its language.
pub(crate) fn is_test_name(path: &str) -> bool {
    let (dir, stem, ext) = split(path);
    if matches!(ext, "bats" | "feature") {
        return true;
    }
    // Perl keeps tests in `t/*.t`.
    subject(stem, ext).is_some() || ext == "t" && dir.split('/').any(|part| listed(FOLDERS, part))
}

/// Source files a test's name says it covers, in the folders its language
/// keeps sources in.
pub(crate) fn sources(path: &str) -> Vec<String> {
    let (dir, stem, ext) = split(path);
    let Some(subject) = subject(stem, ext) else {
        return Vec::new();
    };
    let mut exts = vec![ext];
    // Elixir and Erlang tests have an ending of their own, or none.
    if ext == "exs" {
        exts.insert(0, "ex");
    }
    let mut out = Vec::new();
    let mut add = |dir: &str| {
        for ext in &exts {
            let path = format!("{dir}{subject}.{ext}");
            if !out.contains(&path) {
                out.push(path);
            }
        }
    };
    add(dir);
    // The nearest folder of tests, and what stands beside it.
    let folders: Vec<&str> = dir.split('/').filter(|part| !part.is_empty()).collect();
    let tests = folders
        .iter()
        .rposition(|part| listed(FOLDERS, &part.to_ascii_lowercase()) || part.ends_with("Tests"));
    if let Some(at) = tests {
        let above: String = folders[..at]
            .iter()
            .map(|part| format!("{part}/"))
            .collect();
        let below: Vec<&str> = folders[at + 1..].to_vec();
        let inner = |skip: usize| -> String {
            below
                .iter()
                .skip(skip)
                .map(|part| format!("{part}/"))
                .collect()
        };
        for source in [
            "",
            "lib/",
            "src/",
            "app/",
            "R/",
            "autoload/",
            "contracts/",
            "rtl/",
            "web/",
            "lisp/",
        ] {
            add(&format!("{above}{source}{}", inner(0)));
        }
        // `Tests/AppTests/FooTests.swift` covers `Sources/App/Foo.swift`, and
        // `src/test/scala/..` covers `src/main/scala/..`.
        if let Some(target) = below.first() {
            let target = target.trim_end_matches("Tests");
            add(&format!("{above}Sources/{target}/{}", inner(1)));
        }
        add(&format!("{above}main/{}", inner(0)));
        // PHPUnit groups tests by kind: `tests/Unit/FooTest.php`.
        if below.len() > 1 || matches!(below.first(), Some(&("Unit" | "Feature" | "unit"))) {
            for source in ["src/", "app/", "lib/"] {
                add(&format!("{above}{source}{}", inner(1)));
            }
        }
    }
    out.truncate(48);
    out
}
