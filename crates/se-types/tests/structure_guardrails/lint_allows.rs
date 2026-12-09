//! Silencing a structure or panic lint hides exactly the debt the guardrails
//! exist to surface: use a parameter struct, split the function or the flag
//! bag, delete the dead code, or return the error. The allows under `src/`
//! today are counted per file in `allow-ratchet.json` and every count may only
//! shrink: one more allow is refused (with or without a `reason`), and a count
//! above today's is stale. The panic lints (`unwrap_used`, `expect_used`,
//! `unreachable`) are counted in production files only, not in a `tests.rs` or
//! `*_tests.rs` unit-test file. `expect` silences like `allow`, `cfg_attr`
//! wrappers are opened, and the lint groups that contain each lint (`unused`,
//! `clippy::complexity`, `clippy::pedantic`, `clippy::nursery`,
//! `clippy::restriction`, `clippy::all`, `warnings`) count as that lint.
use super::attributes::{Meta, attributes};
use super::*;

const RATCHET: &str = include_str!("../allow-ratchet.json");
const RATCHET_PATH: &str = "crates/se-types/tests/allow-ratchet.json";

/// One tracked lint: every name whose allow silences it, whether unit-test
/// files count, and the fix a refusal names.
struct Tracked {
    lint: &'static str,
    aliases: &'static [&'static str],
    in_tests: bool,
    remedy: &'static str,
}
const PANIC: &str = "return the error instead of panicking";
const TRACKED: [Tracked; 8] = [
    Tracked {
        lint: "dead_code",
        aliases: &["dead_code", "unused", "warnings"],
        in_tests: true,
        remedy: "delete the dead code or gate it with the cfg that uses it",
    },
    Tracked {
        lint: "too_many_arguments",
        aliases: &[
            "clippy::too_many_arguments",
            "clippy::complexity",
            "clippy::all",
            "warnings",
        ],
        in_tests: true,
        remedy: "pass a parameter struct instead",
    },
    Tracked {
        lint: "too_many_lines",
        aliases: &["clippy::too_many_lines", "clippy::pedantic", "warnings"],
        in_tests: true,
        remedy: "extract a distinct responsibility into its own function",
    },
    Tracked {
        lint: "cognitive_complexity",
        aliases: &[
            "clippy::cognitive_complexity",
            "clippy::nursery",
            "warnings",
        ],
        in_tests: true,
        remedy: "split the decision into smaller named steps",
    },
    Tracked {
        lint: "struct_excessive_bools",
        aliases: &[
            "clippy::struct_excessive_bools",
            "clippy::pedantic",
            "warnings",
        ],
        in_tests: true,
        remedy: "model the states as a typed enum instead of flags",
    },
    Tracked {
        lint: "unwrap_used",
        aliases: &["clippy::unwrap_used", "clippy::restriction", "warnings"],
        in_tests: false,
        remedy: PANIC,
    },
    Tracked {
        lint: "expect_used",
        aliases: &["clippy::expect_used", "clippy::restriction", "warnings"],
        in_tests: false,
        remedy: PANIC,
    },
    Tracked {
        lint: "unreachable",
        aliases: &["clippy::unreachable", "clippy::restriction", "warnings"],
        in_tests: false,
        remedy: PANIC,
    },
];

/// A unit-test file under `src/`: `tests.rs` or `*_tests.rs`.
fn unit_test_file(file: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file);
    name == "tests.rs" || name.ends_with("_tests.rs")
}

type Counts = BTreeMap<String, BTreeMap<String, usize>>;

fn listed(source: &str) -> Result<Counts, String> {
    let document: Value =
        serde_json::from_str(source).map_err(|error| format!("{RATCHET_PATH}: {error}"))?;
    let mut out = BTreeMap::new();
    for (file, lints) in required_object(&document["files"], "files")? {
        let mut counts = BTreeMap::new();
        for (lint, count) in required_object(lints, file)? {
            if !TRACKED.iter().any(|tracked| tracked.lint == lint) {
                return Err(format!(
                    "{RATCHET_PATH}: {file} names untracked lint {lint}"
                ));
            }
            let count = required_usize(count, &format!("{file}.{lint}"))?;
            if count == 0 {
                return Err(format!("{RATCHET_PATH}: {file}.{lint} is 0; delete it"));
            }
            counts.insert(lint.clone(), count);
        }
        out.insert(file.clone(), counts);
    }
    Ok(out)
}

/// The tracked lints one `allow(...)`/`expect(...)` attribute silences; one
/// attribute naming a lint twice still counts once for it.
fn silenced(meta: &Meta, in_test_file: bool) -> BTreeSet<&'static str> {
    let Meta::List(kind, items) = meta else {
        return BTreeSet::new();
    };
    if kind != "allow" && kind != "expect" {
        return BTreeSet::new();
    }
    let names: Vec<&str> = items
        .iter()
        .filter_map(|item| match item {
            Meta::Word(name) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    TRACKED
        .iter()
        .filter(|tracked| tracked.in_tests || !in_test_file)
        .filter(|tracked| names.iter().any(|name| tracked.aliases.contains(name)))
        .map(|tracked| tracked.lint)
        .collect()
}

fn found(inventory: &BTreeMap<String, Vec<u8>>) -> Result<Counts, String> {
    let mut out: Counts = BTreeMap::new();
    for (file, bytes) in inventory.iter().filter(|(file, _)| in_src(file)) {
        let in_test_file = unit_test_file(file);
        for meta in attributes(bytes).map_err(|error| format!("{file}: {error}"))? {
            for lint in silenced(&meta, in_test_file) {
                *out.entry(file.clone())
                    .or_default()
                    .entry(lint.to_owned())
                    .or_insert(0) += 1;
            }
        }
    }
    Ok(out)
}

fn compare(found: &Counts, allowed: &Counts) -> Vec<String> {
    let mut problems = Vec::new();
    let files: BTreeSet<&String> = found.keys().chain(allowed.keys()).collect();
    for file in files {
        for Tracked { lint, remedy, .. } in &TRACKED {
            let now = found
                .get(file)
                .and_then(|c| c.get(*lint))
                .copied()
                .unwrap_or(0);
            let limit = allowed
                .get(file)
                .and_then(|c| c.get(*lint))
                .copied()
                .unwrap_or(0);
            if now > limit {
                problems.push(format!(
                    "{file}: {now} allows of {lint}, over its ratcheted {limit}; {remedy}"
                ));
            } else if now < limit {
                problems.push(format!(
                    "{file}: {now} allows of {lint}, below its recorded {limit}; lower it in {RATCHET_PATH}"
                ));
            }
        }
    }
    problems
}

#[test]
fn production_lint_allows_only_shrink() -> Result<(), Box<dyn Error>> {
    let inventory = rust_source_inventory(&workspace_root())?;
    let problems = compare(&found(&inventory)?, &listed(RATCHET)?);
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

/// The ratchet is only as strong as the threshold clippy enforces.
#[test]
fn the_argument_threshold_cannot_be_raised() -> Result<(), Box<dyn Error>> {
    let clippy = fs::read_to_string(workspace_root().join("clippy.toml"))?;
    assert!(
        clippy
            .lines()
            .any(|line| line.trim() == "too-many-arguments-threshold = 7"),
        "clippy.toml must keep too-many-arguments-threshold = 7"
    );
    Ok(())
}

#[test]
fn new_allows_in_any_spelling_are_counted_and_refused() -> Result<(), Box<dyn Error>> {
    let source = br##"
#[allow(clippy::too_many_arguments, reason = "documented but still new")]
fn a() {}
#[cfg_attr(not(windows), allow(dead_code))]
fn b() {}
#[expect(
    unused,
)]
fn c() {}
#![allow(warnings)]
#[allow(dead_code, dead_code)]
fn d() {}
#[allow(clippy::too_many_lines)]
fn e() {}
#[r#cfg_attr(test, r#allow(r#dead_code))]
fn g() {}
#[r#expect(r#clippy::r#too_many_arguments)]
fn h() {}
// #[allow(dead_code)]
const S: &str = "#[allow(dead_code)]";
"##;
    let inventory = BTreeMap::from([
        ("crates/demo/src/lib.rs".to_owned(), source.to_vec()),
        ("crates/demo/tests/suite.rs".to_owned(), source.to_vec()),
    ]);
    let now = found(&inventory)?;
    // `#![allow(warnings)]` silences every tracked lint once.
    let counts = |dead: usize, arguments: usize| -> BTreeMap<String, usize> {
        BTreeMap::from_iter(
            [
                ("dead_code", dead),
                ("too_many_arguments", arguments),
                ("too_many_lines", 2),
                ("cognitive_complexity", 1),
                ("struct_excessive_bools", 1),
                ("unwrap_used", 1),
                ("expect_used", 1),
                ("unreachable", 1),
            ]
            .map(|(lint, count)| (lint.to_owned(), count)),
        )
    };
    let lib = "crates/demo/src/lib.rs".to_owned();
    assert_eq!(now, BTreeMap::from([(lib.clone(), counts(5, 3))]));
    assert!(compare(&now, &now).is_empty());

    let grown = compare(&now, &BTreeMap::from([(lib.clone(), counts(5, 1))]));
    assert_eq!(grown.len(), 1);
    assert!(grown[0].contains("over its ratcheted 1; pass a parameter struct"));

    let refused = compare(&now, &BTreeMap::new());
    assert_eq!(refused.len(), TRACKED.len());

    let higher = BTreeMap::from([(lib, counts(6, 3))]);
    let stale = compare(&now, &higher);
    assert_eq!(stale.len(), 1);
    assert!(stale[0].contains("below its recorded 6"));
    Ok(())
}

/// The structure lints count everywhere under `src/`; the panic lints count
/// in production files and not in a unit-test file.
#[test]
fn structure_and_panic_allows_are_counted_where_they_apply() -> Result<(), Box<dyn Error>> {
    let source = br##"
#[allow(clippy::cognitive_complexity)]
fn a() {}
#[allow(clippy::struct_excessive_bools, reason = "still a flag bag")]
struct B;
#[cfg_attr(test, allow(clippy::pedantic))]
fn c() {}
#[expect(clippy::unwrap_used)]
fn d() {}
#[allow(clippy::expect_used, clippy::r#unreachable)]
fn e() {}
#[allow(clippy::restriction)]
fn f() {}
#[allow(unreachable_code)]
fn g() {}
"##;
    let inventory = BTreeMap::from([
        ("crates/demo/src/lib.rs".to_owned(), source.to_vec()),
        ("crates/demo/src/x/tests.rs".to_owned(), source.to_vec()),
        ("crates/demo/src/y_tests.rs".to_owned(), source.to_vec()),
    ]);
    let structure = [
        ("cognitive_complexity".to_owned(), 1),
        ("struct_excessive_bools".to_owned(), 2),
        ("too_many_lines".to_owned(), 1),
    ];
    let lib = BTreeMap::from_iter(structure.iter().cloned().chain([
        ("expect_used".to_owned(), 2),
        ("unreachable".to_owned(), 2),
        ("unwrap_used".to_owned(), 2),
    ]));
    let unit = BTreeMap::from(structure.clone());
    assert_eq!(
        found(&inventory)?,
        BTreeMap::from([
            ("crates/demo/src/lib.rs".to_owned(), lib),
            ("crates/demo/src/x/tests.rs".to_owned(), unit.clone()),
            ("crates/demo/src/y_tests.rs".to_owned(), unit),
        ])
    );
    let refused = compare(&found(&inventory)?, &BTreeMap::new());
    assert!(
        refused
            .iter()
            .any(|p| p.contains("unwrap_used") && p.contains(PANIC))
    );
    Ok(())
}

#[test]
fn rust_whitespace_between_hash_and_bracket_still_counts() -> Result<(), Box<dyn Error>> {
    let source = "#\u{200e}[allow(dead_code)]\nfn a() {}\n#\u{85}!\u{2029}[allow(clippy::too_many_arguments)]\n";
    let inventory = BTreeMap::from([(
        "crates/demo/src/lib.rs".to_owned(),
        source.as_bytes().to_vec(),
    )]);
    let lib = BTreeMap::from([
        ("dead_code".to_owned(), 1),
        ("too_many_arguments".to_owned(), 1),
    ]);
    assert_eq!(
        found(&inventory)?,
        BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), lib)])
    );
    Ok(())
}
