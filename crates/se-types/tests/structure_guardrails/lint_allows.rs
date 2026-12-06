//! Silencing `clippy::too_many_arguments` or `dead_code` hides exactly the
//! structure debt the guardrails exist to surface: use a parameter struct, or
//! delete the dead code. The allows under `src/` today are counted per file in
//! `allow-ratchet.json` and every count may only shrink: one more allow is
//! refused (with or without a `reason`), and a count above today's is stale.
//! `expect` silences like `allow`, `cfg_attr` wrappers are opened, and the lint
//! groups that contain each lint (`unused`, `clippy::complexity`,
//! `clippy::all`, `warnings`) count as that lint.
use super::attributes::{Meta, attributes};
use super::*;

const RATCHET: &str = include_str!("../allow-ratchet.json");
const RATCHET_PATH: &str = "crates/se-types/tests/allow-ratchet.json";

/// Each tracked lint and every name whose allow silences it.
const TRACKED: [(&str, &[&str]); 2] = [
    ("dead_code", &["dead_code", "unused", "warnings"]),
    (
        "too_many_arguments",
        &[
            "clippy::too_many_arguments",
            "clippy::complexity",
            "clippy::all",
            "warnings",
        ],
    ),
];

type Counts = BTreeMap<String, BTreeMap<String, usize>>;

fn listed(source: &str) -> Result<Counts, String> {
    let document: Value =
        serde_json::from_str(source).map_err(|error| format!("{RATCHET_PATH}: {error}"))?;
    let mut out = BTreeMap::new();
    for (file, lints) in required_object(&document["files"], "files")? {
        let mut counts = BTreeMap::new();
        for (lint, count) in required_object(lints, file)? {
            if !TRACKED.iter().any(|(tracked, _)| tracked == lint) {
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
fn silenced(meta: &Meta) -> BTreeSet<&'static str> {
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
        .filter(|(_, aliases)| names.iter().any(|name| aliases.contains(name)))
        .map(|(lint, _)| *lint)
        .collect()
}

fn found(inventory: &BTreeMap<String, Vec<u8>>) -> Result<Counts, String> {
    let mut out: Counts = BTreeMap::new();
    for (file, bytes) in inventory.iter().filter(|(file, _)| in_src(file)) {
        for meta in attributes(bytes).map_err(|error| format!("{file}: {error}"))? {
            for lint in silenced(&meta) {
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
        for (lint, _) in TRACKED {
            let now = found
                .get(file)
                .and_then(|c| c.get(lint))
                .copied()
                .unwrap_or(0);
            let limit = allowed
                .get(file)
                .and_then(|c| c.get(lint))
                .copied()
                .unwrap_or(0);
            if now > limit {
                let remedy = if lint == "dead_code" {
                    "delete the dead code or gate it with the cfg that uses it"
                } else {
                    "pass a parameter struct instead"
                };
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
    let lib = BTreeMap::from([
        ("dead_code".to_owned(), 5),
        ("too_many_arguments".to_owned(), 3),
    ]);
    assert_eq!(
        now,
        BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), lib)])
    );
    assert!(compare(&now, &now).is_empty());

    let lower = BTreeMap::from([(
        "crates/demo/src/lib.rs".to_owned(),
        BTreeMap::from([
            ("dead_code".to_owned(), 5),
            ("too_many_arguments".to_owned(), 1),
        ]),
    )]);
    let grown = compare(&now, &lower);
    assert_eq!(grown.len(), 1);
    assert!(grown[0].contains("over its ratcheted 1; pass a parameter struct"));

    let refused = compare(&now, &BTreeMap::new());
    assert_eq!(refused.len(), 2);

    let higher = BTreeMap::from([(
        "crates/demo/src/lib.rs".to_owned(),
        BTreeMap::from([
            ("dead_code".to_owned(), 6),
            ("too_many_arguments".to_owned(), 3),
        ]),
    )]);
    let stale = compare(&now, &higher);
    assert_eq!(stale.len(), 1);
    assert!(stale[0].contains("below its recorded 6"));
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
