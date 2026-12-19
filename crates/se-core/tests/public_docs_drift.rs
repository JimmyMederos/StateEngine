//! Drift checks between the public docs and the sources they describe: the
//! saved preset profiles, the harness catalogue, the operation registry and
//! the workspace version. Regenerate the generated `docs/HARNESSES.md` tables
//! with:
//!
//! ```sh
//! SE_DOCS_DRIFT_UPDATE=1 cargo test -p se-core --test public_docs_drift
//! ```

use se_config::config_policy::{Preset, Profile};
use se_core::harness_selection::catalog::presets;
use std::fs;
use std::path::PathBuf;

const UPDATE: &str = "SE_DOCS_DRIFT_UPDATE";
const PRESETS: [Preset; 3] = [Preset::Locked, Preset::Default, Preset::Full];

fn read(relative: &str) -> (PathBuf, String) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    (path, text)
}

/// A serde unit variant's wire name, such as `read-only` or `acp-stdio`.
fn wire_name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        other => panic!("expected a unit variant name, found {other:?}"),
    }
}

fn preset_profiles_table() -> String {
    let mut out = String::from(
        "| `se init --preset` | `sandbox` | `bypass` | `network` |\n| --- | --- | --- | --- |\n",
    );
    for preset in PRESETS {
        let profile = Profile::for_preset(preset);
        out.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` |\n",
            preset.name(),
            wire_name(&profile.sandbox),
            profile.bypass,
            profile.network
        ));
    }
    out
}

fn harness_presets_table() -> String {
    let catalogue = presets().unwrap_or_else(|e| panic!("harness catalogue: {e}"));
    let mut out = String::from(
        "| `--harness` | Harness | Driver | `locked` | `default` | `full` |\n| --- | --- | --- | --- | --- | --- |\n",
    );
    for (name, preset) in catalogue {
        let permissions = &preset.descriptor.permissions;
        for profile in permissions.keys() {
            assert!(
                PRESETS.iter().any(|p| p.name() == profile),
                "catalogue harness {name} maps {profile:?}, which is not a built-in preset"
            );
        }
        let cells: Vec<&str> = PRESETS
            .iter()
            .map(|p| {
                if permissions.contains_key(p.name()) {
                    "yes"
                } else {
                    "no"
                }
            })
            .collect();
        out.push_str(&format!(
            "| `{name}` | {} | `{}` | {} |\n",
            preset.title,
            wire_name(&preset.descriptor.driver),
            cells.join(" | ")
        ));
    }
    out
}

/// Compare (or, with `SE_DOCS_DRIFT_UPDATE`, rewrite) one generated block.
fn check_block(relative: &str, name: &str, body: &str) {
    let begin = format!("<!-- BEGIN GENERATED: {name} (do not edit between the markers) -->");
    let end = format!("<!-- END GENERATED: {name} -->");
    let (path, md) = read(relative);
    let mut block = format!("{begin}\n{body}{end}");
    if md.contains("\r\n") {
        block = block.replace('\n', "\r\n");
    }
    let start = md
        .find(&begin)
        .unwrap_or_else(|| panic!("{relative} is missing the generated {name} block"));
    let stop = md[start..]
        .find(&end)
        .map(|offset| start + offset + end.len())
        .unwrap_or_else(|| panic!("{relative} is missing the END marker of {name}"));
    if std::env::var_os(UPDATE).is_some() {
        fs::write(&path, format!("{}{block}{}", &md[..start], &md[stop..]))
            .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        return;
    }
    assert_eq!(
        &md[start..stop],
        block,
        "{relative} {name} table drifted from source; regenerate with {UPDATE}=1 cargo test -p se-core --test public_docs_drift"
    );
}

/// Every number written directly before `label`, such as `41` in `**41 MCP tools**`.
fn counts_before(text: &str, label: &str) -> Vec<usize> {
    text.match_indices(label)
        .filter_map(|(at, _)| {
            let before = text[..at].trim_end_matches('*');
            let digits = before.len() - before.trim_end_matches(|c: char| c.is_ascii_digit()).len();
            before[before.len() - digits..].parse().ok()
        })
        .collect()
}

#[test]
fn harnesses_doc_preset_tables_match_source() {
    check_block(
        "docs/HARNESSES.md",
        "preset-profiles",
        &preset_profiles_table(),
    );
    check_block(
        "docs/HARNESSES.md",
        "harness-presets",
        &harness_presets_table(),
    );
}

#[test]
fn readme_names_every_catalogue_harness() {
    let (_, readme) = read("README.md");
    let catalogue = presets().unwrap_or_else(|e| panic!("harness catalogue: {e}"));
    let missing: Vec<&str> = catalogue
        .values()
        .map(|preset| preset.title.as_str())
        .filter(|title| !readme.contains(&format!("**{title}**")))
        .collect();
    assert!(
        missing.is_empty(),
        "README.md does not name these catalogue harnesses in bold: {missing:?}"
    );
}

#[test]
fn readme_version_matches_the_workspace() {
    let (_, readme) = read("README.md");
    let version = env!("CARGO_PKG_VERSION");
    let named: Vec<&str> = readme
        .match_indices("`v")
        .filter_map(|(at, _)| {
            let rest = &readme[at + 2..];
            let len = rest
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(rest.len());
            let candidate = &rest[..len];
            (candidate.split('.').count() == 3 && rest[len..].starts_with('`')).then_some(candidate)
        })
        .collect();
    assert!(!named.is_empty(), "README.md names no `vX.Y.Z` release");
    assert!(
        named.iter().all(|named| *named == version),
        "README.md names releases {named:?}; the workspace version is {version}"
    );
}

#[test]
fn readme_counts_match_the_ops_inventory() {
    let (_, ops) = read("docs/OPS.md");
    let line = ops
        .lines()
        .find(|line| line.starts_with("Registered: "))
        .unwrap_or_else(|| panic!("docs/OPS.md lost its generated Registered: line"));
    let operations = counts_before(line, " operations (");
    let tools = counts_before(line, " MCP tools (");
    assert_eq!((operations.len(), tools.len()), (1, 1), "{line}");
    let (_, readme) = read("README.md");
    let expected_ops = operations[0];
    let expected_tools = tools[0];
    for (label, expected) in [
        (" registered operations", expected_ops),
        (" MCP tools", expected_tools),
    ] {
        let named = counts_before(&readme, label);
        assert_eq!(
            named.len(),
            2,
            "README.md should state{label} in both the overview and the docs/OPS.md table (found {named:?})"
        );
        assert!(
            named.iter().all(|count| *count == expected),
            "README.md counts{label} as {named:?}; docs/OPS.md registers {expected}"
        );
    }
    // Catch any alternate phrasing such as "68 CLI/core operations" or "68 operations".
    for (at, _) in readme.match_indices(" operations") {
        let prefix = readme[..at].trim_end();
        let tokens: Vec<&str> = prefix.split_whitespace().rev().take(3).collect();
        if let Some(count) = tokens.iter().find_map(|tok| {
            tok.trim_matches(|c: char| !c.is_ascii_digit())
                .parse::<usize>()
                .ok()
        }) {
            assert_eq!(
                count, expected_ops,
                "README.md mentions {count} operations near `{prefix}`; docs/OPS.md registers {expected_ops}"
            );
        }
    }
}
