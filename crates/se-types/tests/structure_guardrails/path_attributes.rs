//! A `#[path]` that leaves its own directory mounts code the module tree does
//! not own: production code reached from a sibling folder (`../rebind/x.rs`)
//! or test code laundered out of a budgeted module (`../tests/support/x.rs`).
//! The sites under `src/` today are listed in `path-attr-ratchet.json` and the
//! list may only shrink: a new escaping `#[path]` is refused, and a listed site
//! that no longer exists is a stale entry that must be deleted.
use super::attributes::{Meta, attributes};
use super::*;

const RATCHET: &str = include_str!("../path-attr-ratchet.json");
const RATCHET_PATH: &str = "crates/se-types/tests/path-attr-ratchet.json";
const UNREADABLE: &str = "<non-literal path>";

type Sites = BTreeMap<String, Vec<String>>;

fn listed(source: &str) -> Result<Sites, String> {
    let document: Value =
        serde_json::from_str(source).map_err(|error| format!("{RATCHET_PATH}: {error}"))?;
    let files = required_object(&document["sites"], "sites")?;
    let mut out = BTreeMap::new();
    for (file, targets) in files {
        let mut targets = required_array(targets, file)?
            .iter()
            .map(|target| required_str(target, file))
            .collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            return Err(format!("{RATCHET_PATH}: {file} lists no sites; delete it"));
        }
        targets.sort();
        out.insert(file.clone(), targets);
    }
    Ok(out)
}

/// A target leaves the declaring directory when any component is `..` or it
/// is absolute; an unreadable value counts too, since it cannot be checked.
fn escapes(target: &str) -> bool {
    target == UNREADABLE
        || target.starts_with(['/', '\\'])
        || target.contains(':')
        || target.split(['/', '\\']).any(|component| component == "..")
}

/// Every escaping `#[path]` target per `src/` file, sorted.
fn found(inventory: &BTreeMap<String, Vec<u8>>) -> Result<Sites, String> {
    let mut out = BTreeMap::new();
    for (file, bytes) in inventory.iter().filter(|(file, _)| in_src(file)) {
        let mut targets: Vec<String> = attributes(bytes)
            .map_err(|error| format!("{file}: {error}"))?
            .into_iter()
            .filter_map(|meta| match meta {
                Meta::NameValue(name, value) if name == "path" => {
                    Some(value.unwrap_or_else(|| UNREADABLE.to_owned()))
                }
                _ => None,
            })
            .filter(|target| escapes(target))
            .collect();
        if !targets.is_empty() {
            targets.sort();
            out.insert(file.clone(), targets);
        }
    }
    Ok(out)
}

/// Removes each `listed` occurrence from `now` once; what is left is new.
fn surplus(now: &[String], listed: &[String]) -> Vec<String> {
    let mut remaining = listed.to_vec();
    now.iter()
        .filter(
            |target| match remaining.iter().position(|seen| seen == *target) {
                Some(index) => {
                    remaining.swap_remove(index);
                    false
                }
                None => true,
            },
        )
        .cloned()
        .collect()
}

fn compare(found: &Sites, allowed: &Sites) -> Vec<String> {
    let empty = Vec::new();
    let mut problems = Vec::new();
    for (file, targets) in found {
        for target in surplus(targets, allowed.get(file).unwrap_or(&empty)) {
            problems.push(format!(
                "{file}: new #[path = \"{target}\"] leaves its directory; declare the module where it lives (a test helper belongs in a crate or a mod of its own)"
            ));
        }
    }
    for (file, targets) in allowed {
        for target in surplus(targets, found.get(file).unwrap_or(&empty)) {
            problems.push(format!(
                "{file}: #[path = \"{target}\"] is gone; delete it from {RATCHET_PATH}"
            ));
        }
    }
    problems
}

#[test]
fn escaping_path_attributes_only_shrink() -> Result<(), Box<dyn Error>> {
    let inventory = rust_source_inventory(&workspace_root())?;
    let problems = compare(&found(&inventory)?, &listed(RATCHET)?);
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

#[test]
fn new_and_stale_escaping_paths_are_refused() -> Result<(), Box<dyn Error>> {
    let inventory = BTreeMap::from([
        (
            "crates/demo/src/lib.rs".to_owned(),
            br#"
#[path = "inner/kept.rs"] mod kept;
#[cfg(test)]
#[path = "../tests/support/fixture.rs"]
mod fixture;
#[cfg_attr(windows, path = "../platform/windows.rs")]
mod platform;
"#
            .to_vec(),
        ),
        (
            "crates/demo/tests/suite.rs".to_owned(),
            br#"#[path = "../src/outside.rs"] mod outside;"#.to_vec(),
        ),
    ]);
    let now = found(&inventory)?;
    let lib = vec![
        "../platform/windows.rs".to_owned(),
        "../tests/support/fixture.rs".to_owned(),
    ];
    assert_eq!(
        now,
        BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), lib.clone())])
    );
    assert!(compare(&now, &now).is_empty());

    let fewer = BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), lib[..1].to_vec())]);
    let added = compare(&now, &fewer);
    assert_eq!(added.len(), 1);
    assert!(added[0].contains("new #[path = \"../tests/support/fixture.rs\"]"));

    let stale = BTreeMap::from([(
        "crates/demo/src/lib.rs".to_owned(),
        [lib.clone(), lib[..1].to_vec()].concat(),
    )]);
    let gone = compare(&now, &stale);
    assert_eq!(gone.len(), 1);
    assert!(gone[0].contains("is gone; delete it"));
    Ok(())
}

#[test]
fn only_targets_outside_the_directory_escape() {
    assert!(escapes("../x.rs"));
    assert!(escapes("a/../../x.rs"));
    assert!(escapes("..\\x.rs"));
    assert!(escapes("/abs/x.rs"));
    assert!(escapes("C:/x.rs"));
    assert!(escapes(UNREADABLE));
    assert!(!escapes("x.rs"));
    assert!(!escapes("inner/x.rs"));
    assert!(!escapes("a..b.rs"));
}

#[test]
fn escaped_spellings_of_an_escaping_path_are_refused() -> Result<(), Box<dyn Error>> {
    let source = b"
#[path = \"\\x2e\\x2e/hex.rs\"] mod hex;
#[path = \".\\x2e/half.rs\"] mod half;
#[path = \"\\u{2e}\\u{2e}/unicode.rs\"] mod unicode;
#[path = \".\\\n        ./continued.rs\"] mod continued;
#[cfg_attr(unix, r#path = \"\\u{2E}./raw_name.rs\")] mod raw_name;
#[path = concat!(\"..\", \"/macro.rs\")] mod unreadable;
#[path = \"inner\\x2fstays.rs\"] mod stays;
";
    let inventory = BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), source.to_vec())]);
    let mut expected = vec![
        "../hex.rs".to_owned(),
        "../half.rs".to_owned(),
        "../unicode.rs".to_owned(),
        "../continued.rs".to_owned(),
        "../raw_name.rs".to_owned(),
        UNREADABLE.to_owned(),
    ];
    expected.sort();
    let now = found(&inventory)?;
    assert_eq!(
        now,
        BTreeMap::from([("crates/demo/src/lib.rs".to_owned(), expected)])
    );
    assert_eq!(compare(&now, &BTreeMap::new()).len(), 6);

    let unlexable = BTreeMap::from([(
        "crates/demo/src/lib.rs".to_owned(),
        br#"#[path = "\q/unclean.rs"] mod unclean;"#.to_vec(),
    )]);
    assert!(found(&unlexable).is_err_and(|error| error.contains("crates/demo/src/lib.rs")));
    Ok(())
}
