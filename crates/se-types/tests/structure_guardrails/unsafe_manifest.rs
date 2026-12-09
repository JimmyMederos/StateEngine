//! `unsafe` is quarantined to eight FFI crates. The workspace forbids
//! `unsafe_code`; only the crates named here keep their own lint table, allow
//! it, and deny undocumented unsafe blocks. Every other workspace member
//! inherits the workspace lints unchanged, so a ninth crate cannot opt out by
//! editing its manifest, and a quarantined crate cannot drop the documentation
//! rule or the panic lints the rest of the workspace inherits.
use super::*;

const QUARANTINED: [&str; 8] = [
    "se-local-socket",
    "se-native-ipc",
    "se-native-path",
    "se-native-proc",
    "se-source-watch",
    "se-state-files",
    "se-uninstall",
    "se-windows-ipc-client",
];
/// Lints a quarantined crate restates at `deny`, since it does not inherit them.
const DENIED: [&str; 4] = [
    "undocumented_unsafe_blocks",
    "unwrap_used",
    "expect_used",
    "unreachable",
];

fn table<'a>(value: &'a toml::Value, keys: &[&str]) -> Option<&'a toml::Table> {
    keys.iter()
        .try_fold(value, |value, key| value.get(key))
        .and_then(toml::Value::as_table)
}

fn level<'a>(value: &'a toml::Value, keys: &[&str], lint: &str) -> Option<&'a str> {
    table(value, keys)?.get(lint)?.as_str()
}

/// The problems in one member manifest, named by crate.
fn member_problems(name: &str, manifest: &toml::Value) -> Vec<String> {
    let lints = manifest.get("lints");
    let inherits = lints
        .and_then(|lints| lints.get("workspace"))
        .and_then(toml::Value::as_bool)
        == Some(true);
    if !QUARANTINED.contains(&name) {
        let only_inherits = lints
            .and_then(toml::Value::as_table)
            .is_some_and(|table| table.len() == 1);
        return if inherits && only_inherits {
            Vec::new()
        } else {
            vec![format!(
                "{name}: must inherit the workspace lints with exactly `[lints] workspace = true`; unsafe code is quarantined to {QUARANTINED:?}"
            )]
        };
    }
    let mut problems = Vec::new();
    if inherits {
        problems.push(format!(
            "{name}: a quarantined crate keeps its own lint table; `workspace = true` would forbid its documented unsafe code"
        ));
    }
    if level(manifest, &["lints", "rust"], "unsafe_code") != Some("allow") {
        problems.push(format!(
            "{name}: a quarantined crate sets `unsafe_code = \"allow\"` under [lints.rust]"
        ));
    }
    for lint in DENIED {
        if level(manifest, &["lints", "clippy"], lint) != Some("deny") {
            problems.push(format!(
                "{name}: a quarantined crate sets `{lint} = \"deny\"` under [lints.clippy]"
            ));
        }
    }
    problems
}

/// The workspace forbids unsafe code and every member is checked by name.
fn workspace_problems(root: &toml::Value, members: &BTreeMap<String, toml::Value>) -> Vec<String> {
    let mut problems = Vec::new();
    if level(root, &["workspace", "lints", "rust"], "unsafe_code") != Some("forbid") {
        problems.push(
            "Cargo.toml: [workspace.lints.rust] must keep `unsafe_code = \"forbid\"`".to_owned(),
        );
    }
    for name in QUARANTINED {
        if !members.contains_key(name) {
            problems.push(format!(
                "{name}: quarantined crate is not a workspace member; remove it from the list"
            ));
        }
    }
    for (name, manifest) in members {
        problems.extend(member_problems(name, manifest));
    }
    problems
}

fn parse(path: &Path) -> Result<toml::Value, Box<dyn Error>> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?)
}

#[test]
fn only_the_eight_quarantined_crates_allow_unsafe_code() -> Result<(), Box<dyn Error>> {
    let root_dir = workspace_root();
    let root = parse(&root_dir.join("Cargo.toml"))?;
    let listed = root
        .get("workspace")
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array)
        .ok_or("Cargo.toml: [workspace] members is not an array")?;
    let mut members = BTreeMap::new();
    for member in listed {
        let member = member
            .as_str()
            .ok_or("a workspace member is not a string")?;
        let manifest = parse(&root_dir.join(member).join("Cargo.toml"))?;
        let name = manifest
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
            .ok_or_else(|| format!("{member}: package name is missing"))?
            .to_owned();
        members.insert(name, manifest);
    }
    let problems = workspace_problems(&root, &members);
    if problems.is_empty() {
        return Ok(());
    }
    Err(problems.join("\n").into())
}

#[test]
fn a_ninth_crate_or_a_weakened_quarantine_is_refused() -> Result<(), Box<dyn Error>> {
    let root: toml::Value = toml::from_str("[workspace.lints.rust]\nunsafe_code = \"forbid\"\n")?;
    let inherited: toml::Value = toml::from_str("[lints]\nworkspace = true\n")?;
    let quarantined: toml::Value = toml::from_str(
        "[lints.rust]\nunsafe_code = \"allow\"\n[lints.clippy]\nundocumented_unsafe_blocks = \"deny\"\nunwrap_used = \"deny\"\nexpect_used = \"deny\"\nunreachable = \"deny\"\n",
    )?;
    let mut members: BTreeMap<String, toml::Value> = QUARANTINED
        .iter()
        .map(|name| ((*name).to_owned(), quarantined.clone()))
        .collect();
    members.insert("se-demo".into(), inherited.clone());
    assert!(workspace_problems(&root, &members).is_empty());

    // A ninth crate with its own unsafe allowance.
    let mut ninth = members.clone();
    ninth.insert("se-demo".into(), quarantined.clone());
    let refused = workspace_problems(&root, &ninth);
    assert_eq!(refused.len(), 1);
    assert!(refused[0].starts_with("se-demo: must inherit"));

    // A crate that inherits but also overrides a lint table.
    let mut mixed = members.clone();
    let overriding: toml::Value =
        toml::from_str("[lints]\nworkspace = true\n[lints.rust]\nunsafe_code = \"allow\"\n")?;
    mixed.insert("se-demo".into(), overriding);
    assert_eq!(workspace_problems(&root, &mixed).len(), 1);

    // A quarantined crate that drops the documentation rule.
    let mut weakened = members.clone();
    let undocumented: toml::Value = toml::from_str("[lints.rust]\nunsafe_code = \"allow\"\n")?;
    weakened.insert("se-native-ipc".into(), undocumented);
    let refused = workspace_problems(&root, &weakened);
    assert_eq!(refused.len(), DENIED.len());
    assert!(refused.iter().all(|p| p.starts_with("se-native-ipc:")));

    // The workspace forbid itself, and a quarantined crate that left.
    let permissive: toml::Value =
        toml::from_str("[workspace.lints.rust]\nunsafe_code = \"deny\"\n")?;
    let mut gone = members.clone();
    gone.remove("se-uninstall");
    let refused = workspace_problems(&permissive, &gone);
    assert_eq!(refused.len(), 2);
    Ok(())
}
