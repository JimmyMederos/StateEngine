//! `with_harness_registry!` and `src/harness/registry.json` (read by the
//! harness matrix scripts) must describe the same rows in the same order.
use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    variant: String,
    id: String,
    legacy: Option<(String, String)>,
    title: String,
    selection_title: Option<String>,
    driver: String,
    command: String,
    selection: Selection,
    omit_default_config: bool,
    seed_profile: bool,
    detached_no_approval: bool,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Selection {
    Default,
    Builtin,
    Configured,
}

/// One macro row with every token the consumers see.
#[derive(Debug, PartialEq)]
struct Row {
    variant: String,
    field: String,
    default: String,
    skip: String,
    legacy: Option<(String, String)>,
    id: String,
    title: String,
    selection_title: String,
    driver: String,
    command: String,
    selectable: bool,
    seed_profile: bool,
    detached_no_approval: bool,
}

macro_rules! capture_rows {
    ($($variant:ident $field:ident [$($default:tt)*] [$($skip:tt)*] [$($legacy_id:literal $legacy_variant:literal)?] {
        id: $id:literal, title: $title:literal, selection_title: $selection_title:literal, driver: $driver:literal, command: $command:literal,
        selectable: $selectable:literal, seed_profile: $seed:literal,
        detached_no_approval: $detached:literal
    };)*) => {
        fn macro_rows() -> Vec<Row> {
            vec![$(Row {
                variant: stringify!($variant).to_owned(),
                field: stringify!($field).to_owned(),
                default: stringify!($($default)*).to_owned(),
                skip: stringify!($($skip)*).to_owned(),
                legacy: [$(($legacy_id.to_owned(), $legacy_variant.to_owned()))?].into_iter().next(),
                id: $id.to_owned(),
                title: $title.to_owned(),
                selection_title: $selection_title.to_owned(),
                driver: $driver.to_owned(),
                command: $command.to_owned(),
                selectable: $selectable,
                seed_profile: $seed,
                detached_no_approval: $detached,
            },)*]
        }
    };
}
se_types::with_harness_registry!(capture_rows);

/// The row the registry JSON implies, spelled as the macro must spell it.
fn expected(entry: Entry) -> Row {
    Row {
        variant: entry.variant,
        field: entry.id.clone(),
        default: if entry.selection == Selection::Default {
            "#[default]"
        } else {
            ""
        }
        .to_owned(),
        skip: if entry.omit_default_config {
            "#[serde(skip_serializing_if = \"is_default_provider\")]"
        } else {
            ""
        }
        .to_owned(),
        legacy: entry.legacy,
        selection_title: entry.selection_title.unwrap_or_else(|| entry.title.clone()),
        id: entry.id,
        title: entry.title,
        driver: entry.driver,
        command: entry.command,
        selectable: entry.selection != Selection::Configured,
        seed_profile: entry.seed_profile,
        detached_no_approval: entry.detached_no_approval,
    }
}

#[test]
fn macro_rows_match_registry_json() -> Result<(), Box<dyn std::error::Error>> {
    let entries: Vec<Entry> = serde_json::from_str(include_str!("../src/harness/registry.json"))?;
    let expected: Vec<Row> = entries.into_iter().map(expected).collect();
    assert_eq!(macro_rows(), expected);
    Ok(())
}

#[test]
fn registry_table_follows_macro_rows() {
    let rows = macro_rows();
    assert_eq!(se_types::HARNESS_REGISTRY.len(), rows.len());
    for (registration, row) in se_types::HARNESS_REGISTRY.iter().zip(&rows) {
        assert_eq!(format!("{:?}", registration.provider), row.variant);
        assert_eq!(registration.id, row.id);
        assert_eq!(
            registration.legacy_id,
            row.legacy.as_ref().map(|(id, _)| id.as_str())
        );
        assert_eq!(registration.default_command, row.command);
        assert_eq!(registration.selectable, row.selectable);
    }
    assert_eq!(se_types::Provider::default().id(), "claude");
}
