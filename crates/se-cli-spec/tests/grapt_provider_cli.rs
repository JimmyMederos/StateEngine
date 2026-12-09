//! `--provider grapt` is canonical; the pre-rename `secode` name still decodes
//! to the same provider so existing scripts keep working.
use se_core::ops::AnyOp;
use se_types::Provider;

type Check = Result<(), Box<dyn std::error::Error>>;

fn created_provider(name: &str) -> Result<Option<Provider>, Box<dyn std::error::Error>> {
    let matches = se_cli_spec::cli_command().try_get_matches_from([
        "se",
        "--key",
        "synthetic-create",
        "agent",
        "add",
        "worker",
        "--provider",
        name,
    ])?;
    match se_cli_spec::from_matches(&matches)? {
        AnyOp::AgentCreate(create) => Ok(create.provider),
        other => Err(format!("agent add decoded as {other:?}").into()),
    }
}

#[test]
fn canonical_and_legacy_provider_names_decode_to_grapt() -> Check {
    assert_eq!(created_provider("grapt")?, Some(Provider::Grapt));
    assert_eq!(created_provider("secode")?, Some(Provider::Grapt));
    assert!(created_provider("se-code").is_err());
    Ok(())
}
