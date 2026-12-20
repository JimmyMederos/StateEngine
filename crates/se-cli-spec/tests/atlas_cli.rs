//! CLI grammar tests for Atlas subcommands.
use se_core::ops::AnyOp;

#[test]
fn bare_atlas_is_help_and_keeps_all_five_typed_queries() -> Result<(), Box<dyn std::error::Error>> {
    let matches = se_cli_spec::cli_command().try_get_matches_from(["se", "atlas"])?;
    let AnyOp::MetaHelp(help) = se_cli_spec::from_matches(&matches)? else {
        panic!("bare atlas is not help")
    };
    assert_eq!(help.path, ["atlas"]);
    for command in ["find", "refs", "impact", "changes", "outline"] {
        let mut args = vec!["se", "atlas", command];
        if command != "changes" {
            args.push("good.js");
        } else {
            args.extend(["--since", "unused-help-cursor"]);
        }
        args.push("--help");
        let matches = se_cli_spec::cli_command().try_get_matches_from(args)?;
        assert_eq!(se_cli_spec::selected_meta(&matches)?.name, "meta.help");
    }
    Ok(())
}

#[test]
fn every_atlas_option_has_help_and_paging_and_explain_say_what_they_do()
-> Result<(), Box<dyn std::error::Error>> {
    let mut cli = se_cli_spec::cli_command();
    let atlas = cli.find_subcommand_mut("atlas").ok_or("no atlas group")?;
    for name in ["find", "inspect", "refs", "impact", "changes", "outline"] {
        let command = atlas.find_subcommand_mut(name).ok_or(name)?;
        for arg in command.get_arguments() {
            let help = arg.get_help().map(ToString::to_string).unwrap_or_default();
            assert!(
                !help.trim().is_empty(),
                "se atlas {name} {} has no help",
                arg.get_id()
            );
        }
    }
    let find = atlas.find_subcommand_mut("find").ok_or("no atlas find")?;
    let help = find.render_long_help().to_string();
    assert!(help.contains("printed after more: --cursor"), "{help}");
    assert!(
        help.contains("signal (definition, source, test, docs)"),
        "{help}"
    );
    Ok(())
}
