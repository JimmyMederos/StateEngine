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
    for name in [
        "find", "inspect", "refs", "impact", "changes", "outline", "trace", "callers", "calls",
    ] {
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

fn decode(args: &[&str]) -> Result<AnyOp, Box<dyn std::error::Error>> {
    let matches = se_cli_spec::cli_command().try_get_matches_from(args)?;
    Ok(se_cli_spec::from_matches(&matches)?)
}

#[test]
fn impact_reads_a_diff_and_refuses_one_beside_a_target() -> Result<(), Box<dyn std::error::Error>> {
    let AnyOp::AtlasImpact(bare) = decode(&["se", "atlas", "impact", "--diff"])? else {
        panic!("not an impact")
    };
    assert_eq!((bare.target, bare.diff.as_deref()), (None, Some("HEAD")));
    let AnyOp::AtlasImpact(based) = decode(&["se", "atlas", "impact", "--diff", "main"])? else {
        panic!("not an impact")
    };
    assert_eq!(based.diff.as_deref(), Some("main"));
    let refused = decode(&["se", "atlas", "impact", "alpha", "--diff"])
        .err()
        .ok_or("a target beside --diff was accepted")?;
    assert!(refused.to_string().contains("not both"), "{refused}");
    assert!(decode(&["se", "atlas", "impact"]).is_err());
    // Only an omitted base means HEAD; an empty one is refused, not guessed.
    let empty = decode(&["se", "atlas", "impact", "--diff", ""])
        .err()
        .ok_or("an empty diff base was accepted")?;
    assert!(empty.to_string().contains("non-empty"), "{empty}");
    Ok(())
}

#[test]
fn unpaged_answers_refuse_a_cursor() -> Result<(), Box<dyn std::error::Error>> {
    for args in [
        &["se", "atlas", "outline", "src/lib.rs", "--cursor", "r1_20-"][..],
        &["se", "atlas", "impact", "alpha", "--cursor", "r1_20-"],
        &[
            "se",
            "atlas",
            "inspect",
            "alpha",
            "--section",
            "outline",
            "--cursor",
            "r1_20-",
        ],
        &[
            "se",
            "atlas",
            "inspect",
            "alpha",
            "--section",
            "impact",
            "--cursor",
            "r1_20-",
        ],
    ] {
        let refused = decode(args)
            .err()
            .ok_or_else(|| format!("{args:?} accepted a cursor it would ignore"))?;
        assert!(refused.to_string().contains("refs"), "{refused}");
    }
    for section in ["refs", "changes"] {
        decode(&[
            "se",
            "atlas",
            "inspect",
            "alpha",
            "--section",
            section,
            "--cursor",
            "r1_20-",
        ])?;
    }
    Ok(())
}

#[test]
fn inspect_pages_one_section_and_map_takes_no_paging() -> Result<(), Box<dyn std::error::Error>> {
    let AnyOp::AtlasInspect(input) = decode(&[
        "se",
        "atlas",
        "inspect",
        "alpha",
        "--section",
        "refs",
        "--cursor",
        "r1_20-",
        "--no-body",
    ])?
    else {
        panic!("not an inspect")
    };
    assert!(input.section.is_some() && !input.include_body);
    assert!(decode(&["se", "atlas", "inspect", "alpha", "--cursor", "r1_20-"]).is_err());
    assert!(matches!(
        decode(&["se", "atlas", "map"])?,
        AnyOp::AtlasMap(_)
    ));
    assert!(decode(&["se", "atlas", "map", "--limit", "3"]).is_err());
    let matches =
        se_cli_spec::cli_command().try_get_matches_from(["se", "atlas", "map", "--help"])?;
    assert_eq!(se_cli_spec::selected_meta(&matches)?.name, "meta.help");
    Ok(())
}

#[test]
fn any_language_name_is_accepted_and_keeps_its_wire_spelling()
-> Result<(), Box<dyn std::error::Error>> {
    use se_types::code::Language;
    let matches = se_cli_spec::cli_command().try_get_matches_from([
        "se",
        "atlas",
        "find",
        "Serve",
        "--language",
        "Ruby",
        "--language",
        "c++",
        "--language",
        "rust",
    ])?;
    let se_core::ops::AnyOp::AtlasFind(input) = se_cli_spec::from_matches(&matches)? else {
        return Err("expected AtlasFind".into());
    };
    let wire = serde_json::to_string(&input.languages)?;
    assert_eq!(wire, r#"["ruby","c++","Rust"]"#);
    assert_eq!(
        serde_json::from_str::<Vec<Language>>(&wire)?,
        input.languages
    );
    for wrong in ["", "two words", "../etc"] {
        assert!(Language::parse(wrong).is_err(), "{wrong:?}");
    }
    Ok(())
}

#[test]
fn language_go_is_accepted_by_atlas_find() -> Result<(), Box<dyn std::error::Error>> {
    let matches = se_cli_spec::cli_command().try_get_matches_from([
        "se",
        "atlas",
        "find",
        "Serve",
        "--language",
        "go",
    ])?;
    let op = se_cli_spec::from_matches(&matches)?;
    let se_core::ops::AnyOp::AtlasFind(input) = op else {
        return Err(format!("expected AtlasFind, got {op:?}").into());
    };
    assert_eq!(input.languages, vec![se_types::code::Language::Go]);
    Ok(())
}

fn ask(args: &[&str]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    use se_types::code::AtlasText as _;
    let args = se_cli_spec::spell_out_question(args.iter().map(Into::into).collect());
    let matches = se_cli_spec::cli_command().try_get_matches_from(args)?;
    let AnyOp::AtlasAsk(input) = se_cli_spec::from_matches(&matches)? else {
        return Err("not a question".into());
    };
    let texts = input.query.as_slice().iter();
    Ok(texts.map(|text| text.as_str().to_owned()).collect())
}

#[test]
fn a_question_needs_no_subcommand() -> Result<(), Box<dyn std::error::Error>> {
    for (args, wanted) in [
        (&["se", "atlas", "parse_config"][..], &["parse_config"][..]),
        (
            &["se", "atlas", "parse_config", "Store::open"],
            &["parse_config", "Store::open"],
        ),
        (
            &["se", "--home", "atlas", "atlas", "--json", "src/lib.rs:4"],
            &["src/lib.rs:4"],
        ),
        (
            &["se", "atlas", "--budget", "9000", "retry after a timeout"],
            &["retry after a timeout"],
        ),
        (
            &["se", "atlas", "where", "is", "the", "map", "built"],
            &["where is the map built"],
        ),
        (
            &["se", "atlas", "--section", "refs", "parse_config"],
            &["parse_config"],
        ),
        (
            &["se", "atlas", "callers", "of", "parse_config"],
            &["callers of parse_config"],
        ),
        (
            &["se", "atlas", "trace", "from", "main", "to", "run"],
            &["trace from main to run"],
        ),
        (&["se", "atlas", "search", "retry loop"], &["retry loop"]),
        (&["se", "atlas", "search"], &["search"]),
        (&["se", "atlas", "ask", "map"], &["map"]),
        (&["se", "atlas", "--", "map"], &["map"]),
    ] {
        assert_eq!(ask(args)?, wanted, "{args:?}");
    }
    let nine = [
        "se", "atlas", "a1", "b1", "c1", "d1", "e1", "f1", "g1", "h1", "i1",
    ];
    let refused = ask(&nine).err().ok_or("nine questions were accepted")?;
    assert!(
        refused.to_string().contains("1 to 8 questions"),
        "{refused}"
    );
    Ok(())
}

#[test]
fn subcommands_and_bare_help_keep_their_meaning() {
    for args in [
        &["se", "atlas"][..],
        &["se", "atlas", "--json"],
        &["se", "atlas", "map"],
        &["se", "atlas", "--json", "find", "alpha"],
        &["se", "status"],
        &["se", "msg", "send", "atlas", "parse_config"],
    ] {
        let given: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        assert_eq!(se_cli_spec::spell_out_question(given.clone()), given);
    }
}

#[test]
fn the_three_trace_commands_name_their_ends() -> Result<(), Box<dyn std::error::Error>> {
    let AnyOp::AtlasTrace(way) = decode(&["se", "atlas", "trace", "main", "Store::open"])? else {
        panic!("not a trace")
    };
    assert!(way.from.is_some() && way.to.is_some() && way.depth.is_none());
    let AnyOp::AtlasCallers(callers) =
        decode(&["se", "atlas", "callers", "Store::open", "--depth", "3"])?
    else {
        panic!("not callers")
    };
    assert_eq!(callers.depth, Some(3));
    let AnyOp::AtlasCalls(calls) = decode(&["se", "atlas", "calls", "src/main.rs:4"])? else {
        panic!("not calls")
    };
    assert_eq!(calls.depth, None);
    for refused in [
        &["se", "atlas", "trace", "main"][..],
        &["se", "atlas", "callers", "main", "--depth", "9"],
        &["se", "atlas", "callers", "main", "--cursor", "abc"],
        &["se", "atlas", "calls"],
    ] {
        assert!(decode(refused).is_err(), "{refused:?} was accepted");
    }
    Ok(())
}

/// Protects: a file and a name in it reach every command as typed, and a trace
/// with one end says which command takes one.
#[test]
fn a_file_and_name_is_a_target_and_one_end_is_no_trace() -> Result<(), Box<dyn std::error::Error>> {
    let AnyOp::AtlasOutline(outline) = decode(&["se", "atlas", "outline", "store.rs:open"])? else {
        return Err("not an outline".into());
    };
    assert_eq!(serde_json::to_value(outline)?["path"], "store.rs:open");
    for command in ["inspect", "refs", "impact", "callers", "calls"] {
        let op = decode(&["se", "atlas", command, "store.rs:open"])?;
        let input = &serde_json::to_value(op)?["input"];
        assert_eq!(input["target"]["Auto"], "store.rs:open", "{command}");
    }
    let matches = se_cli_spec::cli_command().try_get_matches_from([
        "se",
        "atlas",
        "trace",
        "store.rs:open",
    ])?;
    let Err(error) = se_cli_spec::from_matches(&matches) else {
        return Err("a trace with one end was accepted".into());
    };
    let next = error.body.remedy(&se_types::RenderCx::default())?.text;
    assert!(next.contains("se atlas callers NAME"), "{next}");
    assert!(next.contains("se atlas calls NAME"), "{next}");
    Ok(())
}
