//! Human CLI selectors become the same bounded inputs used by MCP.
use super::*;
use se_types::code::*;
use std::ffi::OsString;

/// What `se atlas` alone explains: the one form most questions need.
const ASKING: &str = "\
Ask about this project's code: a name, a path, path:line, \"exact text\", a regex, or a few words describing it.

  se atlas parse_config                its source, the lines that use it, its tests
  se atlas src/config.rs:120           the code at a line
  se atlas \"retry after a timeout\"     code that does this, best match first
  se atlas \"how does main reach save\"  the calls from one function to another
  se atlas parse_config Store::open    several questions in one answer
  se atlas impact --diff               after an edit: leftovers, callers, tests

Each part of an answer is complete unless that part says more, partial, cut or not read, so it needs no grep check.";

/// Flags of `se` and `se atlas` whose value is the next argument.
const VALUED: [&str; 10] = [
    "--as",
    "--home",
    "--project",
    "-p",
    "--key",
    "--root",
    "--budget",
    "--cursor",
    "--limit",
    "--section",
];

/// The `se atlas` group: a question needs no subcommand.
pub(super) fn group(c: Command) -> Command {
    c.long_about(ASKING)
        .override_usage("se atlas <QUESTION>...\n       se atlas <COMMAND> [OPTIONS]")
}

/// `se atlas QUESTION...` as `se atlas ask QUESTION...`. A subcommand's own
/// name keeps its meaning, and `se atlas` alone still shows help.
pub fn spell_out_question(mut args: Vec<OsString>) -> Vec<OsString> {
    let Some(atlas) = word(&args, 1).filter(|at| args[*at] == "atlas") else {
        return args;
    };
    let Some(first) = word(&args, atlas + 1) else {
        return args;
    };
    let named = |name: &OsString| {
        CATALOGUE.iter().any(|meta| {
            matches!(meta.cli, CliExposure::Leaf { path: ["atlas", leaf], .. } if name == *leaf)
        })
    };
    let quoted = args.get(first - 1).is_some_and(|before| before == "--");
    // A habit from other tools; alone, the word is itself the question.
    let habit = args[first] == "search" || args[first] == "grep";
    // `callers of NAME` and `trace from A to B` are questions as they stand.
    let phrase = ["callers", "calls", "trace"]
        .iter()
        .any(|word| args[first] == *word)
        && word(&args, first + 1).is_some_and(|next| args[next] == "of" || args[next] == "from");
    if quoted {
        args.insert(atlas + 1, "ask".into());
    } else if args[first] == "help" {
        args.remove(first);
    } else if habit && word(&args, first + 1).is_some() {
        args[first] = "ask".into();
    } else if !named(&args[first]) || phrase {
        args.insert(atlas + 1, "ask".into());
    }
    args
}

fn section_arg() -> Arg {
    value("section")
        .value_parser(["outline", "refs", "impact", "changes"])
        .help("Answer one section alone; with --cursor, continue refs or changes")
}

fn section(m: &ArgMatches) -> Result<Option<InspectSection>> {
    text(m, "section").map(|s| parse("section", &s)).transpose()
}

/// The first argument from `start` that is neither a flag nor a flag's value.
fn word(args: &[OsString], start: usize) -> Option<usize> {
    let mut at = start;
    while let Some(arg) = args.get(at) {
        match arg.to_str() {
            Some("--") => return args.get(at + 1).map(|_| at + 1),
            Some(flag) if VALUED.contains(&flag) => at += 2,
            Some(flag) if flag.len() > 1 && flag.starts_with('-') => at += 1,
            _ => return Some(at),
        }
    }
    None
}
fn root(c: Command, remote: bool) -> Command {
    let budget_help = if remote {
        "Most bytes in the answer, 1024..49152 (inspect requires 8192..49152)"
    } else {
        "Most bytes in the answer, 1024..262144 (inspect requires 8192..262144)"
    };
    c.arg(value("root").help("Registered worktree ID when the project has several"))
        .arg(value("budget").default_value("16384").help(budget_help))
        .arg(
            toggle("require_complete")
                .long("require-complete")
                .help("Exit 2 when the answer is incomplete or stale, even with hits; a find page of guesses from a description counts as incomplete"),
        )
}
fn common(c: Command, remote: bool) -> Command {
    root(c, remote)
        .arg(value("cursor").help("Continue with the token a previous find, refs or changes page printed after more: --cursor (inspect takes it only with --section refs or changes)"))
        .arg(value("limit").help(
            "Page size; find 20 (8 for guesses from a description), refs/impact/changes 50, outline 300; inspect caps each section",
        ))
        .arg(toggle("explain").help(
            "For find, show each hit's signal (definition, source, test, docs) and match evidence, and the rank order",
        ))
}
fn scoped(c: Command) -> Command {
    c.arg(
        value("in")
            .action(ArgAction::Append)
            .help("Registered relative path; repeat up to 32 times"),
    )
    .arg(
        value("language").action(ArgAction::Append).help(
            "Keep only files in this language, such as rust, ruby or c++; repeat for several",
        ),
    )
}
const TARGET: &str = "A symbol name, path::name, path or path:line, where the end of a path is enough; --file or --symbol-id reads it as that";
fn targeted(c: Command) -> Command {
    c.arg(positional("target", 1, false).help(TARGET))
        .arg(value("path").help("File that defines the symbol, or holds the --line position"))
        .arg(value("container").help("Enclosing type or module that narrows the symbol name"))
        .arg(
            value("kind")
                .help("Symbol kind, e.g. Struct or Namespace")
                .value_parser([
                    "Module",
                    "Namespace",
                    "Class",
                    "Interface",
                    "Trait",
                    "Struct",
                    "Enum",
                    "TypeAlias",
                    "Function",
                    "Method",
                    "Constant",
                    "Static",
                    "Variable",
                    "Parameter",
                    "Field",
                    "EnumVariant",
                    "Macro",
                ])
                .conflicts_with_all(["file", "symbol_id"]),
        )
        .arg(
            value("line")
                .requires("path")
                .help("1-based line: the definition's start with a name, else a position"),
        )
        .arg(
            value("column")
                .requires("line")
                .default_value("0")
                .help("Zero-based byte column of a position lookup"),
        )
        .arg(
            toggle("file")
                .conflicts_with_all(["symbol_id", "line"])
                .help("Treat the target as a file path and answer for the whole file"),
        )
        .arg(
            toggle("symbol")
                .help("Treat the target as a symbol name, not a path")
                .conflicts_with_all(["file", "symbol_id"]),
        )
        .arg(
            toggle("symbol_id")
                .long("symbol-id")
                .help("Treat the target as a 64-hex symbol ID from an earlier answer")
                .conflicts_with_all(["file", "line"]),
        )
}
const TRACED: &str = "A function, Type::method, type, path or path:line";
fn traced(c: Command, about: &'static str) -> Command {
    targeted(c)
        .about(about)
        .arg(value("depth").help("Calls to follow, 1..8 (default 2)"))
}
/// How many calls to follow, when given.
fn hops(m: &ArgMatches) -> Result<Option<u8>> {
    let hops = text(m, "depth").map(|s| s.parse());
    hops.transpose()
        .map_err(|_| SeError::invalid("depth", "1..8"))
}
/// One end of a trace: a path, `path:line` or a name.
fn end(m: &ArgMatches, id: &str) -> Result<Option<Box<AtlasTarget>>> {
    let Some(end) = text(m, id) else {
        return Err(SeError::new(Detail::UsageMissingArgument(
            details::UsageMissingArgument {
                command: "se atlas trace".into(),
                argument: "two ends, FROM and TO".into(),
            },
        ))
        .advise("For one end, `se atlas callers NAME` lists who calls it and `se atlas calls NAME` what it calls."));
    };
    Ok(Some(Box::new(AtlasTarget::Auto(QueryText::new(end)?))))
}
fn decode_trace(name: &str, m: &ArgMatches, options: AtlasOptions) -> Result<AnyOp> {
    Ok(match name {
        "atlas.trace" => AnyOp::AtlasTrace(AtlasTrace {
            from: end(m, "from")?,
            to: end(m, "to")?,
            depth: None,
            options,
        }),
        "atlas.callers" => AnyOp::AtlasCallers(AtlasCallers {
            target: target(m)?,
            depth: hops(m)?,
            options,
        }),
        "atlas.calls" => AnyOp::AtlasCalls(AtlasCalls {
            target: target(m)?,
            depth: hops(m)?,
            options,
        }),
        other => {
            return Err(SeError::invalid(
                "Atlas command",
                &format!("a known Atlas command, not `{other}`"),
            ));
        }
    })
}
pub(super) fn command(name: &str, c: Command) -> Command {
    command_for(name, c, false)
}

fn find_command(c: Command, remote: bool) -> Command {
    let kind_arg = if remote {
        value("kind")
            .default_value("all")
            .help("What to find: repository code only (all, code, symbol, text, path); project records are excluded remotely")
            .value_parser(["all", "code", "symbol", "text", "path"])
    } else {
        value("kind")
            .default_value("all")
            .help("What to find: code (all, code, symbol, text, path) or project records")
            .value_parser([
                "all", "code", "symbol", "text", "path", "message", "working", "edit", "commit",
                "turn",
            ])
    };
    scoped(c)
        .about(if remote {
            "Find repository code, symbols, text and paths (project records are excluded remotely)"
        } else {
            "Find code, text and project records; try authenticate or 'packet budget'"
        })
        .arg(positional("query", 1, true).help("Words, identifiers or a \"quoted phrase\"; a pattern with --regex"))
        .arg(kind_arg)
        .arg(value("mode").help("related ranks definitions that fit a description, as several plain words already do after their exact matches; exact, literal and broad match words only; phrase quotes the whole query; literal is the only mode --regex takes").value_parser(["exact", "literal", "phrase", "broad", "related"]))
        .arg(
            value("order")
                .default_value("relevance")
                .help("Reserved: hits keep their ranked order whichever value is given")
                .value_parser(["relevance", "recency"]),
        )
        .arg(toggle("full").help("Show two lines either side of each code hit (whole answer at most 12 KiB)"))
        .arg(toggle("regex").help("Match a regular expression in live source (all/code/text; automatic or literal mode)"))
}

pub(super) fn command_for(name: &str, c: Command, remote: bool) -> Command {
    if name == "atlas.map" {
        return root(c, remote)
            .about("Summarize the repository: its largest areas and most-imported files");
    }
    if name == "atlas.coverage" {
        return root(c, remote).about(
            "Check that every file is indexed, and name each one that is not, with the reason",
        );
    }
    let c = common(c, remote);
    match name {
        "atlas.ask" => c
            .about("Answer names, paths, text, patterns or descriptions; the word ask may be left out")
            .long_about(ASKING)
            .arg(
                Arg::new("question")
                    .num_args(1..)
                    .required(true)
                    .help("A name, path, path:line, \"exact text\", regex or description; up to 8, each quoted if it has spaces"),
            )
            .arg(section_arg()),
        "atlas.find" => find_command(c, remote),
        "atlas.inspect" => c
            .about(if remote {
                "Show a file or symbol's declarations, callers, dependents, possible tests and recent edits (project records and edit authorship are excluded remotely)"
            } else {
                "Before editing, show a file or symbol's declarations, callers, dependents, possible tests, recent edits and linked records"
            })
            .arg(
                positional("target", 1, true)
                    .help("A path, path:line, path::name or symbol name, tried in that order"),
            )
            .arg(section_arg())
            .arg(
                toggle("no_body")
                    .long("no-body")
                    .help("Leave out the definition's first lines"),
            ),
        "atlas.refs" => targeted(c)
            .about("Find references to a symbol or --file path; spelling candidates are labelled")
            .arg(
                value("ref_kind")
                    .long("ref-kind")
                    .action(ArgAction::Append)
                    .value_parser(["call", "type-use", "import", "export", "value-use"])
                    .help("Keep only these reference kinds; repeat for several"),
            )
            .arg(toggle("resolved_only").long("resolved-only").help("Leave out name-only candidates that did not resolve")),
        "atlas.impact" => targeted(c)
            .about(if remote {
                "Show bounded dependents and possible tests of a target or the destination diff (project records and edit authorship are excluded remotely)"
            } else {
                "Show bounded dependents, possible tests and linked records of a target or your diff"
            })
            .arg(
                Arg::new("diff")
                    .long("diff")
                    .num_args(0..=1)
                    .default_missing_value("HEAD")
                    .value_name("BASE")
                    .help("Instead of a target, what changed since BASE (default HEAD), untracked files included"),
            )
            .arg(value("depth").default_value("2").help("Dependency hops to follow, 1..3"))
            .arg(toggle("include_name_only").long("include-name-only").help("Also list files that only mention the name, and tests matched by file name")),
        "atlas.changes" => scoped(c)
            .about(if remote {
                "Read changes since a duration (10m), ISO UTC time, commit SHA, cursor or Unix ms (edit authorship is excluded remotely)"
            } else {
                "Read changes since a duration (10m), ISO UTC time, commit SHA, cursor or Unix ms"
            })
            .arg(
                positional("start", 1, false)
                    .value_name("SINCE")
                    .help("Start point, e.g. 10m, 2026-11-20T09:30Z or a commit SHA"),
            )
            .arg(
                value("since")
                    .conflicts_with("start")
                    .help("The same start point as a flag, e.g. --since 10m"),
            ),
        "atlas.outline" => c
            .about(if remote {
                "Show declarations in this file (project records are excluded remotely)"
            } else {
                "Show declarations and project records linked to this file"
            })
            .arg(positional("path", 1, true).help("The file: its path, the end of it, or a name it declares")),
        "atlas.trace" => c
            .about("Show the shortest call paths from one function to another")
            .arg(positional("from", 1, true).help(TRACED))
            .arg(positional("to", 2, false).help("Where the calls should end, spelled the same ways")),
        "atlas.callers" => traced(c, "Show who calls a function and who calls them, with entry points and tests"),
        "atlas.calls" => traced(c, "Show what a function calls and where each is defined"),
        _ => c,
    }
}
fn parse<T: serde::de::DeserializeOwned>(name: &str, value: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(value.into()))
        .map_err(|_| SeError::invalid(name, "a value listed in this command's help"))
}
/// The options every Atlas command shares; `map` and `coverage` have no paging
/// or ranking.
fn base_options(m: &ArgMatches, json: bool, remote: bool) -> Result<AtlasOptions> {
    let range = if remote {
        "1024..49152"
    } else {
        "1024..262144"
    };
    Ok(AtlasOptions {
        root: text(m, "root").map(|s| s.parse()).transpose()?,
        cursor: None,
        limit: None,
        byte_budget: required(m, "budget")?
            .parse()
            .map_err(|_| SeError::invalid("budget", range))?,
        format: if json {
            AtlasFormat::Json
        } else {
            AtlasFormat::Compact
        },
        explain: false,
        require_complete: flag(m, "require_complete"),
    })
}
fn options(m: &ArgMatches, json: bool, remote: bool) -> Result<AtlasOptions> {
    Ok(AtlasOptions {
        cursor: text(m, "cursor").map(AtlasCursor::new).transpose()?,
        limit: text(m, "limit")
            .map(|s| {
                s.parse()
                    .map_err(|_| SeError::invalid("limit", "a positive page size"))
            })
            .transpose()?,
        explain: flag(m, "explain"),
        ..base_options(m, json, remote)?
    })
}
fn scope(m: &ArgMatches) -> Result<(Vec<RelativePath>, Vec<Language>)> {
    let paths = m
        .get_many::<String>("in")
        .into_iter()
        .flatten()
        .map(RelativePath::new)
        .collect::<Result<Vec<_>>>()?;
    let languages = m
        .get_many::<String>("language")
        .into_iter()
        .flatten()
        .map(|name| Language::parse(name))
        .collect::<Result<Vec<_>>>()?;
    Ok((paths, languages))
}
fn hex(text: &str) -> Result<Vec<u8>> {
    se_types::decode_hex(text)
        .ok_or_else(|| SeError::invalid("object ID", "a complete hexadecimal ID"))
}
fn target(m: &ArgMatches) -> Result<AtlasTarget> {
    if text(m, "kind").is_some() && text(m, "target").is_none() {
        return Err(SeError::invalid(
            "Atlas --kind without a symbol name",
            "a symbol name to narrow; a position lookup takes no --kind",
        ));
    }
    if let Some(line) = text(m, "line") {
        let line: u32 = line
            .parse()
            .map_err(|_| SeError::invalid("line", "a positive line number"))?;
        if let Some(name) = text(m, "target") {
            if m.value_source("column") == Some(clap::parser::ValueSource::CommandLine) {
                return Err(SeError::invalid(
                    "an Atlas name with a column",
                    "a name with only a line, or a position lookup: --path FILE --line N --column C",
                ));
            }
            // A name plus a line keeps the symbol name and narrows by the
            // definition's start line, so an indented declaration resolves.
            return Ok(AtlasTarget::Symbol(SymbolSelector::Name {
                name: QueryText::new(name)?,
                path: Some(RelativePath::new(required(m, "path")?)?),
                container: text(m, "container").map(QueryText::new).transpose()?,
                kind: text(m, "kind").map(|s| parse("kind", &s)).transpose()?,
                line: Some(line),
            }));
        }
        return Ok(AtlasTarget::Symbol(SymbolSelector::At {
            path: RelativePath::new(required(m, "path")?)?,
            position: Position {
                line,
                byte_column: required(m, "column")?
                    .parse()
                    .map_err(|_| SeError::invalid("column", "a zero-based byte column"))?,
            },
        }));
    }
    let value = text(m, "target").ok_or_else(|| {
        SeError::invalid(
            "Atlas target",
            "a symbol name, --file path, or --path FILE --line N",
        )
        .advise("Name what to look up, e.g. `se atlas refs Store::open`.")
    })?;
    if flag(m, "file") {
        return Ok(AtlasTarget::File(RelativePath::new(value)?));
    }
    if flag(m, "symbol_id") {
        return Ok(AtlasTarget::Symbol(SymbolSelector::Id(SymbolId(
            hex(&value)?
                .try_into()
                .map_err(|_| SeError::invalid("symbol ID", "64 hex characters"))?,
        ))));
    }
    // A bare positional resolves as a path, then path:line, then a symbol name;
    // --symbol or any symbol narrowing keeps it a name.
    if !flag(m, "symbol")
        && ["path", "container", "kind"]
            .iter()
            .all(|id| text(m, id).is_none())
    {
        return Ok(AtlasTarget::Auto(QueryText::new(value)?));
    }
    Ok(AtlasTarget::Symbol(SymbolSelector::Name {
        name: QueryText::new(value)?,
        path: text(m, "path").map(RelativePath::new).transpose()?,
        container: text(m, "container").map(QueryText::new).transpose()?,
        kind: text(m, "kind").map(|s| parse("kind", &s)).transpose()?,
        line: None,
    }))
}
fn reference_kinds(m: &ArgMatches) -> Result<Vec<ReferenceKind>> {
    m.get_many::<String>("ref_kind")
        .into_iter()
        .flatten()
        .map(|kind| match kind.as_str() {
            "call" => Ok(ReferenceKind::Call),
            "type-use" => Ok(ReferenceKind::TypeUse),
            "import" => Ok(ReferenceKind::Import),
            "export" => Ok(ReferenceKind::Export),
            "value-use" => Ok(ReferenceKind::ValueUse),
            _ => Err(SeError::invalid("reference kind", "a listed kind")),
        })
        .collect()
}
pub(super) fn decode(name: &str, m: &ArgMatches, json: bool) -> Result<AnyOp> {
    decode_for(name, m, json, false)
}

pub(super) fn decode_for(name: &str, m: &ArgMatches, json: bool, remote: bool) -> Result<AnyOp> {
    if matches!(name, "atlas.map" | "atlas.coverage") {
        let options = base_options(m, json, remote)?;
        let op = if name == "atlas.map" {
            AnyOp::AtlasMap(AtlasMap { options })
        } else {
            AnyOp::AtlasCoverage(AtlasCoverage { options })
        };
        op.validate()?;
        return Ok(op);
    }
    let options = options(m, json, remote)?;
    let op = match name {
        "atlas.ask" => AnyOp::AtlasAsk(AtlasAsk {
            query: Questions::new(questions(many(m, "question")))?,
            section: section(m)?,
            options,
        }),
        "atlas.find" => {
            let (paths, languages) = scope(m)?;
            AnyOp::AtlasFind(AtlasFind {
                query: QueryText::new(required(m, "query")?)?,
                kind: parse("kind", &required(m, "kind")?)?,
                paths,
                languages,
                mode: text(m, "mode").map(|s| parse("mode", &s)).transpose()?,
                order: parse("order", &required(m, "order")?)?,
                full: flag(m, "full"),
                regex: flag(m, "regex"),
                options,
            })
        }
        "atlas.inspect" => AnyOp::AtlasInspect(AtlasInspect {
            target: AtlasTarget::Auto(QueryText::new(required(m, "target")?)?),
            section: section(m)?,
            include_body: !flag(m, "no_body"),
            options,
        }),
        "atlas.refs" => AnyOp::AtlasRefs(AtlasRefs {
            target: target(m)?,
            kinds: reference_kinds(m)?,
            include_name_only: !flag(m, "resolved_only"),
            options,
        }),
        "atlas.impact" => AnyOp::AtlasImpact(AtlasImpact {
            // A diff stands in for the target; naming both is refused with
            // the choice spelled out, rather than one silently winning.
            target: match text(m, "diff") {
                Some(_)
                    if ["target", "path", "line"]
                        .iter()
                        .all(|id| text(m, id).is_none()) =>
                {
                    None
                }
                _ => Some(target(m)?),
            },
            diff: text(m, "diff"),
            depth: required(m, "depth")?
                .parse()
                .map_err(|_| SeError::invalid("depth", "1..3"))?,
            include_name_only: flag(m, "include_name_only"),
            options,
        }),
        "atlas.changes" => {
            let (paths, languages) = scope(m)?;
            AnyOp::AtlasChanges(AtlasChanges {
                // Either spelling; help must still render without one, so the
                // choice is checked here rather than by the parser.
                since: ChangeBaseline::from_text(
                    &text(m, "start")
                        .or_else(|| text(m, "since"))
                        .ok_or_else(|| {
                            SeError::new(Detail::UsageMissingArgument(
                                details::UsageMissingArgument {
                                    command: "se atlas changes".into(),
                                    argument: "SINCE (or --since), e.g. 10m".into(),
                                },
                            ))
                        })?,
                )?,
                paths,
                languages,
                options,
            })
        }
        "atlas.outline" => AnyOp::AtlasOutline(AtlasOutline {
            path: QueryText::new(required(m, "path")?)?,
            options,
        }),
        "atlas.trace" | "atlas.callers" | "atlas.calls" => decode_trace(name, m, options)?,
        _ => return Err(unknown(name)),
    };
    op.validate()?;
    Ok(op)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target_from(args: &[&str]) -> std::result::Result<AtlasTarget, Box<dyn std::error::Error>> {
        let command = command("atlas.refs", Command::new("refs"));
        let matches = command
            .try_get_matches_from(args)
            .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)?;
        Ok(target(&matches)?)
    }
    #[test]
    fn a_named_target_with_a_line_keeps_the_name()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let target = target_from(&["refs", "Foo", "--path", "foo.rs", "--line", "1"])?;
        assert!(
            matches!(
                target,
                AtlasTarget::Symbol(SymbolSelector::Name {
                    line: Some(1),
                    path: Some(_),
                    ..
                })
            ),
            "the line remedy must keep the symbol name: {target:?}"
        );
        Ok(())
    }
    #[test]
    fn a_line_without_a_name_keeps_the_positional_lookup()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let target = target_from(&["refs", "--path", "foo.rs", "--line", "1"])?;
        assert!(
            matches!(target, AtlasTarget::Symbol(SymbolSelector::At { .. })),
            "a bare position must stay a position lookup: {target:?}"
        );
        Ok(())
    }
    #[test]
    fn an_explicit_column_beside_a_name_refuses() {
        assert!(
            matches!(
                target_from(&[
                    "refs", "Foo", "--path", "foo.rs", "--line", "1", "--column", "5"
                ]),
                Err(refused)
                    if refused
                        .to_string()
                        .contains("position lookup: --path FILE --line N --column C")
            ),
            "the refusal must point to the position selector"
        );
    }
    #[test]
    fn kind_and_line_narrow_the_named_target_together()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let target = target_from(&[
            "refs", "Foo", "--path", "foo.rs", "--kind", "Struct", "--line", "1",
        ])?;
        assert!(
            matches!(
                target,
                AtlasTarget::Symbol(SymbolSelector::Name {
                    kind: Some(SymbolKind::Struct),
                    line: Some(1),
                    ..
                })
            ),
            "kind and line must compose on the named target: {target:?}"
        );
        Ok(())
    }
    #[test]
    fn a_kind_without_a_name_refuses() {
        assert!(
            matches!(
                target_from(&["refs", "--path", "foo.rs", "--line", "1", "--kind", "Struct"]),
                Err(refused) if refused.to_string().contains("symbol name")
            ),
            "--kind beside a bare position must refuse"
        );
    }
    #[test]
    fn a_nonnumeric_column_refuses_on_the_position_lookup() {
        assert!(
            target_from(&[
                "refs", "--path", "foo.rs", "--line", "1", "--column", "wide"
            ])
            .is_err(),
            "a nonnumeric column must refuse on the position lookup"
        );
    }
    #[test]
    fn the_default_column_stays_off_the_query()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let target = target_from(&["refs", "Foo", "--path", "foo.rs", "--line", "1"])?;
        assert!(
            matches!(
                target,
                AtlasTarget::Symbol(SymbolSelector::Name { line: Some(1), .. })
            ),
            "the default column must not change the line filter: {target:?}"
        );
        Ok(())
    }
    #[test]
    fn a_named_target_without_a_line_stays_plain()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let target = target_from(&["refs", "Foo", "--path", "foo.rs"])?;
        assert!(
            matches!(
                target,
                AtlasTarget::Symbol(SymbolSelector::Name {
                    line: None,
                    path: Some(_),
                    ..
                })
            ),
            "no line means no line filter: {target:?}"
        );
        Ok(())
    }
}
