//! A packet's nearby declarations never claim more than the outline holds: a
//! cut or partly indexed file is not "no other declarations", and a list that
//! stopped above the definition is not its neighbourhood.
use se_atlas::render::{self, InspectSections, Surface};
use se_types::{ProjectId, Read, code::*};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const NONE: &str = "no other declarations in this file";

fn symbol(line: u32, end: u32) -> OutlineSymbol {
    let at = |line| Position {
        line,
        byte_column: 0,
    };
    OutlineSymbol {
        id: SymbolId([1; 32]),
        parent: None,
        name: format!("decl_{line}"),
        kind: SymbolKind::Function,
        span: Span {
            start: at(line),
            end: at(end),
            start_byte: 0,
            end_byte: 0,
        },
        members: None,
    }
}

fn outline(symbols: Vec<OutlineSymbol>) -> Outcome<Outline> {
    Ok(Outline {
        file: CodePointer {
            file: FileId([1; 16]),
            path: RelativePath::new("src/lib.rs")?,
            span: None,
            content_hash: None,
            freshness: SnapshotFreshness::Current,
        },
        language: None,
        coverage: FileCoverage::Indexed,
        symbols,
        records: Vec::new(),
        complete: true,
        next: None,
    })
}

fn packet(value: Outline, lines: (u32, u32), surface: Surface) -> Outcome<String> {
    let index = IndexSummary {
        project: ProjectId::from_parts(1, [1; 10])?,
        root: RootId::from_parts(1, [2; 10])?,
        epoch: None,
        generation: None,
        state: IndexState::Current,
        coverage: Coverage::default(),
        memory: None,
        worktree: None,
    };
    let definition = InspectCandidate {
        name: "target".into(),
        kind: Some(SymbolKind::Function),
        path: RelativePath::new("src/lib.rs")?,
        lines,
        sig: None,
    };
    let answer = Answer {
        index: index.clone(),
        snapshot_advanced: false,
        epoch_retired: false,
        data: Read::Present { value },
    };
    let impact = Answer {
        index,
        snapshot_advanced: false,
        epoch_retired: false,
        data: Read::Unknown {
            what: "not read here".into(),
        },
    };
    let sections = InspectSections {
        definition: Some(&definition),
        outline: Some(&answer),
        refs: None,
        impact: Some(&impact),
        changes: None,
    };
    Ok(render::inspect("", &sections, 8192, [2048; 4], surface)?)
}

#[test]
fn only_a_whole_outline_says_there_are_no_other_declarations() -> Outcome<()> {
    let whole = packet(outline(vec![symbol(5, 9)])?, (5, 9), Surface::Tool)?;
    assert!(whole.contains(NONE), "{whole}");

    let mut cut = outline(vec![symbol(5, 9)])?;
    cut.complete = false;
    let cut = packet(cut, (5, 9), Surface::Tool)?;
    assert!(!cut.contains(NONE), "{cut}");
    assert!(cut.contains("section \"outline\""), "{cut}");

    let mut paged = outline(vec![symbol(5, 9)])?;
    paged.next = Some(AtlasCursor::new("o1")?);
    let paged = packet(paged, (5, 9), Surface::Cli)?;
    assert!(!paged.contains(NONE), "{paged}");
    assert!(paged.contains("--section outline"), "{paged}");
    Ok(())
}

#[test]
fn a_file_not_wholly_indexed_keeps_its_coverage_label() -> Outcome<()> {
    let reason = CoverageReason::ParseErrors;
    for (coverage, label) in [
        (
            FileCoverage::Partial {
                reasons: vec![reason],
            },
            "partial: [ParseErrors]",
        ),
        (FileCoverage::Deferred { reason }, "deferred: ParseErrors"),
        (
            FileCoverage::Stale {
                reason,
                last_good_generation: Generation(3),
                observed_hash: None,
                diagnostic: None,
            },
            "stale: ParseErrors; last good generation 3",
        ),
        (
            FileCoverage::Failed {
                error: se_types::SeError::invalid("source", "readable text").body,
            },
            "failed: ",
        ),
    ] {
        let mut value = outline(vec![symbol(5, 9)])?;
        value.coverage = coverage;
        let text = packet(value, (5, 9), Surface::Tool)?;
        assert!(text.contains(&format!("src/lib.rs · {label}")), "{text}");
        assert!(!text.contains(NONE), "{text}");
    }
    Ok(())
}

#[test]
fn a_list_cut_short_above_the_definition_is_not_its_neighbourhood() -> Outcome<()> {
    // The last listed one may even enclose the definition.
    for last in [symbol(30, 35), symbol(30, 900)] {
        let mut value = outline(vec![symbol(10, 12), symbol(20, 22), last])?;
        value.complete = false;
        for (surface, hint) in [
            (Surface::Cli, "--section outline"),
            (Surface::Tool, "section \"outline\""),
        ] {
            let text = packet(value.clone(), (400, 410), surface)?;
            assert!(!text.contains("# nearby declarations"), "{text}");
            assert!(!text.contains("decl_"), "{text}");
            assert!(text.contains("cut short before line 400"), "{text}");
            assert!(text.contains(hint), "{text}");
        }
    }
    Ok(())
}

#[test]
fn a_long_outline_is_trimmed_around_the_definition() -> Outcome<()> {
    let mut symbols: Vec<_> = (1..=200).map(|n| symbol(n * 10, n * 10 + 5)).collect();
    // The definition's own members never crowd out what follows it.
    symbols.splice(150..150, (1501..1505).map(|line| symbol(line, line)));
    let mut value = outline(symbols)?;
    render::keep_nearby(&mut value, (1500, 1505), 9);
    assert!(!value.complete && value.symbols.len() <= 9, "{value:?}");
    let text = packet(value, (1500, 1505), Surface::Tool)?;
    assert!(text.contains("# nearby declarations"), "{text}");
    for near in [1470, 1480, 1490, 1510, 1520, 1530] {
        assert!(text.contains(&format!("decl_{near}\n")), "{near}: {text}");
    }
    assert!(!text.contains("decl_1460\n"), "{text}");

    let mut short = outline(vec![symbol(1, 2), symbol(5, 9)])?;
    render::keep_nearby(&mut short, (5, 9), 9);
    assert!(short.complete && short.symbols.len() == 2);
    Ok(())
}
