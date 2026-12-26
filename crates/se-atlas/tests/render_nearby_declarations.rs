//! A packet counts what else a definition's file declares and never claims
//! more than the outline holds: a cut outline is a floor, and a partly indexed
//! file keeps its coverage label.
use se_atlas::render::{self, InspectSections, Surface};
use se_types::{ProjectId, Read, code::*};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

const MORE: &str = "in this file";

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
        link: false,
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
        container: None,
        uses: None,
        blocks: Vec::new(),
        more_blocks: 0,
        apart: false,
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
    Ok(render::inspect("", &sections, 8192, surface)?)
}

#[test]
fn other_declarations_are_counted_and_a_cut_outline_is_a_floor() -> Outcome<()> {
    // The definition and what stands inside it are not its neighbours.
    let own = || vec![symbol(5, 9), symbol(6, 7)];
    let alone = packet(outline(own())?, (5, 9), Surface::Tool)?;
    assert!(!alone.contains(MORE), "{alone}");

    let mut symbols = own();
    symbols.push(symbol(20, 22));
    let one = packet(outline(symbols.clone())?, (5, 9), Surface::Cli)?;
    let said = "1 more declaration in this file (--section outline)";
    assert!(one.contains(said), "{one}");
    assert!(!one.contains("decl_"), "{one}");
    symbols.push(symbol(30, 32));
    let two = packet(outline(symbols.clone())?, (5, 9), Surface::Tool)?;
    let said = "2 more declarations in this file (section \"outline\")";
    assert!(two.contains(said), "{two}");

    let mut cut = outline(symbols.clone())?;
    cut.complete = false;
    let mut paged = outline(symbols)?;
    paged.next = Some(AtlasCursor::new("o1")?);
    let mut unseen = outline(own())?;
    unseen.complete = false;
    for (value, said) in [(cut, "2+ more"), (paged, "2+ more"), (unseen, "0+ more")] {
        let text = packet(value, (5, 9), Surface::Cli)?;
        assert!(text.contains(said), "{text}");
        assert!(text.contains("--section outline"), "{text}");
    }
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
        assert!(text.contains(&format!("file {label}")), "{text}");
    }
    Ok(())
}
