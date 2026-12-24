//! Impact pages show a defining file's inline tests at zero hops, never an
//! empty byte range or a hop back to the dependent itself, and an unmeasured
//! extent reads as unavailable rather than zero bytes.
use se_atlas::render;
use se_types::{AgentId, ProjectId, Read, code::*};

type Check = Result<(), Box<dyn std::error::Error>>;

fn answer(value: Impact) -> Result<Answer<Read<Impact>>, Box<dyn std::error::Error>> {
    Ok(Answer {
        index: IndexSummary {
            project: ProjectId::from_parts(1, [1; 10])?,
            root: RootId::from_parts(1, [2; 10])?,
            epoch: None,
            generation: None,
            state: IndexState::Current,
            coverage: serde_json::from_value(serde_json::json!({
                "discovered_files":2,"indexed_files":2,"partial_files":0,
                "deferred_files":0,"failed_files":0,"discovery_complete":true,
                "stale_files":0,"resolved_references":0,"name_only_references":0,
                "watched_directories":0,"unwatched_directories":0,
                "watch_discovery_complete":true,"watch_stats_started":null,
                "watch_activation_attempts":0,"watch_limited_activations":0,"reasons":[]
            }))?,
            memory: None,
            worktree: None,
        },
        snapshot_advanced: false,
        epoch_retired: false,
        data: Read::Present { value },
    })
}

fn span(line: u32, start_byte: u64, end_byte: u64) -> Span {
    Span {
        start: Position {
            line,
            byte_column: 0,
        },
        end: Position {
            line,
            byte_column: 4,
        },
        start_byte,
        end_byte,
    }
}

fn at(file: u8, path: &str, span: Option<Span>) -> Result<CodePointer, Box<dyn std::error::Error>> {
    Ok(CodePointer {
        file: FileId([file; 16]),
        path: RelativePath::new(path)?,
        span,
        content_hash: None,
        freshness: SnapshotFreshness::Current,
    })
}

fn dependent(pointer: CodePointer, file_hops: Vec<FileImpactHop>) -> Dependent {
    Dependent {
        pointer,
        symbol: None,
        hops: Vec::new(),
        file_hops,
        definition: None,
        relation: None,
    }
}

fn page(
    dependents: Vec<Dependent>,
    tests: Vec<Dependent>,
) -> Result<String, Box<dyn std::error::Error>> {
    let value = Impact {
        dependents,
        tests,
        records: Vec::new(),
        omitted_frontier: 0,
        frontier_count_complete: true,
        next: None,
        complete: true,
    };
    Ok(render::impact(
        &answer(value)?,
        65_536,
        render::Surface::Cli,
    )?)
}

#[test]
fn inline_tests_render_at_zero_hops() -> Check {
    let output = page(
        Vec::new(),
        vec![dependent(at(1, "src/lib.rs", None)?, Vec::new())],
    )?;
    assert!(
        output.contains("possible tests:\nsrc/lib.rs · inline\n"),
        "{output}"
    );
    assert!(!output.contains('→'), "{output}");
    Ok(())
}

#[test]
fn file_hops_skip_self_sites_and_empty_ranges() -> Check {
    let caller = at(2, "src/caller.rs", None)?;
    let self_hop = FileImpactHop {
        from: FileId([2; 16]),
        to: FileId([1; 16]),
        site: caller.clone(),
        start_byte: 0,
        end_byte: 0,
        accuracy: Accuracy::ImportedFile,
    };
    let output = page(vec![dependent(caller, vec![self_hop])], Vec::new())?;
    let lines: Vec<&str> = output.lines().take(2).collect();
    assert_eq!(lines, ["dependents:", "src/caller.rs"]);
    assert!(!output.contains("bytes 0..0"), "{output}");
    assert!(!output.contains("(ImportedFile)"), "{output}");

    let elsewhere = FileImpactHop {
        from: FileId([2; 16]),
        to: FileId([1; 16]),
        site: at(3, "src/site.rs", Some(span(4, 10, 20)))?,
        start_byte: 10,
        end_byte: 20,
        accuracy: Accuracy::ExplicitImport,
    };
    let output = page(
        vec![dependent(at(2, "src/caller.rs", None)?, vec![elsewhere])],
        Vec::new(),
    )?;
    assert!(
        output.contains("src/caller.rs → src/site.rs:4 (10 B)\n"),
        "{output}"
    );
    assert!(!output.contains("bytes 10..20"), "{output}");
    assert!(!output.contains("(ExplicitImport)"), "{output}");
    Ok(())
}

#[test]
fn an_unverified_caller_and_its_definition_are_labelled() -> Check {
    let caller = at(2, "src/caller.rs", None)?;
    let hop = |accuracy| FileImpactHop {
        from: FileId([1; 16]),
        to: FileId([2; 16]),
        site: caller.clone(),
        start_byte: 0,
        end_byte: 0,
        accuracy,
    };
    let possible = dependent(caller.clone(), vec![hop(Accuracy::NameOnly)]);
    let mut verified = dependent(caller.clone(), vec![hop(Accuracy::ImportedFile)]);
    verified.definition = Some(RelativePath::new("src/url.rs")?);
    verified.relation = Some(DependentRelation::Caller);
    let barrel = at(3, "src/barrel.rs", None)?;
    let mut indirect = dependent(
        barrel.clone(),
        vec![FileImpactHop {
            from: FileId([1; 16]),
            to: FileId([3; 16]),
            site: barrel,
            start_byte: 0,
            end_byte: 0,
            accuracy: Accuracy::ImportedFile,
        }],
    );
    indirect.relation = Some(DependentRelation::Indirect);
    let unchecked = dependent(
        at(4, "src/whole_dep.rs", None)?,
        vec![FileImpactHop {
            from: FileId([1; 16]),
            to: FileId([4; 16]),
            site: at(4, "src/whole_dep.rs", None)?,
            start_byte: 0,
            end_byte: 0,
            accuracy: Accuracy::ImportedFile,
        }],
    );
    let output = page(vec![verified, unchecked, possible, indirect], Vec::new())?;
    let lines: Vec<&str> = output.lines().take(8).collect();
    assert_eq!(
        lines,
        [
            "callers:",
            "src/caller.rs · of src/url.rs",
            "dependents:",
            "src/whole_dep.rs",
            "possible callers (name-only):",
            "src/caller.rs",
            "indirect dependents:",
            "src/barrel.rs",
        ]
    );
    Ok(())
}

#[test]
fn multi_hop_via_routes_render_without_byte_span_bloat() -> Check {
    let via = at(2, "src/render/mod.rs", None)?;
    let beside = at(3, "src/beside.rs", None)?;
    let hops = vec![
        FileImpactHop {
            from: FileId([1; 16]),
            to: FileId([2; 16]),
            site: via,
            start_byte: 0,
            end_byte: 0,
            accuracy: Accuracy::ImportedFile,
        },
        FileImpactHop {
            from: FileId([2; 16]),
            to: FileId([3; 16]),
            site: beside.clone(),
            start_byte: 0,
            end_byte: 0,
            accuracy: Accuracy::ImportedFile,
        },
    ];
    let mut row = dependent(beside, hops);
    row.relation = Some(DependentRelation::Indirect);
    let output = page(vec![row], Vec::new())?;
    let lines: Vec<&str> = output.lines().take(2).collect();
    assert_eq!(
        lines,
        [
            "indirect dependents:",
            "src/beside.rs · 2 hops → src/render/mod.rs",
        ]
    );
    assert!(!output.contains("bytes 0..0"), "{output}");
    assert!(!output.contains("(ImportedFile)"), "{output}");
    Ok(())
}

#[test]
fn empty_byte_span_shows_no_size_not_zero_bytes() -> Check {
    let output = page(
        vec![
            dependent(at(1, "src/empty.rs", Some(span(7, 5, 5)))?, Vec::new()),
            dependent(at(2, "src/sized.rs", Some(span(3, 5, 17)))?, Vec::new()),
        ],
        Vec::new(),
    )?;
    assert!(output.contains("src/empty.rs:7\n"), "{output}");
    assert!(!output.contains("(0 B)"), "{output}");
    assert!(output.contains("src/sized.rs:3 (12 B)"), "{output}");
    Ok(())
}

#[test]
fn fit_impact_trims_one_answer_until_it_renders() -> Check {
    let mut dependents = Vec::new();
    for n in 0..60u8 {
        let path = format!("src/caller_{n:02}.rs");
        dependents.push(dependent(at(n, &path, None)?, Vec::new()));
    }
    let mut tests = Vec::new();
    for n in 0..20u8 {
        let path = format!("tests/check_{n:02}.rs");
        tests.push(dependent(at(100 + n, &path, None)?, Vec::new()));
    }
    let mut fitted = answer(Impact {
        dependents,
        tests,
        records: Vec::new(),
        omitted_frontier: 3,
        frontier_count_complete: true,
        next: None,
        complete: true,
    })?;
    let room = 1_000;
    assert!(render::impact(&fitted, room, render::Surface::Cli).is_err());
    render::fit_impact(&mut fitted, room);
    render::impact(&fitted, room, render::Surface::Cli)?;
    let Read::Present { value } = &fitted.data else {
        return Err("a trimmed answer stays present".into());
    };
    let kept = value.dependents.len() + value.tests.len();
    assert!(kept > 0 && kept < 80, "{kept}");
    assert_eq!(value.omitted_frontier, 3 + (80 - kept) as u64);
    assert!(!value.complete);
    // An answer that already fits is left as it is.
    let before = fitted.clone();
    render::fit_impact(&mut fitted, room);
    assert_eq!(fitted, before);
    Ok(())
}

const NO_TESTS: &str = "tests: none reach this target\n";

fn untested() -> Result<Answer<Read<Impact>>, Box<dyn std::error::Error>> {
    answer(Impact {
        dependents: vec![dependent(at(2, "src/caller.rs", None)?, Vec::new())],
        tests: Vec::new(),
        records: Vec::new(),
        omitted_frontier: 0,
        frontier_count_complete: true,
        next: None,
        complete: true,
    })
}

#[test]
fn only_a_whole_walk_of_a_settled_index_says_no_test_reaches() -> Check {
    let says = |answer: &Answer<Read<Impact>>| -> Result<bool, Box<dyn std::error::Error>> {
        Ok(render::impact(answer, 65_536, render::Surface::Tool)?.contains(NO_TESTS))
    };
    assert!(says(&untested()?)?);

    let mut advanced = untested()?;
    advanced.snapshot_advanced = true;
    assert!(!says(&advanced)?, "the snapshot moved during the walk");

    let mut retired = untested()?;
    retired.epoch_retired = true;
    assert!(!says(&retired)?, "the index was replaced");

    let mut deferred = untested()?;
    deferred.index.coverage.deferred_files = 1;
    assert!(!says(&deferred)?, "a skipped file may be a test");
    Ok(())
}

#[test]
fn a_diff_that_changed_nothing_claims_nothing_about_tests() -> Check {
    let page = |paths: Vec<RelativePath>| {
        let scope = DiffScope {
            base: "HEAD".into(),
            paths,
            ..DiffScope::default()
        };
        let mut found = untested()?;
        if let Read::Present { value } = &mut found.data {
            value.dependents.clear();
        }
        let beside = render::Beside {
            diff: Some(&scope),
            co_changed: None,
        };
        let page = render::impact_report(&found, beside, 65_536, render::Surface::Tool)?;
        Ok::<_, Box<dyn std::error::Error>>(page)
    };
    let clean = page(Vec::new())?;
    assert!(
        clean.starts_with("diff against HEAD: 0 changed files\n"),
        "{clean}"
    );
    assert!(!clean.contains(NO_TESTS), "{clean}");
    let changed = page(vec![RelativePath::new("src/lib.rs")?])?;
    assert!(changed.contains(NO_TESTS), "{changed}");
    Ok(())
}

type Made<T> = Result<T, Box<dyn std::error::Error>>;

/// A diff of `files` files with something to say on every line of its head.
fn busy_diff(files: usize, base: &str, stem: &str) -> Made<DiffScope> {
    let path = |n: usize| RelativePath::new(format!("src/{stem}_{n:02}.rs"));
    let paths = (0..files).map(path).collect::<Result<Vec<_>, _>>()?;
    let mut scope = DiffScope {
        base: base.into(),
        more: true,
        ..DiffScope::default()
    };
    // The first half was narrowed to symbols; the rest was read whole.
    for (n, path) in paths.iter().enumerate().take(files / 2) {
        scope.symbols.push(InspectCandidate {
            name: format!("{stem}_symbol_{n:02}"),
            kind: None,
            path: path.clone(),
            lines: (100, 220),
            sig: None,
            container: None,
            uses: None,
            blocks: Vec::new(),
            more_blocks: 0,
            apart: false,
        });
        scope.removed.push(RemovedSymbol {
            path: path.clone(),
            name: format!("{stem}_removed_{n:02}"),
            named_elsewhere: true,
        });
    }
    for (n, path) in paths.iter().enumerate() {
        scope.changed_tests.push(path.clone());
        scope.edits.push(RecentEditor {
            path: path.clone(),
            agent: AgentId::from_parts(1, [3; 10])?,
            name: format!("agent-{n}"),
            observed_unix_ms: 0,
        });
    }
    scope.edits.truncate(5);
    scope.paths = paths;
    Ok(scope)
}

fn reach(callers: u8, tests: u8) -> Made<Answer<Read<Impact>>> {
    let rows = |stem: &str, count: u8| -> Made<Vec<Dependent>> {
        (0..count)
            .map(|n| {
                let pointer = at(n, &format!("{stem}_{n:02}.rs"), None)?;
                Ok(dependent(pointer, Vec::new()))
            })
            .collect()
    };
    answer(Impact {
        dependents: rows("src/caller", callers)?,
        tests: rows("tests/check", tests)?,
        records: Vec::new(),
        omitted_frontier: 0,
        frontier_count_complete: true,
        next: None,
        complete: true,
    })
}

fn habits() -> Made<CoChanged> {
    let habit = |n: u32| -> Made<CoChange> {
        Ok(CoChange {
            path: RelativePath::new(format!("docs/{n}.md"))?,
            commits: 9 - n,
        })
    };
    Ok(CoChanged {
        files: (0..8).map(habit).collect::<Made<_>>()?,
        history_commits: 40,
        history_complete: true,
    })
}

/// Fit for `fitted` bytes as the service does, then render in `max`.
fn report(
    found: &mut Answer<Read<Impact>>,
    scope: &DiffScope,
    fitted: usize,
    max: usize,
    surface: render::Surface,
) -> Made<String> {
    let mut beside = habits()?;
    render::fit_report(found, Some(scope), Some(&mut beside), fitted);
    let beside = render::Beside {
        diff: Some(scope),
        co_changed: Some(&beside),
    };
    Ok(render::impact_report(found, beside, max, surface)?)
}

const HEAD_LINES: [&str; 6] = [
    "diff against ",
    "touched symbols: ",
    "removed or renamed: ",
    "whole files: ",
    "changed tests to run: ",
    "recent edits by others: ",
];

#[test]
fn a_wide_diff_fits_every_budget_with_all_its_lines_and_its_callers() -> Check {
    let long = "\u{e9}\u{4e2d}".repeat(40);
    for scope in [
        busy_diff(10, "HEAD", "transport_connection_handler")?,
        busy_diff(32, &"b".repeat(200), &long)?,
    ] {
        for fitted in [768, 1024, 1200, 4096] {
            // The command line renders in the whole budget, a tool call in
            // the 256 bytes less that both are fitted for.
            for (max, surface) in [
                (fitted, render::Surface::Tool),
                (fitted + 256, render::Surface::Cli),
            ] {
                let mut found = reach(30, 20)?;
                // The longest index line an open index prints.
                let coverage = &mut found.index.coverage;
                (coverage.stale_files, coverage.partial_files) = (4_000, 4_000);
                coverage.deferred_files = 4_000;
                coverage.reasons = vec![
                    CoverageReason::TimeLimit,
                    CoverageReason::StaleSnapshot,
                    CoverageReason::ReadFailure,
                ];
                let page = report(&mut found, &scope, fitted, max, surface)?;
                assert!(page.len() <= max, "{} of {max}: {page}", page.len());
                for line in HEAD_LINES {
                    let count = page.lines().filter(|text| text.starts_with(line)).count();
                    assert_eq!(count, 1, "{line} at {max}: {page}");
                }
                assert!(page.contains("dependents:\nsrc/caller_00.rs\n"), "{page}");
                assert!(page.ends_with("some files unreadable\n"), "{page}");
            }
        }
    }
    // With room, the lines name what they always did.
    let scope = busy_diff(10, "HEAD", "x")?;
    let page = report(&mut reach(1, 1)?, &scope, 8192, 8192, render::Surface::Tool)?;
    assert!(
        page.starts_with(
            "diff against HEAD: 10 changed files · src/x_00.rs, src/x_01.rs, src/x_02.rs, src/x_03.rs, src/x_04.rs, +5 and more not listed\n"
        ),
        "{page}"
    );
    Ok(())
}

#[test]
fn companions_leave_a_compact_page_before_any_caller_or_test() -> Check {
    let scope = busy_diff(7, "HEAD", "connection_handler")?;
    let (mut with, mut without) = (0, 0);
    for fitted in [768, 944, 1024, 1200] {
        for rows in 0..24u8 {
            for max in [fitted, fitted + 256] {
                let mut found = reach(rows, rows)?;
                let page = report(&mut found, &scope, fitted, max, render::Surface::Cli)?;
                let callers = page.matches("src/caller_").count();
                let kept = callers + page.matches("tests/check_").count();
                if page.contains("changed together") {
                    with += 1;
                    assert_eq!(kept, usize::from(rows) * 2, "{fitted} in {max}: {page}");
                } else {
                    without += 1;
                }
                assert!(rows == 0 || kept > 0, "{page}");
            }
        }
    }
    assert!(with > 0 && without > 0, "{with} with, {without} without");
    Ok(())
}

/// An answer about a temporary agent's worktree names that folder, and a diff
/// against HEAD says how to cover the commits HEAD already holds.
#[test]
fn a_worktree_page_names_its_folder_and_the_commit_it_started_at() -> Check {
    let base = "0123456789abcdef0123456789abcdef01234567";
    let empty = Impact {
        dependents: Vec::new(),
        tests: Vec::new(),
        records: Vec::new(),
        omitted_frontier: 0,
        frontier_count_complete: true,
        next: None,
        complete: true,
    };
    let mut found = answer(empty)?;
    let page = |found: &Answer<Read<Impact>>, against: &str, surface| {
        let scope = DiffScope {
            base: against.into(),
            ..DiffScope::default()
        };
        let beside = render::Beside {
            diff: Some(&scope),
            co_changed: None,
        };
        render::impact_report(found, beside, 4096, surface)
    };
    let plain = page(&found, "HEAD", render::Surface::Cli)?;
    assert!(!plain.contains("worktree"), "{plain}");
    found.index.worktree = Some(DescribedWorktree {
        path: "/data/worktrees/wo\u{1b}rker".into(),
        base: base.into(),
    });
    let own = page(&found, "HEAD", render::Surface::Cli)?;
    assert!(
        own.starts_with("diff against HEAD: 0 changed files\n"),
        "{own}"
    );
    assert!(
        own.contains("started at 0123456789ab; --diff 0123456789ab covers"),
        "{own}"
    );
    assert!(
        own.contains(" · worktree /data/worktrees/wo") && !own.contains('\u{1b}'),
        "{own}"
    );
    let tool = page(&found, "HEAD", render::Surface::Tool)?;
    assert!(
        tool.contains("query \"impact --diff 0123456789ab\" covers"),
        "{tool}"
    );
    // The suggested spelling, and any other of that commit, is not repeated.
    for same in [base, &base[..12], &base[..7], "0123456789ABCDEF"] {
        let covered = page(&found, same, render::Surface::Cli)?;
        assert!(!covered.contains("started at"), "{same}: {covered}");
    }
    let longer = format!("{base}0");
    for other in [&base[..6], "0123457", "1234567", "012345g", &longer] {
        let hinted = page(&found, other, render::Surface::Cli)?;
        assert!(hinted.contains("started at"), "{other}: {hinted}");
    }
    Ok(())
}

/// A test that shares no more than a name with the change does not reach it.
#[test]
fn a_test_with_the_same_name_only_is_not_said_to_reach_the_change() -> Check {
    let test = |file: u8, path: &str, accuracy| -> Result<Dependent, Box<dyn std::error::Error>> {
        let pointer = at(file, path, None)?;
        let hop = FileImpactHop {
            from: FileId([1; 16]),
            to: FileId([file; 16]),
            site: pointer.clone(),
            start_byte: 0,
            end_byte: 0,
            accuracy,
        };
        Ok(dependent(pointer, vec![hop]))
    };
    let mut through = test(3, "tests/far.rs", Accuracy::ImportedFile)?;
    through.file_hops.extend(through.file_hops.clone());
    let tests = vec![
        test(2, "tests/near.rs", Accuracy::ImportedFile)?,
        through,
        test(4, "tests/alike.rs", Accuracy::NameOnly)?,
        test(5, "tests/alike_too.rs", Accuracy::NameOnly)?,
    ];
    let found = answer(Impact {
        dependents: Vec::new(),
        tests,
        records: Vec::new(),
        omitted_frontier: 0,
        frontier_count_complete: true,
        next: None,
        complete: true,
    })?;
    let scope = DiffScope {
        base: "HEAD".into(),
        paths: vec![RelativePath::new("src/lib.rs")?],
        ..DiffScope::default()
    };
    let beside = render::Beside {
        diff: Some(&scope),
        co_changed: None,
    };
    let text = render::impact_report(&found, beside, 4096, render::Surface::Cli)?;
    let told = "possible tests:\ntests/near.rs\n  +1 more test file reaches it through other code\n  \
                +2 more test files only hold the same name\n";
    assert!(text.contains(told), "{text}");
    Ok(())
}
