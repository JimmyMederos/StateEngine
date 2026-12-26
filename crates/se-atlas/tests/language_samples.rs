//! One short file per language, with the exact definitions Atlas must list
//! and the lines that call one of them. Every sample hides look-alikes in
//! comments and strings, so a rule that reads those fails here.
mod support;

use se_atlas::{
    index::extract::{extract, imports::Resolver},
    query::{Answer, Resolved, Target, impact::impact_with_source, refs::refs, resolve},
    search::{KindFilter, search},
};
use se_types::code::ReferenceKind;
use std::collections::BTreeSet;
use support::{TestRepo, TestResult, impact_request, refs_request, search_request};

const GROUPS: &[&str] = &[
    include_str!("languages/scripting.txt"),
    include_str!("languages/general.txt"),
    include_str!("languages/functional.txt"),
    include_str!("languages/hardware.txt"),
    include_str!("languages/data.txt"),
    include_str!("languages/embedded.txt"),
    include_str!("languages/unlisted.txt"),
    include_str!("languages/scoped.txt"),
];

#[derive(Default)]
struct Sample<'a> {
    path: &'a str,
    text: String,
    /// `line kind name`, one per definition.
    defines: BTreeSet<&'a str>,
    /// A name and where it is called: a line here, or `path:line`.
    calls: Vec<(&'a str, BTreeSet<String>)>,
    /// A spelling with its scope, and the lines it finds in this file.
    full: Vec<(&'a str, BTreeSet<String>)>,
}

/// `@@ path` starts a sample, `@@ has` its definitions `@@ calls name
/// places` its callers, and `@@ full spelling = lines` what a name written
/// with its scope finds.
fn samples() -> Vec<Sample<'static>> {
    let mut all: Vec<Sample<'static>> = Vec::new();
    for group in GROUPS {
        let mut defines = false;
        for line in group.lines() {
            let Some(mark) = line.strip_prefix("@@ ") else {
                match all.last_mut() {
                    Some(sample) if defines => {
                        sample.defines.insert(line);
                    }
                    Some(sample) => {
                        sample.text.push_str(line);
                        sample.text.push('\n');
                    }
                    None => {}
                }
                continue;
            };
            defines = mark == "has";
            if let Some(calls) = mark.strip_prefix("calls ")
                && let Some(sample) = all.last_mut()
            {
                let mut words = calls.split(' ');
                let name = words.next().unwrap_or("");
                let places = words.map(|place| match place.contains(':') {
                    true => place.to_owned(),
                    false => format!("{}:{place}", sample.path),
                });
                sample.calls.push((name, places.collect()));
            } else if let Some(full) = mark.strip_prefix("full ")
                && let Some(sample) = all.last_mut()
            {
                let (spelling, lines) = full.split_once(" =").unwrap_or((full, ""));
                let lines = lines.split_whitespace();
                let places = lines.map(|line| format!("{}:{line}", sample.path));
                sample.full.push((spelling, places.collect()));
            } else if !defines {
                all.push(Sample {
                    path: mark,
                    ..Sample::default()
                });
            }
        }
    }
    all
}

#[test]
fn every_language_lists_exactly_what_its_sample_defines() {
    let mut wrong = Vec::new();
    for sample in samples() {
        let found = extract(sample.path, sample.text.as_bytes(), false);
        let listed: BTreeSet<String> = found
            .symbols
            .iter()
            .map(|one| format!("{} {} {}", one.line, one.kind.name(), one.name))
            .collect();
        let mut places = BTreeSet::new();
        for one in &found.symbols {
            if !places.insert((one.line, &one.name, one.parent)) {
                let (path, line, name) = (sample.path, one.line, &one.name);
                wrong.push(format!("{path}: lists {name} on line {line} twice"));
            }
        }
        let missing: Vec<&&str> = sample
            .defines
            .iter()
            .filter(|one| !listed.contains(**one))
            .collect();
        let extra: Vec<&String> = listed
            .iter()
            .filter(|one| !sample.defines.contains(one.as_str()))
            .collect();
        if !missing.is_empty() || !extra.is_empty() {
            let path = sample.path;
            wrong.push(format!("{path}: missing {missing:?}, extra {extra:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_language_finds_its_callers_and_nothing_in_comments_or_strings() -> TestResult {
    let all = samples();
    // Two folders told apart by capitals alone are one on macOS and Windows.
    let mut spelled = std::collections::HashMap::new();
    for folder in all
        .iter()
        .flat_map(|one| one.path.rmatch_indices('/').map(|(at, _)| &one.path[..at]))
    {
        let first = *spelled.entry(folder.to_lowercase()).or_insert(folder);
        assert_eq!(first, folder, "one folder on some disks");
    }
    let files: Vec<(&str, &str)> = all
        .iter()
        .map(|sample| (sample.path, sample.text.as_str()))
        .collect();
    let repo = TestRepo::build("language-samples", &files)?;
    let reader = repo.reader()?;
    let mut wrong = Vec::new();
    for sample in &all {
        for (name, places) in &sample.calls {
            let target = Target::InFile {
                path: sample.path.to_owned(),
                name: (*name).to_owned(),
            };
            let mut request = refs_request(target);
            request.kinds = vec![ReferenceKind::Call];
            let mut found = BTreeSet::new();
            if let Answer::Found(answer) = refs(&reader, &repo.root, &request)? {
                for group in answer.groups {
                    let lines = group.lines.iter();
                    found.extend(lines.map(|line| format!("{}:{}", group.path, line.line)));
                }
            }
            if found != *places {
                let path = sample.path;
                wrong.push(format!("{path} {name}: want {places:?}, found {found:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}

/// An agent asks for the plain name, or copies the whole spelling it sees.
#[test]
fn a_scoped_name_is_found_by_its_last_part_and_in_full() -> TestResult {
    let all: Vec<Sample<'_>> = samples()
        .into_iter()
        .filter(|s| !s.full.is_empty())
        .collect();
    let files: Vec<(&str, &str)> = all.iter().map(|s| (s.path, s.text.as_str())).collect();
    let repo = TestRepo::build("language-scopes", &files)?;
    let reader = repo.reader()?;
    let mut wrong = Vec::new();
    for sample in &all {
        for (spelling, places) in &sample.full {
            let target = Target::Symbol((*spelling).to_owned());
            let found: BTreeSet<String> = match resolve(&reader, &target)? {
                Resolved::Symbols { symbols, .. } => symbols
                    .iter()
                    .map(|one| format!("{}:{}", one.file.path, one.line))
                    .collect(),
                _ => BTreeSet::new(),
            };
            let mut request = search_request(*spelling);
            request.kind = KindFilter::Symbol;
            let hits = search(&reader, &repo.root, &request)?.hits;
            let listed = places.iter().all(|place| {
                hits.iter()
                    .any(|hit| *place == format!("{}:{}", hit.path, hit.line))
            });
            if found != *places || !listed {
                wrong.push(format!(
                    "{spelling}: want {places:?}, found {found:?}, listed {listed}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}

/// `@@ file -> files` lists what the imports of `file` lead to. Names that
/// fit no file, or two, lead nowhere.
#[test]
fn imports_lead_to_the_one_file_they_name() {
    let mut cases: Vec<(&str, BTreeSet<&str>, String)> = Vec::new();
    for line in include_str!("languages/links.txt").lines() {
        if let Some((from, to)) = line.strip_prefix("@@ ").and_then(|it| it.split_once(" ->")) {
            cases.push((from, to.split_whitespace().collect(), String::new()));
        } else if let Some((.., text)) = cases.last_mut() {
            text.push_str(line);
            text.push('\n');
        }
    }
    let files: BTreeSet<&str> = cases
        .iter()
        .flat_map(|(from, to, _)| std::iter::once(*from).chain(to.iter().copied()))
        .collect();
    let resolver = Resolver::new(files.iter().copied());
    let mut wrong = Vec::new();
    for (from, to, text) in &cases {
        let found = extract(from, text.as_bytes(), false);
        let linked: BTreeSet<String> = found
            .imports
            .iter()
            .flat_map(|import| resolver.resolve_all(from, import))
            .collect();
        if !linked.iter().map(String::as_str).eq(to.iter().copied()) {
            let read: Vec<&str> = found
                .imports
                .iter()
                .map(|one| one.spelling.as_str())
                .collect();
            wrong.push(format!(
                "{from}: want {to:?}, linked {linked:?}, read {read:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a component's script declares stays inside it: a test using some
/// other `url` is no test of the component, one importing it is.
#[test]
fn a_component_is_tested_by_what_imports_it_not_by_a_shared_local_name() -> TestResult {
    let card = "---\nconst url = Astro.props.url;\n---\n<a href={url}>go</a>\n";
    let page = "---\nimport Card from '../ui/Card.astro';\n---\n<Card url=\"/\" />\n";
    let loose = "import { url } from 'site';\ntest('links', () => visit(url));\n";
    let own = "import Panel from '../src/ui/Panel.vue';\ntest('panel', () => mount(Panel));\n";
    let repo = TestRepo::build(
        "component-impact",
        &[
            ("src/ui/Card.astro", card),
            (
                "src/ui/Panel.vue",
                "<script setup>\nconst url = 1;\n</script>\n",
            ),
            ("src/pages/index.astro", page),
            ("test/links.test.ts", loose),
            ("test/panel.test.ts", own),
        ],
    )?;
    let reader = repo.reader()?;
    for (file, users, tests) in [
        ("src/ui/Card.astro", vec!["src/pages/index.astro"], vec![]),
        ("src/ui/Panel.vue", vec![], vec!["test/panel.test.ts"]),
    ] {
        let request = impact_request(Target::File(file.to_owned()));
        let Answer::Found(found) = impact_with_source(&reader, Some(&repo.root), &request)? else {
            return Err(format!("{file} must resolve").into());
        };
        let callers: Vec<&str> = found
            .callers
            .items
            .iter()
            .map(|c| c.path.as_str())
            .collect();
        let covering: Vec<&str> = found.tests.items.iter().map(|t| t.path.as_str()).collect();
        assert_eq!((callers, covering), (users, tests), "{file}");
    }
    Ok(())
}

#[test]
fn users_of_a_file_are_read_past_blank_lines() -> TestResult {
    let repo = TestRepo::build(
        "blank-lines",
        &[
            ("lib/store.rb", "def save\n  1\nend\n"),
            (
                "lib/user.rb",
                "# Uses it.\n\nrequire_relative 'store'\n\nsave\n",
            ),
        ],
    )?;
    let request = refs_request(Target::Auto("lib/store.rb".into()));
    let Answer::Found(found) = refs(&repo.reader()?, &repo.root, &request)? else {
        return Err("the file must resolve".into());
    };
    let lines: Vec<(&str, u32)> = found
        .groups
        .iter()
        .flat_map(|group| group.lines.iter().map(|at| (group.path.as_str(), at.line)))
        .collect();
    assert_eq!(lines, [("lib/user.rb", 3)]);
    Ok(())
}
