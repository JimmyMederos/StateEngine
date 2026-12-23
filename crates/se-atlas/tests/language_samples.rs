//! One short file per language, with the exact definitions Atlas must list
//! and the lines that call one of them. Every sample hides look-alikes in
//! comments and strings, so a rule that reads those fails here.
mod support;

use se_atlas::{
    index::extract::{extract, imports::Resolver},
    query::{
        Answer, Target,
        impact::{ImpactRequest, impact_with_source},
        refs::{RefsRequest, refs},
    },
};
use se_types::code::ReferenceKind;
use std::collections::BTreeSet;
use support::{TestRepo, TestResult};

const GROUPS: &[&str] = &[
    include_str!("languages/scripting.txt"),
    include_str!("languages/general.txt"),
    include_str!("languages/functional.txt"),
    include_str!("languages/hardware.txt"),
    include_str!("languages/data.txt"),
    include_str!("languages/embedded.txt"),
    include_str!("languages/unlisted.txt"),
];

#[derive(Default)]
struct Sample<'a> {
    path: &'a str,
    text: String,
    /// `line kind name`, one per definition.
    defines: BTreeSet<&'a str>,
    /// A name and where it is called: a line here, or `path:line`.
    calls: Vec<(&'a str, BTreeSet<String>)>,
}

/// `@@ path` starts a sample, `@@ has` its definitions and `@@ calls name
/// places` its callers.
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
            let mut request = RefsRequest::new(target);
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
        let request = ImpactRequest::new(Target::File(file.to_owned()));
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
