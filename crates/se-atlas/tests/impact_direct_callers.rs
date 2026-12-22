//! `impact` lists every file whose code names its target: verified callers
//! first, possible ones labelled, and never another definition's callers.
mod support;

use se_atlas::query::{
    Answer, Target,
    impact::{CallerVia, Impact, ImpactRequest, MAX_CALLERS, impact_with_source},
    refs::{Refs, RefsRequest, refs},
};
use std::collections::BTreeSet;
use support::{TestRepo, TestResult};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// The default question an agent asks: no name-only mentions wanted.
fn impact_of(repo: &TestRepo, target: Target) -> Outcome<Impact> {
    let mut request = ImpactRequest::new(target);
    request.include_name_only = false;
    match impact_with_source(&repo.reader()?, Some(&repo.root), &request)? {
        Answer::Found(found) => Ok(found),
        other => Err(format!("target did not resolve: {other:?}").into()),
    }
}

fn refs_of(repo: &TestRepo, target: Target) -> Outcome<Refs> {
    match refs(&repo.reader()?, &repo.root, &RefsRequest::new(target))? {
        Answer::Found(found) => Ok(found),
        other => Err(format!("target did not resolve: {other:?}").into()),
    }
}

fn files(found: &Refs) -> BTreeSet<&str> {
    found.groups.iter().map(|g| g.path.as_str()).collect()
}

fn callers(found: &Impact) -> Vec<(&str, CallerVia)> {
    let items = found.callers.items.iter();
    items.map(|c| (c.path.as_str(), c.via)).collect()
}

fn tests(found: &Impact) -> Vec<&str> {
    found.tests.items.iter().map(|t| t.path.as_str()).collect()
}

#[test]
fn callers_through_a_facade_are_never_crowded_out_by_its_other_importers() -> TestResult {
    let mut files = vec![
        (
            "crates/ticket/Cargo.toml".to_owned(),
            "[package]\nname = \"ticket\"\n".to_owned(),
        ),
        (
            "crates/ticket/src/lib.rs".to_owned(),
            "mod session;\npub use session::{launch_id, other};\n".to_owned(),
        ),
        (
            "crates/ticket/src/session.rs".to_owned(),
            "pub fn launch_id() -> u32 { 1 }\npub fn other() -> u32 { 2 }\n".to_owned(),
        ),
        (
            "crates/app/Cargo.toml".to_owned(),
            "[package]\nname = \"app\"\n[dependencies]\nticket = { path = \"../ticket\" }\n"
                .to_owned(),
        ),
        (
            "crates/app/src/zz_caller.rs".to_owned(),
            "pub fn start() -> u32 { ticket::launch_id() }\n".to_owned(),
        ),
    ];
    for n in 0..MAX_CALLERS + 5 {
        files.push((
            format!("crates/app/src/m{n:02}.rs"),
            format!("use ticket::other;\npub fn f{n}() -> u32 {{ other() }}\n"),
        ));
    }
    let borrowed: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let repo = TestRepo::build("facade-callers", &borrowed)?;
    let found = impact_of(&repo, Target::Symbol("launch_id".into()))?;
    assert_eq!(
        callers(&found),
        [
            ("crates/ticket/src/lib.rs", CallerVia::Imports),
            ("crates/app/src/zz_caller.rs", CallerVia::Imports),
        ],
        "a file that only passes the symbol on carries nothing to its importers"
    );
    assert_eq!(found.callers.more, 0);
    Ok(())
}

#[test]
fn an_unresolved_call_is_a_possible_caller_and_a_comment_is_none() -> TestResult {
    let repo = TestRepo::build(
        "possible-callers",
        &[
            (
                "db/query.py",
                "class QuerySet:\n    def bulk_create(self, objs):\n        return objs\n",
            ),
            (
                "app/verified.py",
                "from db.query import QuerySet\n\ndef load():\n    return QuerySet().bulk_create([])\n",
            ),
            (
                "app/possible.py",
                "def save(manager):\n    return manager.bulk_create([])\n",
            ),
            (
                "app/comment.py",
                "# bulk_create is slow\ndef nothing():\n    return \"bulk_create\"\n",
            ),
            (
                "tests/test_save.py",
                "def test_save(manager):\n    assert manager.bulk_create([]) == []\n",
            ),
        ],
    )?;
    let found = impact_of(&repo, Target::Symbol("bulk_create".into()))?;
    assert_eq!(
        callers(&found),
        [
            ("app/verified.py", CallerVia::Imports),
            ("app/possible.py", CallerVia::Possible),
        ]
    );
    assert_eq!(tests(&found), ["tests/test_save.py"]);
    let test = found.tests.items.first().ok_or("no test")?;
    assert!(test.how.is_none() && test.names_target, "{test:?}");
    Ok(())
}

const MERGE_PATHS: &[(&str, &str)] = &[
    (
        "src/client/utils.ts",
        "export const mergePath = (base: string, path: string) => base + path\n",
    ),
    (
        "src/utils/url.ts",
        "export const mergePath: (...paths: string[]) => string = (...paths) => paths.join('/')\n",
    ),
    (
        "src/client/client.ts",
        "import { mergePath } from './utils'\nexport const go = () => mergePath('a', 'b')\n",
    ),
    (
        "src/hono.ts",
        "import { mergePath } from './utils/url'\nexport const route = () => mergePath('a')\n",
    ),
    (
        "src/client/utils.test.ts",
        "import { mergePath } from './utils'\nit('joins', () => mergePath('a', 'b'))\n",
    ),
    (
        "src/utils/url.test.ts",
        "import { mergePath } from './url'\nit('joins', () => mergePath('a'))\n",
    ),
    (
        "src/own.ts",
        "function mergePath() { return 1 }\nexport const own = () => mergePath()\n",
    ),
];

#[test]
fn two_definitions_of_one_name_keep_their_callers_apart() -> TestResult {
    let repo = TestRepo::build("merge-path", MERGE_PATHS)?;
    let client = ["src/client/client.ts", "src/client/utils.test.ts"];
    let url = ["src/hono.ts", "src/utils/url.test.ts"];
    let in_file = |path: &str| Target::InFile {
        path: path.to_owned(),
        name: "mergePath".to_owned(),
    };
    for (path, own) in [("src/client/utils.ts", client), ("src/utils/url.ts", url)] {
        for target in [
            Target::Auto(format!("{path}:1")),
            Target::Auto(format!("{path}::mergePath")),
            in_file(path),
        ] {
            let found = refs_of(&repo, target.clone())?;
            assert_eq!(files(&found), BTreeSet::from(own), "{target:?}");
            let found = impact_of(&repo, target.clone())?;
            let reached: BTreeSet<&str> = callers(&found)
                .into_iter()
                .map(|(path, _)| path)
                .chain(tests(&found))
                .collect();
            assert_eq!(reached, BTreeSet::from(own), "{target:?}");
        }
    }
    Ok(())
}

#[test]
fn an_ambiguous_name_says_which_definition_each_file_reaches() -> TestResult {
    let two = &MERGE_PATHS[..MERGE_PATHS.len() - 1];
    let repo = TestRepo::build("merge-path-both", two)?;
    let wanted = [
        ("src/client/client.ts", "src/client/utils.ts"),
        ("src/client/utils.test.ts", "src/client/utils.ts"),
        ("src/hono.ts", "src/utils/url.ts"),
        ("src/utils/url.test.ts", "src/utils/url.ts"),
    ];
    let found = refs_of(&repo, Target::Symbol("mergePath".into()))?;
    let labelled: BTreeSet<(&str, &str)> = found
        .groups
        .iter()
        .filter_map(|g| Some((g.path.as_str(), g.definition.as_deref()?)))
        .collect();
    assert_eq!(labelled, BTreeSet::from(wanted));

    let found = impact_of(&repo, Target::Symbol("mergePath".into()))?;
    let direct = found.callers.items.iter().map(|c| (&c.path, &c.definition));
    let covering = found.tests.items.iter().map(|t| (&t.path, &t.definition));
    let labelled: BTreeSet<(&str, &str)> = direct
        .chain(covering)
        .filter_map(|(path, of)| Some((path.as_str(), of.as_deref()?)))
        .collect();
    assert_eq!(labelled, BTreeSet::from(wanted));

    // One definition needs no label.
    let found = impact_of(&repo, Target::Auto("src/utils/url.ts:1".into()))?;
    assert!(found.callers.items.iter().all(|c| c.definition.is_none()));
    Ok(())
}

#[test]
fn a_member_call_stays_possible_whichever_type_declares_the_name() -> TestResult {
    let repo = TestRepo::build(
        "member-homonyms",
        &[
            (
                "a.py",
                "class Alpha:\n    def persist(self):\n        return 1\n",
            ),
            (
                "b.py",
                "class Beta:\n    def persist(self):\n        return 2\n",
            ),
            ("use.py", "def run(thing):\n    return thing.persist()\n"),
        ],
    )?;
    let found = impact_of(&repo, Target::Auto("a.py:2".into()))?;
    assert_eq!(callers(&found), [("use.py", CallerVia::Possible)]);
    Ok(())
}

#[test]
fn weak_evidence_of_a_test_is_shown_before_none_is_claimed() -> TestResult {
    let repo = TestRepo::build(
        "last-look",
        &[
            ("src/lib.rs", "mod deep;\nmod quiet;\npub mod caller;\n"),
            (
                "src/deep.rs",
                "pub fn with_inline_tested_caller() -> u32 { 1 }\n",
            ),
            (
                "src/caller.rs",
                "use crate::deep::with_inline_tested_caller;\npub fn run_it() -> u32 { with_inline_tested_caller() }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn runs() { assert_eq!(super::run_it(), 1); }\n}\n",
            ),
            ("src/quiet.rs", "pub fn never_tested() -> u32 { 3 }\n"),
            (
                "lib/features.py",
                "class Features:\n    def supports_json(self):\n        return True\n",
            ),
            (
                "tests/test_features.py",
                "def test_json(connection):\n    if connection.features.supports_json:\n        assert True\n",
            ),
            (
                "tools/helper.py",
                "def shared_step():\n    return 1\n\ndef unique_entry():\n    return shared_step()\n",
            ),
            (
                "tests/test_entry.py",
                "from somewhere import unique_entry\n\ndef test_entry():\n    assert unique_entry() == 1\n",
            ),
        ],
    )?;
    let of = |name: &str| impact_of(&repo, Target::Symbol(name.into()));
    let inline = of("with_inline_tested_caller")?;
    assert_eq!(tests(&inline), ["src/caller.rs"]);
    assert!(
        callers(&inline).contains(&("src/caller.rs", CallerVia::Imports)),
        "a caller listed for its inline tests is still a caller"
    );
    assert_eq!(tests(&of("supports_json")?), ["tests/test_features.py"]);
    assert_eq!(tests(&of("shared_step")?), ["tests/test_entry.py"]);
    let file = impact_of(&repo, Target::File("tools/helper.py".into()))?;
    assert_eq!(tests(&file), ["tests/test_entry.py"]);
    let none = of("never_tested")?;
    assert!(tests(&none).is_empty(), "{:?}", none.tests);
    assert!(!none.tests.more_is_floor && !none.incomplete.any());
    Ok(())
}
