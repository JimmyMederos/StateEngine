//! `impact` lists every file whose code names its target: verified callers
//! first, possible ones labelled, and never another definition's callers.
mod support;

use se_atlas::index::custody::FULL_READ_LIMIT;
use se_atlas::query::{
    Answer, Target,
    impact::{CallerVia, Impact, ImpactRequest, MAX_CALLERS, impact_with_source},
    refs::{Refs, RefsRequest, refs},
};
use std::{collections::BTreeSet, time::Duration};
use support::{TestRepo, TestResult};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// The default question an agent asks: no name-only mentions wanted.
fn impact_of(repo: &TestRepo, target: Target) -> Outcome<Impact> {
    let mut request = ImpactRequest::new(target);
    request.include_name_only = false;
    // A loaded machine must not turn a whole answer into a late one.
    request.deadline = Duration::from_secs(30);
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

#[test]
fn a_test_named_after_its_target_is_no_other_definition_of_it() -> TestResult {
    let manifest = ("Cargo.toml", "[package]\nname = \"fixture\"\n");
    let own = ("src/lib.rs", "pub fn my_unique_fn() {}\n");
    for test in [
        "#[test]\nfn my_unique_fn() {\n    fixture::my_unique_fn();\n}\n",
        "#[test] fn my_unique_fn() { fixture::my_unique_fn(); }\n",
        "#[test]\nfn my_unique_fn() {\n    use fixture::*;\n    assert!(run(my_unique_fn()));\n}\n",
    ] {
        let test = ("tests/same_name_test.rs", test);
        // Without a manifest no import resolves, and only the name is left.
        for tree in [&[manifest, own, test][..], &[own, test]] {
            let repo = TestRepo::build("same-name-test", tree)?;
            let target = Target::Auto("src/lib.rs::my_unique_fn".into());
            let found = refs_of(&repo, target.clone())?;
            assert!(files(&found).contains(test.0), "{tree:?}: {found:?}");
            let found = impact_of(&repo, target)?;
            assert_eq!(tests(&found), [test.0], "{tree:?}");
            assert!(found.tests.items.iter().all(|t| t.names_target), "{tree:?}");
        }
    }
    Ok(())
}

#[test]
fn a_root_crate_is_known_by_its_own_name_and_no_other() -> TestResult {
    let repo = TestRepo::build(
        "root-crate-name",
        &[
            ("Cargo.toml", "[package]\nname = \"fixture\"\n"),
            ("src/lib.rs", "pub fn swap() {}\n"),
            ("examples/own.rs", "fn main() { fixture::swap(); }\n"),
            (
                "examples/other.rs",
                "fn main() { std::mem::swap(&mut 1, &mut 2); }\n",
            ),
        ],
    )?;
    let target = Target::Auto("src/lib.rs::swap".into());
    let found = refs_of(&repo, target.clone())?;
    assert_eq!(files(&found), BTreeSet::from(["examples/own.rs"]));
    let found = impact_of(&repo, target)?;
    assert_eq!(callers(&found), [("examples/own.rs", CallerVia::Imports)]);
    Ok(())
}

#[test]
fn helpers_of_one_name_in_two_test_files_stay_apart() -> TestResult {
    let helper = "fn shared_name() -> u32 { 1 }\n#[test]\nfn uses() { shared_name(); }\n";
    let repo = TestRepo::build(
        "test-helper-homonyms",
        &[("tests/one.rs", helper), ("tests/two.rs", helper)],
    )?;
    let target = Target::Auto("tests/one.rs::shared_name".into());
    let found = refs_of(&repo, target.clone())?;
    assert!(!files(&found).contains("tests/two.rs"), "{found:?}");
    let found = impact_of(&repo, target)?;
    assert!(tests(&found).is_empty(), "{:?}", found.tests);
    Ok(())
}

#[test]
fn a_test_file_is_never_matched_by_its_own_helper_names() -> TestResult {
    let repo = TestRepo::build(
        "test-file-target",
        &[
            (
                "crates/one/tests/edited.rs",
                "fn files() -> u32 { 1 }\n#[test]\nfn counts() { assert_eq!(files(), 1); }\n",
            ),
            (
                "crates/two/src/capture/command_tests.rs",
                "use helpers::*;\n#[test]\nfn captures() { assert_eq!(files(), 2); }\n",
            ),
        ],
    )?;
    let found = impact_of(&repo, Target::File("crates/one/tests/edited.rs".into()))?;
    assert!(tests(&found).is_empty(), "{:?}", found.tests);
    assert!(callers(&found).is_empty(), "{:?}", found.callers);
    assert!(!found.deadline_reached && !found.incomplete.any());
    Ok(())
}

/// Source past the full-read limit: `head`, then blank lines.
fn oversized(head: &str) -> String {
    let blank = format!("{}\n", " ".repeat(1023));
    format!(
        "{head}{}",
        blank.repeat(FULL_READ_LIMIT as usize / 1024 + 1)
    )
}

#[test]
fn a_caller_read_in_part_never_proves_that_no_test_exists() -> TestResult {
    let caller = "use crate::deep::untested;\npub fn run_it() -> u32 { untested() }\n";
    let repo = TestRepo::build(
        "partial-caller",
        &[
            ("src/lib.rs", "mod deep;\npub mod caller;\n"),
            ("src/deep.rs", "pub fn untested() -> u32 { 1 }\n"),
            ("src/caller.rs", caller),
        ],
    )?;
    let whole = impact_of(&repo, Target::Symbol("untested".into()))?;
    assert!(!whole.tests.more_is_floor && !whole.incomplete.any());
    repo.repo.write("src/caller.rs", &oversized(caller))?;
    let part = impact_of(&repo, Target::Symbol("untested".into()))?;
    assert!(tests(&part).is_empty(), "{:?}", part.tests);
    assert!(part.incomplete.partial_source, "{:?}", part.incomplete);
    assert!(part.tests.more_is_floor);
    Ok(())
}

#[test]
fn a_test_read_in_part_leaves_the_listed_tests_a_floor() -> TestResult {
    let repo = TestRepo::build(
        "partial-test",
        &[
            (
                "lib/store.py",
                "class Store:\n    def persist_all(self):\n        return 1\n",
            ),
            (
                "tests/test_known.py",
                "from lib.store import Store\n\ndef test_known():\n    assert Store().persist_all() == 1\n",
            ),
            (
                "tests/test_long.py",
                "def test_long(store):\n    assert store.persist_all() == 1\n",
            ),
        ],
    )?;
    let target = || Target::Symbol("persist_all".into());
    let whole = impact_of(&repo, target())?;
    assert_eq!(tests(&whole).len(), 2, "{:?}", whole.tests);
    assert!(!whole.tests.more_is_floor);
    repo.repo.write("tests/test_long.py", &oversized(""))?;
    let part = impact_of(&repo, target())?;
    assert_eq!(tests(&part), ["tests/test_known.py"]);
    assert!(part.incomplete.partial_source && part.tests.more_is_floor);
    Ok(())
}

#[test]
fn whole_file_target_leaves_dependent_relation_unchecked() -> TestResult {
    let repo = TestRepo::build(
        "whole-file-relation",
        &[
            ("src/w.ts", "export function alpha() { return 1; }\n"),
            (
                "src/caller.ts",
                "import { alpha } from './w';\nexport function run() { return alpha(); }\n",
            ),
            (
                "src/outer.ts",
                "import { run } from './caller';\nexport function main() { return run(); }\n",
            ),
        ],
    )?;
    let found = impact_of(&repo, Target::File("src/w.ts".into()))?;
    assert_eq!(found.callers.items.len(), 2, "{:?}", found.callers.items);
    assert!(
        found.callers.items.iter().all(|c| c.relation.is_none()),
        "whole-file targets must not guess Indirect or Caller: {:?}",
        found.callers.items
    );
    Ok(())
}

#[test]
fn ts_reexport_with_wrapper_call_is_not_a_direct_caller() -> TestResult {
    use se_types::code::DependentRelation;
    let repo = TestRepo::build(
        "ts-reexport-wrapper",
        &[
            (
                "src/def.ts",
                "export function target() { return 1; }\nexport function outer() { return target(); }\n",
            ),
            (
                "src/real.ts",
                "import { target } from './def';\nexport function useTarget() { return target(); }\n",
            ),
            (
                "src/reexport_and_outer.ts",
                "export { target } from './def';\nimport { outer } from './def';\nexport function run() { return outer(); }\n",
            ),
            (
                "src/only_outer.ts",
                "import { outer } from './def';\nexport function viaOuter() { return outer(); }\n",
            ),
            (
                "src/downstream.ts",
                "import { run } from './reexport_and_outer';\nexport function app() { return run(); }\n",
            ),
        ],
    )?;
    let found = impact_of(&repo, Target::Auto("src/def.ts::target".into()))?;
    let relation_of = |path: &str| {
        found
            .callers
            .items
            .iter()
            .find(|c| c.path == path)
            .map(|c| c.relation)
    };
    assert_eq!(
        relation_of("src/real.ts"),
        Some(Some(DependentRelation::Caller)),
        "{:?}",
        found.callers.items
    );
    assert_eq!(
        relation_of("src/reexport_and_outer.ts"),
        Some(Some(DependentRelation::Indirect)),
        "re-exporting target while calling only outer() must not claim Caller: {:?}",
        found.callers.items
    );
    assert_eq!(
        relation_of("src/only_outer.ts"),
        Some(Some(DependentRelation::Indirect)),
        "{:?}",
        found.callers.items
    );
    assert_eq!(
        relation_of("src/downstream.ts"),
        Some(Some(DependentRelation::Indirect)),
        "transitive dependents of wrapper callers stay reachable: {:?}",
        found.callers.items
    );
    Ok(())
}

#[test]
fn go_same_package_wrapper_and_field_shadow_are_not_direct_callers() -> TestResult {
    use se_types::code::DependentRelation;
    let repo = TestRepo::build(
        "go-sibling-relation",
        &[
            (
                "pkg/target.go",
                "package demo\n\nfunc Target() int { return 1 }\nfunc Outer() int { return Target() }\n",
            ),
            (
                "pkg/real.go",
                "package demo\n\nfunc Real() int { return Target() }\n",
            ),
            (
                "pkg/onlyouter.go",
                "package demo\n\nfunc CallOuter() int { return Outer() }\n",
            ),
            (
                "pkg/shadow.go",
                "package demo\n\ntype Config struct {\n\tTarget string\n}\n\nfunc UseField(c Config) string { return c.Target }\n",
            ),
            (
                "pkg/shadow_method.go",
                "package demo\n\ntype Box struct{}\nfunc (Box) Target() int { return 2 }\nfunc UseMethod(b Box) int { return b.Target() }\n",
            ),
        ],
    )?;
    let found = impact_of(&repo, Target::Auto("pkg/target.go::Target".into()))?;
    let relation_of = |items: &[se_atlas::query::impact::Caller], path: &str| {
        items.iter().find(|c| c.path == path).map(|c| c.relation)
    };
    assert_eq!(
        relation_of(&found.callers.items, "pkg/real.go"),
        Some(Some(DependentRelation::Caller)),
        "{:?}",
        found.callers.items
    );
    assert_eq!(
        relation_of(&found.callers.items, "pkg/onlyouter.go"),
        Some(Some(DependentRelation::Indirect)),
        "onlyouter.go calls Outer(), not Target(): {:?}",
        found.callers.items
    );
    assert_eq!(
        relation_of(&found.callers.items, "pkg/shadow.go"),
        None,
        "field-only c.Target must not be labeled Caller: {:?}",
        found.callers.items
    );
    assert_ne!(
        relation_of(&found.callers.items, "pkg/shadow_method.go"),
        Some(Some(DependentRelation::Caller)),
        "b.Target() on unrelated struct must not be labeled verified Caller: {:?}",
        found.callers.items
    );

    // Even with include_name_only=true, shadow.go is at most PossibleCaller, never Caller.
    let mut with_mentions = ImpactRequest::new(Target::Auto("pkg/target.go::Target".into()));
    with_mentions.deadline = Duration::from_secs(30);
    let Answer::Found(all) = impact_with_source(&repo.reader()?, Some(&repo.root), &with_mentions)?
    else {
        return Err("target did not resolve".into());
    };
    assert_eq!(
        relation_of(&all.callers.items, "pkg/shadow.go"),
        Some(Some(DependentRelation::PossibleCaller)),
        "{:?}",
        all.callers.items
    );
    Ok(())
}

#[test]
fn go_same_package_recall_covers_switch_map_slice_mul_multiline_dot_and_methods() -> TestResult {
    use se_types::code::DependentRelation;
    let repo = TestRepo::build(
        "go-sibling-recall",
        &[
            ("go.mod", "module example.com/demo\n\ngo 1.22\n"),
            (
                "kind/kind.go",
                "package kind\n\ntype Kind int\n\nconst KindA Kind = 0\nconst KindB Kind = 1\nconst HeaderLen = 4\nconst Target = 3\n",
            ),
            (
                "kind/classify.go",
                "package kind\n\nfunc Classify(k Kind) bool {\n\tswitch k {\n\tcase KindA, KindB:\n\t\treturn true\n\t}\n\treturn false\n}\n",
            ),
            (
                "kind/names.go",
                "package kind\n\nvar Names = map[Kind]string{KindB: \"b\"}\n",
            ),
            (
                "kind/slice.go",
                "package kind\n\nfunc Body(b []byte) []byte { return b[HeaderLen:] }\n",
            ),
            (
                "kind/mul.go",
                "package kind\n\nfunc G(n int) int { return n }\nfunc Scale(x int) int { return G(Target*x) }\n",
            ),
            (
                "kind/multiline_shadow.go",
                "package kind\n\ntype Box struct{}\nfunc (Box) Target() int { return 2 }\nfunc UseMultiline(b Box) int {\n\treturn b.\n\t\tTarget()\n}\n",
            ),
            (
                "app/app.go",
                "package app\n\nimport \"example.com/demo/kind\"\n\nfunc Run(k kind.Kind) bool { return kind.Classify(k) }\n",
            ),
            (
                "store/store.go",
                "package store\n\ntype Store struct{}\nfunc (s *Store) store() int { return 1 }\n",
            ),
            (
                "store/use.go",
                "package store\n\nfunc Save(s *Store) int { return s.store() }\n",
            ),
        ],
    )?;
    let relation_of = |found: &Impact, path: &str| {
        found
            .callers
            .items
            .iter()
            .find(|c| c.path == path)
            .map(|c| c.relation)
    };

    let kind_b = impact_of(&repo, Target::Auto("kind/kind.go::KindB".into()))?;
    assert_eq!(
        relation_of(&kind_b, "kind/classify.go"),
        Some(Some(DependentRelation::Caller)),
        "case KindA, KindB: must be a Caller: {:?}",
        kind_b.callers.items
    );
    assert_eq!(
        relation_of(&kind_b, "kind/names.go"),
        Some(Some(DependentRelation::Caller)),
        "map[Kind]string{{KindB: ...}} must be a Caller: {:?}",
        kind_b.callers.items
    );
    assert_eq!(
        relation_of(&kind_b, "app/app.go"),
        Some(Some(DependentRelation::Indirect)),
        "transitive app/app.go importing kind.Classify must stay reachable: {:?}",
        kind_b.callers.items
    );

    let header_len = impact_of(&repo, Target::Auto("kind/kind.go::HeaderLen".into()))?;
    assert_eq!(
        relation_of(&header_len, "kind/slice.go"),
        Some(Some(DependentRelation::Caller)),
        "b[HeaderLen:] must be a Caller: {:?}",
        header_len.callers.items
    );

    let target = impact_of(&repo, Target::Auto("kind/kind.go::Target".into()))?;
    assert_eq!(
        relation_of(&target, "kind/mul.go"),
        Some(Some(DependentRelation::Caller)),
        "G(Target*x) must be a Caller: {:?}",
        target.callers.items
    );
    assert_ne!(
        relation_of(&target, "kind/multiline_shadow.go"),
        Some(Some(DependentRelation::Caller)),
        "multiline b.\\nTarget() on unrelated struct must not be a Caller: {:?}",
        target.callers.items
    );

    let method = impact_of(&repo, Target::Auto("store/store.go::store".into()))?;
    assert_eq!(
        relation_of(&method, "store/use.go"),
        Some(Some(DependentRelation::Caller)),
        "s.store() must be a Caller when target is a Go method: {:?}",
        method.callers.items
    );
    Ok(())
}

#[test]
fn ts_direct_caller_with_shorter_dependent_route_keeps_caller_label_and_rank() -> TestResult {
    use se_types::code::DependentRelation;
    let repo = TestRepo::build(
        "ts-nested-barrel-vs-shorter-dependent",
        &[
            ("src/target.ts", "export function target() { return 1; }\n"),
            ("src/barrel1.ts", "export { target } from './target';\n"),
            ("src/barrel2.ts", "export { target } from './barrel1';\n"),
            (
                "src/x.ts",
                "import { target } from './target';\nexport function helper() { return target(); }\n",
            ),
            (
                "src/y.ts",
                "import { target } from './barrel2';\nimport { helper } from './x';\nexport function run() { return target() + helper(); }\n",
            ),
            (
                "src/only_x.ts",
                "import { helper } from './x';\nexport function wrap() { return helper(); }\n",
            ),
        ],
    )?;
    let found = impact_of(&repo, Target::Auto("src/target.ts::target".into()))?;
    let y_idx = found
        .callers
        .items
        .iter()
        .position(|c| c.path == "src/y.ts")
        .ok_or("src/y.ts missing from impact callers")?;
    let only_x_idx = found
        .callers
        .items
        .iter()
        .position(|c| c.path == "src/only_x.ts")
        .ok_or("src/only_x.ts missing from impact callers")?;
    let y = &found.callers.items[y_idx];
    assert_eq!(
        y.relation,
        Some(DependentRelation::Caller),
        "y.ts calls target() via nested barrels and must not be Indirect: {y:?}"
    );
    assert_eq!(
        y.depth, 2,
        "shortest 2-hop dependency path still wins per graph_truth_correctness: {y:?}"
    );
    assert_eq!(
        y.chain,
        vec![
            "src/target.ts".to_owned(),
            "src/x.ts".to_owned(),
            "src/y.ts".to_owned(),
        ],
        "{y:?}"
    );
    assert!(
        y_idx < only_x_idx,
        "direct caller y.ts must rank ahead of indirect dependent only_x.ts: {:?}",
        found.callers.items
    );
    assert_eq!(
        found.callers.items[only_x_idx].relation,
        Some(DependentRelation::Indirect)
    );
    Ok(())
}

/// `ids!(AgentId, RoomId)` is no part of `RoomId`, so whoever changes what the
/// macro calls is not sent to the users of the last name on that line.
#[test]
fn a_name_passed_to_a_macro_is_not_the_code_around_the_call() -> TestResult {
    let repo = TestRepo::build(
        "macro-names",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                "mod id;\nmod agents;\nmod rooms;\npub use id::*;\n",
            ),
            (
                "src/id.rs",
                "macro_rules! ids {\n    ($($name:ident),+) => { $(\n        pub struct $name(String);\n        const _: bool = known(stringify!($name));\n    )+ };\n}\nids!(AgentId, RoomId);\nconst fn known(text: &str) -> bool {\n    text.is_empty()\n}\n",
            ),
            (
                "src/agents.rs",
                "use crate::AgentId;\npub fn agent(id: AgentId) -> AgentId { id }\n",
            ),
            (
                "src/rooms.rs",
                "use crate::RoomId;\npub fn room(id: RoomId) -> RoomId { id }\n",
            ),
        ],
    )?;
    assert_eq!(
        callers(&impact_of(&repo, Target::Auto("known".into()))?),
        []
    );
    let found = refs_of(&repo, Target::Auto("ids".into()))?;
    let lines: Vec<_> = found.groups.iter().flat_map(|g| &g.lines).collect();
    assert!(lines.iter().any(|line| line.line == 7), "{lines:?}");
    assert!(
        lines.iter().all(|line| line.enclosing.is_none()),
        "{lines:?}"
    );
    // The names themselves are still found, with their users.
    let rooms = refs_of(&repo, Target::Auto("RoomId".into()))?;
    assert!(files(&rooms).contains("src/rooms.rs"));
    Ok(())
}
