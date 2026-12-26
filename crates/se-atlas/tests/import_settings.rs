//! Imports that need more than the importing file to follow: names mapped by
//! `tsconfig.json`, packages of a workspace, and Rust modules kept where only
//! their declaration says.
mod support;

use se_atlas::query::{Answer, Target, impact, refs};
use support::{TestRepo, TestResult, impact_request, refs_request};

type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// `spelling -> file` for every import of `path`, `-` where none is known.
fn links(repo: &TestRepo, path: &str) -> Outcome<Vec<String>> {
    let mut select = repo.store.connection().prepare(
        "SELECT i.spelling, coalesce(t.path, '-') FROM imp i
         JOIN files f ON f.id = i.file LEFT JOIN files t ON t.id = i.target_file
         WHERE f.path=?1 ORDER BY 1, 2",
    )?;
    let rows = select.query_map([path], |row| {
        let (spelling, target): (String, String) = (row.get(0)?, row.get(1)?);
        Ok(format!("{spelling} -> {target}"))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn change(repo: &mut TestRepo, path: &str, text: &str) -> Outcome<()> {
    repo.repo.write(path, text)?;
    repo.store
        .index_path(&repo.root, &mut repo.resolver, path)?;
    repo.store.relink(&repo.resolver)?;
    Ok(())
}

fn remove(repo: &mut TestRepo, path: &str) -> Outcome<()> {
    std::fs::remove_file(repo.repo.join(path))?;
    repo.store
        .index_path(&repo.root, &mut repo.resolver, path)?;
    repo.store.relink(&repo.resolver)?;
    Ok(())
}

const USE: &str = "import { log } from '@/log';\n";

#[test]
fn names_a_tsconfig_maps_lead_to_their_files() -> TestResult {
    let repo = TestRepo::build(
        "tsconfig",
        &[
            (
                "tsconfig.base.json",
                "{\n  // shared by every app\n  \"compilerOptions\": { \"paths\": { \"~shared/*\": [\"./shared/*\"], }, },\n}\n",
            ),
            ("shared/clock.ts", "export const now = () => 1;\n"),
            // Inherits its paths, which stay written from the base file.
            (
                "apps/a/tsconfig.json",
                "{ \"extends\": \"../../tsconfig.base.json\" }",
            ),
            (
                "apps/a/src/main.ts",
                "import { now } from '~shared/clock';\n",
            ),
            // Overrides them, and looks bare names up from `baseUrl`.
            (
                "apps/b/tsconfig.json",
                "{ \"extends\": \"../../tsconfig.base\", \"compilerOptions\": { \"baseUrl\": \"./src\",\n \"paths\": { \"@/*\": [\"gen/*\", \"*\"], \"@/ui/*\": [\"ui/kit/*\"], \"env\": [\"env.node.ts\"] } } }",
            ),
            ("apps/b/src/log.ts", "export const log = () => {};\n"),
            (
                "apps/b/src/ui/kit/card.tsx",
                "export const Card = () => null;\n",
            ),
            ("apps/b/src/env.node.ts", "export const env = {};\n"),
            (
                "apps/b/src/pages/home.ts",
                "import { log } from '@/log';\nimport { Card } from '@/ui/card';\nimport env from 'env';\nimport * as again from 'log.js';\nimport { now } from '~shared/clock';\nimport { z } from 'zod';\n",
            ),
            // A file that only lists projects leaves the names to them.
            (
                "apps/c/tsconfig.json",
                "{ \"files\": [], \"references\": [{ \"path\": \"./tsconfig.app.json\" }] }",
            ),
            (
                "apps/c/tsconfig.app.json",
                "{ \"compilerOptions\": { \"paths\": { \"@/*\": [\"${configDir}/lib/*\"] } } }",
            ),
            ("apps/c/lib/log/index.ts", "export const log = () => {};\n"),
            ("apps/c/main.ts", USE),
            (
                "apps/c/load.ts",
                "import url from './main.ts?worker&url';\n",
            ),
        ],
    )?;
    assert_eq!(
        links(&repo, "apps/a/src/main.ts")?,
        ["~shared/clock -> shared/clock.ts"]
    );
    assert_eq!(
        links(&repo, "apps/b/src/pages/home.ts")?,
        [
            "@/log -> apps/b/src/log.ts",
            "@/ui/card -> apps/b/src/ui/kit/card.tsx",
            "env -> apps/b/src/env.node.ts",
            "log.js -> apps/b/src/log.ts",
            "zod -> -",
            "~shared/clock -> -",
        ]
    );
    assert_eq!(
        links(&repo, "apps/c/main.ts")?,
        ["@/log -> apps/c/lib/log/index.ts"]
    );
    Ok(())
}

#[test]
fn a_settings_edit_moves_links_without_touching_the_importer() -> TestResult {
    let maps = |to: &str| {
        format!("{{ \"compilerOptions\": {{ \"paths\": {{ \"@/*\": [\"{to}/*\"] }} }} }}")
    };
    let mut repo = TestRepo::build(
        "tsconfig-edit",
        &[
            ("tsconfig.json", "{ \"extends\": \"./config/names.json\" }"),
            ("config/names.json", &maps("../old")),
            ("config/other.json", &maps("../new")),
            ("old/log.ts", "export const log = 1;\n"),
            ("new/log.ts", "export const log = 2;\n"),
            ("app/main.ts", USE),
        ],
    )?;
    assert_eq!(links(&repo, "app/main.ts")?, ["@/log -> old/log.ts"]);
    change(&mut repo, "config/names.json", &maps("../new"))?;
    assert_eq!(links(&repo, "app/main.ts")?, ["@/log -> new/log.ts"]);
    change(&mut repo, "config/names.json", &maps("../old"))?;
    // A file under a name of its own is read once something extends it.
    change(
        &mut repo,
        "tsconfig.json",
        "{ \"extends\": [\"./config/names.json\", \"./config/other\"] }",
    )?;
    assert_eq!(links(&repo, "app/main.ts")?, ["@/log -> new/log.ts"]);
    remove(&mut repo, "config/other.json")?;
    assert_eq!(links(&repo, "app/main.ts")?, ["@/log -> old/log.ts"]);
    change(&mut repo, "config/other.json", &maps("../new"))?;
    assert_eq!(links(&repo, "app/main.ts")?, ["@/log -> new/log.ts"]);
    remove(&mut repo, "tsconfig.json")?;
    assert_eq!(links(&repo, "app/main.ts")?, ["@/log -> -"]);
    Ok(())
}

const KIT: &str = "{ \"name\": \"@acme/kit\", \"exports\": {\n  \".\": { \"types\": \"./dist/index.d.ts\", \"default\": \"./dist/index.mjs\" },\n  \"./*\": \"./dist/esm/*.js\", \"./private/*\": null, \"./raw\": \"./raw.ts\" },\n \"imports\": { \"#log\": \"./src/log.ts\", \"#ui/*\": { \"default\": \"./src/ui/*.tsx\" } } }";
const KIT_FILES: [(&str, &str); 6] = [
    ("packages/kit/package.json", KIT),
    (
        "packages/kit/src/index.ts",
        "import { log } from '#log';\nimport { Icon } from '#ui/icon';\nimport { log as own } from '@acme/kit/log';\n",
    ),
    ("packages/kit/src/log.ts", "export const log = () => {};\n"),
    (
        "packages/kit/src/ui/icon.tsx",
        "export const Icon = () => null;\n",
    ),
    ("packages/kit/src/private/key.ts", "export const key = 1;\n"),
    ("packages/kit/raw.ts", "export const raw = 1;\n"),
];
const APP: &str = "import { log } from '@acme/kit';\nimport { log as l } from '@acme/kit/log';\nimport { key } from '@acme/kit/private/key';\nimport { raw } from '@acme/kit/raw';\nimport react from 'react';\n";
const APP_LINKS: [&str; 5] = [
    "@acme/kit -> packages/kit/src/index.ts",
    "@acme/kit/log -> packages/kit/src/log.ts",
    "@acme/kit/private/key -> -",
    "@acme/kit/raw -> packages/kit/raw.ts",
    "react -> -",
];

#[test]
fn packages_of_a_workspace_lead_to_the_source_they_are_built_from() -> TestResult {
    let app = "{ \"name\": \"app\", \"dependencies\": { \"@acme/kit\": \"^1.0.0\", \"react\": \"^19\" } }";
    let spaces: [(&str, &str); 4] = [
        (
            "package.json",
            "{ \"workspaces\": [\"apps/*\", \"./packages/*\"] }",
        ),
        (
            "package.json",
            "{ \"workspaces\": { \"packages\": [\"apps/**\", \"packages/k*t/\"] } }",
        ),
        (
            "pnpm-workspace.yaml",
            "packages:\n  - 'apps/*'\n  - packages/**\n  - '!packages/old'\n",
        ),
        // No workspace is described: the dependency itself says so.
        ("README.md", "# app\n"),
    ];
    for (at, (path, text)) in spaces.into_iter().enumerate() {
        let workspace = app.replace("^1.0.0", "workspace:*");
        let app = if at == 3 { workspace.as_str() } else { app };
        let mut files = vec![
            (path, text),
            ("apps/web/package.json", app),
            ("apps/web/src/main.ts", APP),
            ("packages/old/package.json", "{ \"name\": \"react\" }"),
            ("packages/old/index.js", "module.exports = {};\n"),
        ];
        files.extend(KIT_FILES);
        if at < 2 {
            files.retain(|(path, _)| !path.starts_with("packages/old"));
        }
        let repo = TestRepo::build("workspace", &files)?;
        assert_eq!(
            links(&repo, "apps/web/src/main.ts")?,
            APP_LINKS,
            "{path} {text}"
        );
        assert_eq!(
            links(&repo, "packages/kit/src/index.ts")?,
            [
                "#log -> packages/kit/src/log.ts",
                "#ui/icon -> packages/kit/src/ui/icon.tsx",
                "@acme/kit/log -> packages/kit/src/log.ts",
            ]
        );
    }
    Ok(())
}

/// A project outside the workspace that asks for a published version gets it
/// from a registry, whatever this repository calls its own packages.
#[test]
fn a_published_version_is_not_taken_for_the_package_here() -> TestResult {
    let mut files = vec![
        ("package.json", "{ \"workspaces\": [\"packages/*\"] }"),
        (
            "examples/shop/package.json",
            "{ \"dependencies\": { \"@acme/kit\": \"^0.9.0\" } }",
        ),
        (
            "examples/shop/main.ts",
            "import { log } from '@acme/kit/log';\n",
        ),
        (
            "examples/local/package.json",
            "{ \"dependencies\": { \"@acme/kit\": \"link:../../packages/kit\" } }",
        ),
        (
            "examples/local/main.ts",
            "import { log } from '@acme/kit/log';\n",
        ),
        (
            "packages/plain/package.json",
            "{ \"name\": \"plain\", \"main\": \"lib/start.js\" }",
        ),
        ("packages/plain/src/start.ts", "export const start = 1;\n"),
        (
            "packages/plain/src/more/deep.ts",
            "export const deep = 1;\n",
        ),
        (
            "packages/kit/test/built.ts",
            "import { log } from '../dist/log.js';\n",
        ),
        (
            "packages/kit/src/use.ts",
            "import { start } from 'plain';\nimport { deep } from 'plain/more/deep';\n",
        ),
    ];
    files.extend(KIT_FILES);
    let repo = TestRepo::build("registry", &files)?;
    assert_eq!(
        links(&repo, "examples/shop/main.ts")?,
        ["@acme/kit/log -> -"]
    );
    assert_eq!(
        links(&repo, "examples/local/main.ts")?,
        ["@acme/kit/log -> packages/kit/src/log.ts"]
    );
    // A test of the built package leads to what it is built from.
    assert_eq!(
        links(&repo, "packages/kit/test/built.ts")?,
        ["../dist/log.js -> packages/kit/src/log.ts"]
    );
    // Without `exports`, any file of a package can be named.
    assert_eq!(
        links(&repo, "packages/kit/src/use.ts")?,
        [
            "plain -> packages/plain/src/start.ts",
            "plain/more/deep -> packages/plain/src/more/deep.ts",
        ]
    );
    Ok(())
}

/// What the links are for: references, and the tests that cover a file.
#[test]
fn references_and_tests_reach_through_mapped_names() -> TestResult {
    let repo = TestRepo::build(
        "mapped-uses",
        &[
            (
                "tsconfig.json",
                "{ \"compilerOptions\": { \"paths\": { \"@/*\": [\"./src/*\"] } } }",
            ),
            (
                "src/money.ts",
                "export function total(a: number) {\n  return a;\n}\n",
            ),
            (
                "src/cart.ts",
                "import { total as sum } from '@/money';\nexport const pay = () => sum(2);\n",
            ),
            (
                "spec/checks.test.ts",
                "import { total } from '@/money';\ntest('t', () => { total(1); });\n",
            ),
        ],
    )?;
    let reader = se_atlas::index::store::Reader::open(&repo.db)?;
    let target = Target::Auto("total".into());
    let request = refs_request(target.clone());
    let Answer::Found(found) = refs::refs(&reader, &repo.root, &request)? else {
        return Err("total must resolve".into());
    };
    let cart = found
        .groups
        .iter()
        .find(|group| group.path == "src/cart.ts");
    let cart = cart.ok_or("the renamed import is a reference")?;
    assert_eq!(cart.accuracy, refs::RefAccuracy::ImportedFile);
    let request = impact_request(target);
    let Answer::Found(found) = impact::impact_with_source(&reader, Some(&repo.root), &request)?
    else {
        return Err("total must resolve".into());
    };
    let callers: Vec<&str> = found
        .callers
        .items
        .iter()
        .map(|to| to.path.as_str())
        .collect();
    assert!(callers.contains(&"src/cart.ts"), "{callers:?}");
    let tests: Vec<&str> = found
        .tests
        .items
        .iter()
        .map(|to| to.path.as_str())
        .collect();
    assert_eq!(tests, ["spec/checks.test.ts"]);
    Ok(())
}

#[test]
fn rust_modules_are_found_where_their_declaration_says() -> TestResult {
    let empty = "pub fn here() {}\n";
    let repo = TestRepo::build(
        "rust-modules",
        &[
            ("Cargo.toml", "[package]\nname = \"app\"\n"),
            (
                "src/lib.rs",
                "#[path = \"odd/place.rs\"]\npub mod moved;\n#[cfg(unix)]\n#[path = \"sys_unix.rs\"]\nmod sys;\n#[cfg(windows)]\n#[path = \"sys_windows.rs\"]\nmod sys;\n#[cfg_attr(windows, path = \"net_windows.rs\")]\nmod net;\npub mod api {\n    pub mod v1;\n    pub mod inner {\n        #[path = \"other.rs\"]\n        pub(crate) mod v1;\n    }\n}\n#[path = \".\"]\nmod kept {\n    /// Beside this file.\n    mod v2;\n}\n// #[path = \"no.rs\"]\nmod plain;\nmod gone;\n",
            ),
            ("src/odd/place.rs", "mod below;\n"),
            ("src/odd/below.rs", empty),
            ("src/sys_unix.rs", empty),
            ("src/sys_windows.rs", empty),
            ("src/net.rs", empty),
            ("src/net_windows.rs", empty),
            ("src/api/v1.rs", empty),
            ("src/api/inner/other.rs", empty),
            ("src/v2.rs", empty),
            ("src/plain/mod.rs", empty),
            (
                "tests/flow.rs",
                "mod support;\nuse support::repo;\nuse crate::support::tools::Tool;\n",
            ),
            ("tests/support/mod.rs", "pub mod tools;\npub fn repo() {}\n"),
            ("tests/support/tools.rs", "pub struct Tool;\n"),
            ("src/tests/mod.rs", "mod unit;\n"),
            ("src/tests/unit.rs", "mod part;\n"),
            ("src/tests/unit/part.rs", empty),
            ("src/tests/part.rs", empty),
        ],
    )?;
    assert_eq!(
        links(&repo, "src/lib.rs")?,
        [
            "mod gone -> -",
            "mod moved = odd/place.rs -> src/odd/place.rs",
            "mod net -> src/net.rs",
            "mod net = net_windows.rs -> src/net_windows.rs",
            "mod plain -> src/plain/mod.rs",
            "mod sys = sys_unix.rs -> src/sys_unix.rs",
            "mod sys = sys_windows.rs -> src/sys_windows.rs",
            "mod v1 in api -> src/api/v1.rs",
            "mod v1 in api/inner = other.rs -> src/api/inner/other.rs",
            "mod v2 in . -> src/v2.rs",
        ]
    );
    // A file mounted by a `#[path]` keeps its own modules beside it.
    assert_eq!(
        links(&repo, "src/odd/place.rs")?,
        ["mod below -> src/odd/below.rs"]
    );
    assert_eq!(
        links(&repo, "tests/flow.rs")?,
        [
            "crate::support::tools -> tests/support/tools.rs",
            "mod support -> tests/support/mod.rs",
            "support::repo -> tests/support/mod.rs",
        ]
    );
    assert_eq!(
        links(&repo, "src/tests/unit.rs")?,
        ["mod part -> src/tests/unit/part.rs"]
    );
    Ok(())
}
