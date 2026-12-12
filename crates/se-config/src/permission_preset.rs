//! The permission presets every headless harness enforces alike, and the
//! project test commands the default preset allows. No file access: callers
//! report which repository markers exist.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What a headless agent may do with no person present to approve it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    /// Read and search only: no file edits and no shell.
    Locked,
    /// File edits and the project's own detected test commands; no other shell.
    #[default]
    Default,
    /// File edits and any shell command. Never a sandbox bypass.
    Full,
}
impl Preset {
    pub fn is_default(&self) -> bool {
        *self == Self::Default
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Default => "default",
            Self::Full => "full",
        }
    }
}

/// Repository markers and the test command prefixes their presence allows.
const RULES: &[(&[&str], &[&str])] = &[
    (&["Cargo.toml"], &["cargo test", "cargo nextest run"]),
    (
        &[
            "pyproject.toml",
            "pytest.ini",
            "setup.cfg",
            "tox.ini",
            "conftest.py",
            "tests",
        ],
        &[
            "pytest",
            "python -m pytest",
            "python3 -m pytest",
            "py -m pytest",
        ],
    ),
    (&["uv.lock"], &["uv run pytest"]),
    (&["package.json"], &["npm test", "npm run test"]),
    (&["pnpm-lock.yaml"], &["pnpm test"]),
    (&["yarn.lock"], &["yarn test"]),
    (
        &[
            "vitest.config.ts",
            "vitest.config.js",
            "vitest.config.mts",
            "vitest.config.mjs",
        ],
        &["vitest", "npx vitest"],
    ),
    (
        &[
            "jest.config.js",
            "jest.config.ts",
            "jest.config.cjs",
            "jest.config.mjs",
        ],
        &["jest", "npx jest"],
    ),
    (&["go.mod"], &["go test"]),
];

/// Whether a repo-root file name is a pytest module (`test_*.py` or `*_test.py`).
pub fn is_python_test_file(name: &str) -> bool {
    name.strip_prefix("test_")
        .and_then(|s| s.strip_suffix(".py"))
        .is_some_and(|s| !s.is_empty())
        || name.strip_suffix("_test.py").is_some_and(|s| !s.is_empty())
}

/// Every fixed marker name detection asks about, each a direct child of the root.
pub fn test_markers() -> impl Iterator<Item = &'static str> {
    RULES
        .iter()
        .flat_map(|(markers, _)| markers.iter().copied())
}

/// The project's test command prefixes: one bit for each matched rule.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TestCommands(u16);
impl TestCommands {
    /// Detect from which markers exist at the repository root.
    pub fn detect(present: impl Fn(&str) -> bool) -> Self {
        let mut found = 0;
        for (index, (markers, _)) in RULES.iter().enumerate() {
            if markers.iter().any(|marker| present(marker)) {
                found |= 1 << index;
            }
        }
        Self(found)
    }
    /// Detect from repo-root entry names (fixed markers and `test_*.py`/`*_test.py`).
    pub fn detect_entries<'a>(entries: impl IntoIterator<Item = &'a str>) -> Self {
        let mapped: Vec<_> = entries
            .into_iter()
            .map(|e| {
                if is_python_test_file(e) {
                    "conftest.py"
                } else {
                    e
                }
            })
            .collect();
        Self::detect(|marker| mapped.contains(&marker))
    }
    /// Each allowed prefix, a space-separated argument list.
    pub fn commands(self) -> impl Iterator<Item = &'static str> {
        RULES
            .iter()
            .enumerate()
            .filter(move |(index, _)| self.0 & (1 << index) != 0)
            .flat_map(|(_, (_, commands))| commands.iter().copied())
    }
    /// Whether `command` runs one detected test command with plain arguments.
    /// A shell operator, substitution, redirection, variable or line break
    /// anywhere refuses: it could chain a second command after the test.
    pub fn allows(self, command: &str) -> bool {
        if command.len() > 4096
            || command
                .chars()
                .any(|c| c.is_control() || ";&|`$<>()".contains(c))
        {
            return false;
        }
        let words: Vec<_> = command.split_whitespace().collect();
        self.commands().any(|prefix| {
            let prefix: Vec<_> = prefix.split(' ').collect();
            words.len() >= prefix.len() && words[..prefix.len()] == prefix[..]
        })
    }
}

/// The permissions one headless launch enforces, resolved by the host.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LaunchPermissions {
    pub preset: Preset,
    pub network: bool,
    pub tests: TestCommands,
}
