//! How well one definition fits a description.
//!
//! Every word of the description is weighed on its own: how often the
//! definition uses it or its kin, in which part, damped by that part's
//! length, and saturating, so one word repeated never stands in for the
//! others. The rarer words count for more. The sum is then adjusted for what
//! kind of definition it is and for words that stand side by side as they do
//! in the description.
//!
//! The constants were fitted offline on some 2,300 searches in five
//! repositories: two of mostly Rust, the others Python, Go and TypeScript.
//! Most searches describe a function, some state a fault or a wish, and a few
//! are commit subjects. They lie about halfway between that fit and an earlier
//! one on the two Rust repositories and their Python: all of the way cost Rust
//! more first places than it was worth. What to keep was judged on each
//! repository in turn with a fit on the other four, though for the two Rust
//! ones the earlier fit had seen them. The earlier constants were also tried
//! on a TypeScript and a Python repository kept apart; what that showed led to
//! fitting on Python too, and the ones below have not been tried there.
//! Nothing is learned at run time.
use super::{
    files::Term,
    parts::{Definition, Dictionary, PARTS, Part, Parts, Said},
    words::Kinship,
};
use crate::index::extract::SymbolKind;

/// Per part, in the order of [`Part`]: how much a word there counts, how
/// strongly the part's length damps it, and the part's usual length.
const PART: [(f64, f64, f64); PARTS] = [
    (4.95, 0.91, 3.0),
    (1.38, 0.63, 0.7),
    (0.37, 0.48, 6.7),
    (1.43, 0.79, 7.0),
    (4.92, 0.88, 6.9),
    (1.37, 0.90, 4.8),
    (1.24, 0.95, 13.9),
    (0.80, 0.91, 49.7),
];
/// Parts longer than this many usual lengths damp no further.
const LONGEST: f64 = 8.0;
const OWN: f64 = 2.07;
const SAME: f64 = 0.84;
const CLOSE: f64 = 0.13;
/// Saturation of the weighed sum, and of plain presence.
const K_SUM: f64 = 2.05;
const K_PRESENT: f64 = 0.3;
const SUM: f64 = 8.01;
const PRESENT: f64 = 6.15;
/// How far a rarer word outweighs a common one: its inverse document
/// frequency to this power. A description's commoner words say as much about
/// what is meant as its rarest one.
const RARITY: f64 = 0.4;
/// Keeps the logarithm of an absent word finite.
const FLOOR: f64 = 0.02;

const IN_TESTS: f64 = -4.69;
const IS_TYPE: f64 = -3.47;
const IS_VALUE: f64 = -2.11;
const NAME_SAID: f64 = 0.56;
/// The same for the name of the file or its folder. Picked from a few values
/// tried on those searches, not fitted with the rest.
const PATH_SAID: f64 = 1.0;
const BODY_LENGTH: f64 = -4.45;
const VENDORED: f64 = -0.58;
const SIDE_CODE: f64 = -1.39;
const SIDE_BY_SIDE: f64 = 3.61;
const TINY_BODY: f64 = -1.27;
const DOCUMENTED: f64 = -2.09;

/// A part's worth when the description's words stand side by side in it.
const ADJACENT: [f64; PARTS] = [1.0, 0.0, 0.0, 0.5, 0.7, 0.5, 0.5, 0.4];

const VENDOR_DIRS: &[&str] = &[
    "vendor",
    "vendored",
    "third-party",
    "third_party",
    "node_modules",
    "external",
    "deps",
];
const SIDE_DIRS: &[&str] = &[
    "script",
    "scripts",
    "bench",
    "benches",
    "benchmark",
    "benchmarks",
    "example",
    "examples",
    "mutations",
    "ci",
    ".github",
    "fuzz",
    "demo",
    "demos",
    "sample",
    "samples",
];

/// Where code stands in for other code so that tests can run.
const STAND_IN_DIRS: &[&str] = &[
    "mock",
    "mocks",
    "__mocks__",
    "fixtures",
    "testdata",
    "testutil",
    "testutils",
];

/// Whether a file is named for the code it stands in for: `mock_storage.go`,
/// `client.mock.ts`.
fn stands_in(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.split(['_', '-', '.'])
        .any(|part| ["mock", "mocks", "fake"].contains(&part.to_ascii_lowercase().as_str()))
}

/// What a file's place says about everything in it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Standing {
    /// A test, or code only tests use.
    pub test: bool,
    vendored: bool,
    side: bool,
}

impl Standing {
    pub fn of(path: &str) -> Self {
        let under = |names: &[&str]| {
            let mut parts = path.rsplit('/');
            parts.next();
            parts.any(|dir| names.iter().any(|name| dir.eq_ignore_ascii_case(name)))
        };
        Self {
            test: crate::index::extract::covers::is_test_path(path)
                || under(STAND_IN_DIRS)
                || stands_in(path),
            vendored: under(VENDOR_DIRS),
            side: under(SIDE_DIRS),
        }
    }
}

/// What a description asks for beyond its words.
#[derive(Clone, Copy, Debug)]
pub(super) struct Wanted {
    pub tests: bool,
}

/// How one definition did.
#[derive(Clone, Debug)]
pub(super) struct Fit {
    pub score: f64,
    /// The share of the description, by how telling its words are, that the
    /// definition or its path speaks of.
    pub covered: f64,
    /// Per word of the description, the closest word found for it.
    pub found: Vec<Option<(Kinship, usize)>>,
    /// A test, which the description did not ask for.
    pub test: bool,
}

/// Whether a name of several words is said in full when `said` of them are.
/// One word alone is as likely said by chance.
pub(super) fn says_in_full(said: f64, words: usize) -> bool {
    words >= 2 && said >= 0.9 * words as f64
}

/// How much of a description each of its words is, by how telling it is.
pub(super) fn shares(terms: &[Term]) -> Vec<f64> {
    let telling = |term: &Term| term.worth * term.idf.powf(RARITY);
    let whole: f64 = terms.iter().map(telling).sum::<f64>().max(1e-9);
    terms.iter().map(|term| telling(term) / whole).collect()
}

pub(super) fn fit(
    shares: &[f64],
    parts: &Parts,
    definition: &Definition,
    standing: Standing,
    wanted: Wanted,
    dictionary: &Dictionary,
) -> Fit {
    let lengths = &parts.lengths;
    let mut damp = [0.0f64; PARTS];
    for (at, (_, length, usual)) in PART.iter().enumerate() {
        let ratio = (lengths[at] as f64 / usual).min(LONGEST);
        damp[at] = 1.0 / ((1.0 - length) + length * ratio);
    }
    let mut tally = Tally::new(shares.len());
    for said in &parts.said {
        tally.word(*said, damp[said.part as usize], dictionary);
    }
    let (mut sum, mut present, mut covered) = (0.0, 0.0, 0.0);
    for (share, x) in shares.iter().zip(&tally.weights) {
        sum += share * x / (K_SUM + x);
        present += share * x / (K_PRESENT + x);
        covered += if *x > 0.0 { *share } else { 0.0 };
    }
    let mut score = SUM * (sum + FLOOR).ln() + PRESENT * (present + FLOOR).ln();
    // A name of several words that the description says in full.
    let named: f64 = tally.named.iter().sum();
    let name_said = says_in_full(named, parts.name_words);
    let code = lengths[Part::Code as usize];
    let test = !wanted.tests
        && (standing.test
            || parts.test
            || definition.in_tests
            || definition.kind == SymbolKind::Test);
    let yes = |fact: bool, worth: f64| if fact { worth } else { 0.0 };
    score += yes(test, IN_TESTS)
        + yes(standing.vendored, VENDORED)
        + yes(standing.side, SIDE_CODE)
        + yes(code < 8, TINY_BODY)
        + yes(lengths[Part::Doc as usize] > 0, DOCUMENTED)
        + BODY_LENGTH * (1.0 + code as f64).ln() / 6.0
        + yes(name_said, NAME_SAID)
        + yes(parts.path_said, PATH_SAID)
        + SIDE_BY_SIDE * tally.side_by_side();
    if !parts.function {
        score += match definition.kind {
            SymbolKind::Const | SymbolKind::Variable | SymbolKind::Section => IS_VALUE,
            _ => IS_TYPE,
        };
    }
    Fit {
        score,
        covered,
        found: tally.found,
        test,
    }
}

/// Running counts over one definition's words.
struct Tally {
    weights: Vec<f64>,
    /// Per term, how closely the name says it.
    named: Vec<f64>,
    found: Vec<Option<(Kinship, usize)>>,
    /// Per part, the last two words asked for by name: their place in the
    /// part and which word of the description they are.
    last: [[Option<(usize, usize)>; 2]; PARTS],
    pairs: [u32; PARTS],
}

impl Tally {
    fn new(terms: usize) -> Self {
        Self {
            weights: vec![0.0; terms],
            named: vec![0.0; terms],
            found: vec![None; terms],
            last: [[None; 2]; PARTS],
            pairs: [0; PARTS],
        }
    }

    fn word(&mut self, said: Said, damp: f64, dictionary: &Dictionary) {
        let at = said.part as usize;
        let mut own = None;
        for meaning in dictionary.meanings(said.place) {
            let weight = match meaning.kinship {
                Kinship::Own => OWN,
                Kinship::Same => SAME,
                Kinship::Remedy | Kinship::Close => CLOSE,
            };
            self.weights[meaning.term] += PART[at].0 * weight * meaning.share * damp;
            if said.part == Part::Name {
                self.named[meaning.term] = self.named[meaning.term].max(meaning.kinship.says());
            }
            let found = &mut self.found[meaning.term];
            if found.is_none_or(|(known, _)| meaning.kinship < known) {
                *found = Some((meaning.kinship, said.place));
            }
            if meaning.kinship == Kinship::Own {
                own = Some((said.order, meaning.term));
            }
        }
        let Some((order, term)) = own else { return };
        let beside = |(other, known): &(usize, usize)| {
            order.abs_diff(*other) <= 2 && term.abs_diff(*known) == 1
        };
        if self.last[at].iter().flatten().any(beside) {
            self.pairs[at] += 1;
        }
        self.last[at] = [self.last[at][1], own];
    }

    fn side_by_side(&self) -> f64 {
        self.pairs
            .iter()
            .zip(ADJACENT)
            .map(|(pairs, worth)| worth * f64::from((*pairs).min(3)) / 3.0)
            .fold(0.0, f64::max)
    }
}
