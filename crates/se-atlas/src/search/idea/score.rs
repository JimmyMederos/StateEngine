//! How well one definition fits a description.
//!
//! Every word of the description is weighed on its own: how often the
//! definition uses it or its kin, in which part, damped by that part's
//! length, and saturating, so one word repeated never stands in for the
//! others. The rarer words count for more. The sum is then adjusted for what
//! kind of definition it is.
//!
//! The constants were fitted offline on some 2,300 searches in five
//! repositories of Rust, Python, Go and TypeScript. Most searches describe a
//! function, some state a fault or a wish, and a few are commit subjects.
//! Parts and facts whose absence cost no answer were taken out afterwards.
//! Nothing is learned at run time.
use super::{
    files::Term,
    parts::{Definition, Dictionary, PARTS, Part, Parts, Said, is_function},
    words::Kinship,
};
use crate::index::extract::{SymbolKind, covers::is_test_path};
use crate::search::rank::Origin;

/// Per part, in the order of [`Part`]: how much a word there counts, how
/// strongly the part's length damps it, and the part's usual length.
const PART: [(f64, f64, f64); PARTS] = [
    (4.95, 0.91, 3.0),
    (1.38, 0.63, 0.7),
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
const BODY_LENGTH: f64 = -4.45;
const VENDORED: f64 = -0.58;
const TINY_BODY: f64 = -1.27;
const DOCUMENTED: f64 = -2.09;

/// What a file's place says about everything in it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Standing {
    /// A test, or code only tests use.
    pub test: bool,
    vendored: bool,
}

impl Standing {
    pub fn of(path: &str) -> Self {
        Self {
            test: is_test_path(path),
            vendored: Origin::of(path, 0) == Origin::Aside,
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
    /// definition speaks of.
    pub covered: f64,
    /// Per word of the description, the closest word found for it.
    pub found: Vec<Option<(Kinship, usize)>>,
}

/// How much of a description each of its words is, by how telling it is.
pub(super) fn shares(terms: &[Term]) -> Vec<f64> {
    let telling = |term: &Term| term.idf.powf(RARITY);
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
    let code = lengths[Part::Code as usize];
    let test = !wanted.tests
        && (standing.test
            || parts.test
            || definition.in_tests
            || definition.kind == SymbolKind::Test);
    let yes = |fact: bool, worth: f64| if fact { worth } else { 0.0 };
    score += yes(test, IN_TESTS)
        + yes(standing.vendored, VENDORED)
        + yes(code < 8, TINY_BODY)
        + yes(lengths[Part::Doc as usize] > 0, DOCUMENTED)
        + BODY_LENGTH * (1.0 + code as f64).ln() / 6.0;
    if !is_function(definition.kind) {
        score += match definition.kind {
            SymbolKind::Const | SymbolKind::Variable | SymbolKind::Section => IS_VALUE,
            _ => IS_TYPE,
        };
    }
    Fit {
        score,
        covered,
        found: tally.found,
    }
}

/// Running counts over one definition's words.
struct Tally {
    weights: Vec<f64>,
    found: Vec<Option<(Kinship, usize)>>,
}

impl Tally {
    fn new(terms: usize) -> Self {
        Self {
            weights: vec![0.0; terms],
            found: vec![None; terms],
        }
    }

    fn word(&mut self, said: Said, damp: f64, dictionary: &Dictionary) {
        let at = said.part as usize;
        for meaning in dictionary.meanings(said.place) {
            let weight = match meaning.kinship {
                Kinship::Own => OWN,
                Kinship::Same => SAME,
                Kinship::Close => CLOSE,
            };
            self.weights[meaning.term] += PART[at].0 * weight * meaning.share * damp;
            let found = &mut self.found[meaning.term];
            if found.is_none_or(|(known, _)| meaning.kinship < known) {
                *found = Some((meaning.kinship, said.place));
            }
        }
    }
}
