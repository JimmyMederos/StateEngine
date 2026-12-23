//! Which files to read for a description: every indexed file scored by how
//! many of its words, and how telling ones, stand for the description.
use super::{
    answers,
    words::{Idea, Kinship, spellings},
};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind, flags, generic::trait_of, is_prose_or_data},
    store::ReadSnapshot,
};
use crate::search::{Budget, Scope, fuzzy};
use std::collections::{HashMap, HashSet};

/// Files read for one description. Of 1,700 descriptions of functions in five
/// repositories, 97 in 100 had theirs among these; half as many files again
/// held one more.
const MAX_FILES: usize = 200;
/// Source bytes read for one description.
const MAX_BYTES: u64 = 8 << 20;
/// A file larger than this, mostly generated, is read only with the bytes
/// the others leave.
const LARGE: u64 = 512 << 10;
/// Close spellings taken for a word the index does not hold.
const TYPO_WORDS: usize = 3;
/// A stem this short says little about the word it was cut from.
const SHORT_STEM: usize = 3;

/// A word of the description as the index knows it.
#[derive(Clone, Debug)]
pub(super) struct Term {
    pub word: String,
    /// How telling the word is: its inverse document frequency.
    pub idf: f64,
    /// Every stem that may stand for it, with how much it counts: its
    /// kinship, and at most 1 for a word commoner than the one asked for.
    pub stems: Vec<(String, Kinship, f64)>,
}

/// One file worth reading.
#[derive(Clone, Debug)]
pub(super) struct Choice {
    pub id: i64,
    pub path: String,
    /// Its headings can be the answer; those of a web page cannot, unless
    /// the description asks for documents.
    pub headings: bool,
}

/// What stage one found.
#[derive(Debug, Default)]
pub(super) struct Chosen {
    pub terms: Vec<Term>,
    /// Best first.
    pub files: Vec<Choice>,
    /// The deadline fell before every word was looked up.
    pub cut: bool,
}

struct FileFacts {
    id: i64,
    path: String,
    size: u64,
    headings: bool,
}

/// Saturation and length damping of a word's count in one file, and how much
/// a rarer word counts for more. A file is damped as if at most this many
/// times the usual size.
const K: f64 = 2.0;
const LENGTH: f64 = 0.95;
const LONGEST: f64 = 20.0;
const RARITY: f64 = 0.7;

fn weight(kinship: Kinship) -> f64 {
    match kinship {
        Kinship::Own => 1.0,
        Kinship::Same => 0.3,
        Kinship::Close => 0.05,
    }
}

/// Score the scope's source files and keep the best. Prose counts only when
/// the description asks for documents, and data never: it defines nothing.
pub(super) fn choose(
    snapshot: &ReadSnapshot<'_>,
    ideas: &[Idea],
    scope: &Scope,
    prose: bool,
    budget: &Budget,
) -> Result<Chosen> {
    let files = facts(snapshot, scope, prose)?;
    let places: HashMap<i64, usize> = files.iter().enumerate().map(|(at, f)| (f.id, at)).collect();
    let mean = files.iter().map(|f| f.size as f64).sum::<f64>() / files.len().max(1) as f64;
    let damp: Vec<f64> = files
        .iter()
        .map(|f| 1.0 / ((1.0 - LENGTH) + LENGTH * (f.size as f64 / mean.max(1.0)).min(LONGEST)))
        .collect();
    let mut counts = Counts {
        snapshot,
        places: &places,
        budget,
        cut: false,
        known: HashMap::new(),
    };
    let mut scores = vec![0.0f64; files.len()];
    let mut terms = Vec::new();
    for idea in ideas {
        let Some(term) = counts.term(idea, files.len())? else {
            continue;
        };
        let mut tf: HashMap<usize, f64> = HashMap::new();
        for (stem, kinship, share) in &term.stems {
            for (at, count) in counts.of(stem)? {
                *tf.entry(*at).or_insert(0.0) +=
                    weight(*kinship) * share * f64::from(*count) * damp[*at];
            }
        }
        for (at, tf) in tf {
            scores[at] += term.idf.powf(RARITY) * tf / (K + tf);
        }
        terms.push(term);
    }
    let mut ranked: Vec<usize> = (0..files.len()).filter(|at| scores[*at] > 0.0).collect();
    ranked.sort_unstable_by(|a, b| {
        scores[*b]
            .total_cmp(&scores[*a])
            .then_with(|| files[*a].path.cmp(&files[*b].path))
    });
    let ranked = ranked.iter().filter_map(|at| files.get(*at));
    Ok(Chosen {
        terms,
        files: affordable(ranked, |file| defines(snapshot, file))?,
        cut: counts.cut,
    })
}

/// The best files that fit the read budget and define something. One too
/// large for what is left is passed over, so it never costs the files ranked
/// below it.
fn affordable<'f>(
    ranked: impl Iterator<Item = &'f FileFacts>,
    defines: impl Fn(&FileFacts) -> Result<bool>,
) -> Result<Vec<Choice>> {
    let (large, usual): (Vec<_>, Vec<_>) = ranked.partition(|file| file.size > LARGE);
    let mut left = MAX_BYTES;
    let mut out = Vec::new();
    for file in usual.into_iter().chain(large) {
        if out.len() == MAX_FILES {
            break;
        }
        if file.size > left || !defines(file)? {
            continue;
        }
        left -= file.size;
        out.push(Choice {
            id: file.id,
            path: file.path.clone(),
            headings: file.headings,
        });
    }
    Ok(out)
}

/// Whether a file defines anything a description can be about.
fn defines(snapshot: &ReadSnapshot<'_>, file: &FileFacts) -> Result<bool> {
    let mut select = snapshot
        .connection()
        .prepare_cached("SELECT DISTINCT kind FROM sym WHERE file=?1")?;
    let mut kinds = select.query([file.id])?;
    while let Some(row) = kinds.next()? {
        if SymbolKind::from_code(row.get(0)?).is_some_and(|kind| answers(kind, file.headings)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn facts(snapshot: &ReadSnapshot<'_>, scope: &Scope, prose: bool) -> Result<Vec<FileFacts>> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT id, path, lang, coalesce(size, 0), coalesce(flags, 0)
         FROM files ORDER BY id",
    )?;
    let mut rows = select.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let (path, lang) = (row.get_ref(1)?, row.get_ref(2)?);
        let (Ok(path), Ok(lang)) = (path.as_str(), lang.as_str()) else {
            continue;
        };
        let bits: u32 = row.get(4)?;
        let grammar = Grammar::detect(path);
        let wanted = !is_prose_or_data(path)
            || (prose && matches!(grammar, Grammar::Markdown | Grammar::Text));
        if bits & (flags::BINARY | flags::MINIFIED | flags::LINK) != 0
            || !wanted
            || !scope.admits(path, lang)
        {
            continue;
        }
        out.push(FileFacts {
            id: row.get(0)?,
            path: path.to_owned(),
            size: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
            headings: prose
                || !matches!(grammar, Grammar::Listed(spec) if spec.is(trait_of::ELEMENTS)),
        });
    }
    Ok(out)
}

/// Per stem, the files whose words have it, read once each.
struct Counts<'a, 'r> {
    snapshot: &'a ReadSnapshot<'r>,
    /// The place in the file list of each file in scope.
    places: &'a HashMap<i64, usize>,
    budget: &'a Budget,
    /// The deadline fell, so later words were not looked up.
    cut: bool,
    known: HashMap<String, Vec<(usize, u32)>>,
}

impl Counts<'_, '_> {
    fn of(&mut self, stem: &str) -> Result<&[(usize, u32)]> {
        if !self.known.contains_key(stem) {
            let mut held: HashMap<usize, u32> = HashMap::new();
            for word in spellings(stem) {
                self.cut |= self.budget.expired();
                if self.cut {
                    break;
                }
                let Some(id) = self.snapshot.token_id(&word)? else {
                    continue;
                };
                for (file, tf) in self.snapshot.read_postings(id)? {
                    if let Some(at) = self.places.get(&file) {
                        let count = held.entry(*at).or_insert(0);
                        *count = count.saturating_add(tf);
                    }
                }
            }
            let mut held: Vec<(usize, u32)> = held.into_iter().collect();
            held.sort_unstable();
            self.known.insert(stem.to_owned(), held);
        }
        Ok(self.known.get(stem).map_or(&[], Vec::as_slice))
    }

    /// The word as this index knows it, or `None` when nothing stands for
    /// it. A word the index does not hold itself is looked up by its closest
    /// spellings, and takes the rarity of its rarest kin.
    fn term(&mut self, idea: &Idea, files: usize) -> Result<Option<Term>> {
        let mut stems = idea.stems.clone();
        let Some((first, _)) = stems.first().cloned() else {
            return Ok(None);
        };
        let mut own = self.of(&first)?.len();
        if self.cut {
            return Ok(None);
        }
        // `sesion` is no form of `ses`: a word the index lacks, cut down to a
        // few letters, is as likely a slip.
        let slip = first.len() <= SHORT_STEM
            && idea.word.len() >= first.len() + SHORT_STEM
            && fuzzy::live_token_id(self.snapshot, &idea.word)?.is_none();
        if own == 0 || slip {
            for close in fuzzy::resolve(self.snapshot, &idea.word)?
                .matches
                .into_iter()
                .filter(|found| found.text.bytes().all(|b| b.is_ascii_alphanumeric()))
                .take(TYPO_WORDS)
            {
                let stem = super::words::stem(&close.text);
                if !stems.iter().any(|(known, _)| *known == stem) {
                    stems.push((stem, Kinship::Same));
                }
            }
        }
        if own == 0 {
            let mut rarest = None;
            for (stem, _) in stems.iter().skip(1) {
                let df = self.of(stem)?.len();
                if df > 0 && rarest.is_none_or(|known| df < known) {
                    rarest = Some(df);
                }
            }
            let Some(rarest) = rarest else {
                return Ok(None);
            };
            own = rarest;
        }
        let idf = idf(files, own);
        let mut kept: Vec<(String, Kinship, f64)> = Vec::new();
        let mut seen = HashSet::new();
        for (stem, kinship) in stems {
            let df = self.of(&stem)?.len();
            if df == 0 || !seen.insert(stem.clone()) {
                continue;
            }
            let share = match kinship {
                Kinship::Own => 1.0,
                Kinship::Same | Kinship::Close => (self::idf(files, df) / idf).min(1.0),
            };
            kept.push((stem, kinship, share));
        }
        Ok(Some(Term {
            word: idea.word.clone(),
            idf,
            stems: kept,
        }))
    }
}

fn idf(files: usize, df: usize) -> f64 {
    let (files, df) = (files as f64, df as f64);
    (1.0 + (files - df + 0.5).max(0.0) / (df + 0.5)).ln()
}
