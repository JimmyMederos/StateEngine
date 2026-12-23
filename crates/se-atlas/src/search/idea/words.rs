//! The words of a description: which count, the light stem that joins their
//! inflections, and the other words that say the same thing in code.
//!
//! `kin.txt` lists those other words. A line starting with `=` holds one word
//! in several forms or abbreviations (`= message msg`); any other line is a
//! word followed by words close to it (`delete remove drop`). A line starting
//! with `>` holds a fault and the words of the code that deals with it
//! (`> broken repair`), which stand for it but not the other way round. All are
//! compared as stems, and a close word always counts for less than the word
//! that was asked for.
use crate::index::extract::tokens;
use std::{collections::HashMap, sync::LazyLock};

/// Distinct words of a description that are looked up; later ones are left
/// out so a pasted paragraph stays cheap.
pub(super) const MAX_WORDS: usize = 14;

const STOP: &[&str] = &[
    "a", "after", "an", "and", "are", "as", "at", "be", "before", "by", "do", "does", "during",
    "each", "every", "for", "from", "how", "i", "if", "in", "into", "is", "it", "its", "not", "of",
    "on", "only", "or", "our", "per", "so", "than", "that", "the", "then", "there", "this", "to",
    "use", "used", "using", "via", "was", "we", "what", "when", "where", "which", "while", "who",
    "with", "within", "without",
];

/// Words around what is asked for, which code uses for anything: they hardly
/// count.
const FILLER: &[&str] = &[
    "about",
    "actually",
    "again",
    "against",
    "all",
    "already",
    "also",
    "always",
    "any",
    "anything",
    "because",
    "been",
    "being",
    "both",
    "but",
    "can",
    "cannot",
    "correctly",
    "could",
    "didn",
    "doesn",
    "don",
    "even",
    "get",
    "had",
    "has",
    "have",
    "instead",
    "isn",
    "just",
    "me",
    "my",
    "need",
    "never",
    "non",
    "nothing",
    "one",
    "properly",
    "same",
    "should",
    "some",
    "something",
    "still",
    "their",
    "them",
    "they",
    "too",
    "two",
    "until",
    "very",
    "want",
    "wasn",
    "whether",
    "why",
    "won",
    "would",
    "you",
    "your",
];
/// Words of complaint. They tell what is seen, and the code seldom says them.
const COMPLAINT: &[&str] = &[
    "appear",
    "bug",
    "display",
    "fail",
    "happen",
    "incorrect",
    "issue",
    "long",
    "many",
    "miss",
    "much",
    "problem",
    "show",
    "stop",
    "stuck",
    "take",
    "work",
    "wrong",
];
/// How much such a word counts beside one that tells more. Chosen on
/// descriptions of repositories the other weights were fitted without.
const FILLER_WORTH: f64 = 0.2;
const COMPLAINT_WORTH: f64 = 0.5;

/// Stems of the small and the complaining words, with what they are worth.
static WORTH: LazyLock<HashMap<String, f64>> = LazyLock::new(|| {
    let worth = |words: &[&str], worth: f64| -> Vec<(String, f64)> {
        words.iter().map(|word| (stem(word), worth)).collect()
    };
    let complaints = worth(COMPLAINT, COMPLAINT_WORTH);
    let filler = worth(FILLER, FILLER_WORTH);
    complaints.into_iter().chain(filler).collect()
});

/// How a word stands for the one that was asked for, closest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kinship {
    /// The same word, whatever its inflection.
    Own,
    /// Another form or abbreviation of it.
    Same,
    /// For a fault, what is done about it. Common in code of any kind, so it
    /// counts little there, but fully in a name.
    Remedy,
    /// A word used for the same thing.
    Close,
}

impl Kinship {
    /// How far a name that uses such a word says the one asked for.
    pub fn says(self) -> f64 {
        match self {
            Self::Own => 1.0,
            Self::Same | Self::Remedy => 0.9,
            Self::Close => 0.55,
        }
    }
}

/// One word of the description, with every stem that may stand for it.
#[derive(Clone, Debug)]
pub(super) struct Idea {
    pub word: String,
    /// Its own stem first.
    pub stems: Vec<(String, Kinship)>,
    /// How much it counts beside other words: 1, or less for one that says
    /// little about what is asked for.
    pub worth: f64,
}

struct Kin {
    close: HashMap<String, Vec<(String, Kinship)>>,
}

static KIN: LazyLock<Kin> = LazyLock::new(|| Kin::parse(include_str!("kin.txt")));

impl Kin {
    fn parse(text: &str) -> Self {
        let mut kin = Self {
            close: HashMap::new(),
        };
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            if let Some(forms) = line.strip_prefix('=') {
                let stems: Vec<String> = forms.split_whitespace().map(stem).collect();
                for a in &stems {
                    for b in &stems {
                        kin.link(a, b, Kinship::Same);
                    }
                }
            } else if let Some(fault) = line.strip_prefix('>') {
                let mut stems = fault.split_whitespace().map(stem);
                let Some(head) = stems.next() else { continue };
                stems.for_each(|remedy| kin.link(&head, &remedy, Kinship::Remedy));
            } else {
                let mut stems = line.split_whitespace().map(stem);
                let Some(head) = stems.next() else { continue };
                for other in stems {
                    kin.link(&head, &other, Kinship::Close);
                    kin.link(&other, &head, Kinship::Close);
                }
            }
        }
        kin
    }

    fn link(&mut self, from: &str, to: &str, kinship: Kinship) {
        if from == to {
            return;
        }
        let known = self.close.entry(from.to_owned()).or_default();
        match known.iter_mut().find(|(stem, _)| stem == to) {
            Some((_, held)) => *held = kinship.min(*held),
            None => known.push((to.to_owned(), kinship)),
        }
    }
}

/// The words of `query` that describe something, in order, with their kin.
/// A query of nothing but small words keeps them all.
pub(super) fn ideas(query: &str) -> Vec<Idea> {
    let words: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric())
        .flat_map(tokens::split_parts)
        .map(str::to_lowercase)
        .collect();
    let small = |word: &String| STOP.contains(&word.as_str());
    let all_small = words.iter().all(small);
    let mut out: Vec<Idea> = Vec::new();
    for word in words {
        let own = stem(&word);
        if (small(&word) && !all_small) || out.iter().any(|idea| idea.stems[0].0 == own) {
            continue;
        }
        if out.len() == MAX_WORDS {
            break;
        }
        let kin = KIN.close.get(&own).into_iter().flatten().cloned();
        let stems = std::iter::once((own.clone(), Kinship::Own))
            .chain(kin)
            .collect();
        let worth = WORTH.get(&own).copied().unwrap_or(1.0);
        out.push(Idea { word, stems, worth });
    }
    out
}

/// Whether any word of the query asks for `topic` (`test`, `doc`) outright.
pub(super) fn asks_for(ideas: &[Idea], topics: &[&str]) -> bool {
    ideas
        .iter()
        .any(|idea| topics.contains(&idea.stems[0].0.as_str()))
}

const VOWELS: &[u8] = b"aeiouy";
/// Endings that say what form a word takes, longest first, with the fewest
/// letters each must leave.
const ENDINGS: &[(&str, usize)] = &[
    ("ability", 4),
    ("ibility", 4),
    ("ation", 3),
    ("ition", 4),
    ("ator", 3),
    ("itor", 4),
    ("ment", 4),
    ("able", 4),
    ("ible", 4),
    ("ance", 4),
    ("ence", 4),
    ("ate", 3),
    ("ion", 3),
    ("ive", 4),
    ("er", 3),
    ("or", 3),
    ("al", 4),
];

/// A light stem: inflections and common derived forms of an English word
/// share it (`delete`, `deleted`, `deletion`). It only has to be the same for
/// both sides of a comparison, not a word. Words with letters outside ASCII
/// and words of up to three letters are their own stem.
pub(super) fn stem(word: &str) -> String {
    if word.len() <= 3 || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return word.to_owned();
    }
    let mut w = singular(word);
    if w.len() > 4 && w.ends_with("ied") {
        w.truncate(w.len() - 3);
        w.push('y');
    } else {
        strip_tense(&mut w);
    }
    if w.len() <= 3 {
        return w;
    }
    if w.len() > 5 && w.ends_with("ly") {
        w.truncate(w.len() - 2);
    }
    if w.ends_with("ization") || w.ends_with("isation") {
        w.truncate(w.len() - 7);
        w.push_str("iz");
    } else if w.len() > 6 && w.ends_with("ise") {
        w.truncate(w.len() - 3);
        w.push_str("iz");
    }
    strip_ending(&mut w);
    if w.len() > 3 && w.ends_with('e') {
        w.pop();
    }
    if w.len() > 3 && w.ends_with('y') {
        w.pop();
        w.push('i');
    }
    w
}

fn singular(word: &str) -> String {
    let mut w = word.to_owned();
    if w.len() > 4 && w.ends_with("ies") {
        w.truncate(w.len() - 3);
        w.push('y');
    } else if w.len() > 5
        && ["sses", "shes", "ches", "xes", "zes"]
            .iter()
            .any(|end| w.ends_with(end))
    {
        w.truncate(w.len() - 2);
    } else if w.ends_with('s') && !["ss", "us", "is"].iter().any(|end| w.ends_with(end)) {
        w.pop();
    }
    w
}

fn strip_tense(w: &mut String) {
    for end in ["ing", "ed"] {
        let Some(rest) = w.strip_suffix(end) else {
            continue;
        };
        if rest.len() < 3 || !rest.bytes().any(|b| VOWELS.contains(&b)) {
            continue;
        }
        let doubled = undouble(rest);
        let mut kept = doubled.to_owned();
        // `updating` leaves `updat`, where `update` loses its whole `ate`.
        if doubled.len() == rest.len() && kept.len() >= 5 && kept.ends_with("at") {
            let before = kept.as_bytes()[kept.len() - 3];
            if !VOWELS.contains(&before) || kept == "creat" {
                kept.truncate(kept.len() - 2);
            }
        }
        *w = kept;
        return;
    }
}

fn strip_ending(w: &mut String) {
    for (end, least) in ENDINGS {
        let Some(rest) = w.strip_suffix(end) else {
            continue;
        };
        if rest.len() < *least || (*end == "ion" && !rest.ends_with(['t', 's', 'n'])) {
            continue;
        }
        let kept = if matches!(*end, "er" | "or" | "able") {
            undouble(rest)
        } else {
            rest
        };
        *w = kept.to_owned();
        return;
    }
}

/// `cancell` to `cancel`: a consonant doubled before an ending.
fn undouble(w: &str) -> &str {
    let bytes = w.as_bytes();
    match bytes {
        [.., a, b] if bytes.len() > 3 && a == b && b"bdgklmnprt".contains(b) => {
            w.get(..w.len() - 1).unwrap_or(w)
        }
        _ => w,
    }
}

/// Endings tried to spell a stem back into the words the index may hold.
const SPELLED: &[&str] = &[
    "", "e", "s", "es", "ed", "d", "ing", "er", "ers", "or", "ors", "ion", "ions", "ation",
    "ations", "ate", "ates", "ated", "ating", "ator", "ators", "ment", "ments", "ement", "ements",
    "able", "al", "ance", "ence", "ive", "ize", "izes", "ized", "izer", "izing", "ization", "ise",
    "ised", "ly", "ely",
];

/// Every word with this stem that a file is likely to spell: the ones worth
/// looking up in the index's vocabulary.
pub(super) fn spellings(own: &str) -> Vec<String> {
    let mut out: Vec<String> = SPELLED.iter().map(|end| format!("{own}{end}")).collect();
    if let Some(base) = own.strip_suffix('i') {
        out.extend(["y", "ies", "ied", "ying", "ier"].map(|end| format!("{base}{end}")));
    }
    if let Some(last) = own.chars().last().filter(char::is_ascii_lowercase) {
        out.extend(["ed", "ing", "er", "ers", "able"].map(|end| format!("{own}{last}{end}")));
    }
    out.retain(|word| word == own || stem(word) == own);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflections_share_a_stem_and_different_words_do_not() {
        for group in [
            "delete deleted deletes deleting deletion",
            "validate validation validator validating",
            "create created creating creation creator",
            "update updated updating updates",
            "format formats formatted formatting formatter",
            "cancel cancelled canceled cancelling",
            "retry retries retried retrying",
            "match matches matched matching",
            "process processes processed",
            "serialize serialization serializer",
            "directory directories",
        ] {
            let stems: Vec<String> = group.split(' ').map(stem).collect();
            assert!(stems.iter().all(|s| *s == stems[0]), "{group}: {stems:?}");
        }
        for (a, b) in [
            ("state", "status"),
            ("number", "numeric"),
            ("treat", "tree"),
        ] {
            assert_ne!(stem(a), stem(b), "{a} {b}");
        }
        assert_eq!(stem("dossier\u{e9}"), "dossier\u{e9}");
    }

    #[test]
    fn a_stem_spells_back_the_words_it_came_from() {
        for word in [
            "deleting", "delete", "retries", "stopped", "creation", "writer", "matches", "config",
        ] {
            assert!(spellings(&stem(word)).contains(&word.to_owned()), "{word}");
        }
    }

    #[test]
    fn a_description_keeps_its_telling_words_with_their_kin() {
        let found = ideas("how do we delete the session, and deleteSession retries");
        let words: Vec<&str> = found.iter().map(|idea| idea.word.as_str()).collect();
        assert_eq!(words, ["delete", "session", "retries"]);
        let kin = |word: &str| found[0].stems.iter().any(|(s, _)| *s == stem(word));
        assert!(kin("remove") && kin("erase") && !kin("session"));
        assert_eq!(ideas("to be or not to be").len(), 4);
    }
}
