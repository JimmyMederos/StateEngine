//! Every line that says a name, found by the word search alone. Whatever the
//! trace makes of a line, an answer about uses counts it: only a name that
//! stands nowhere else has no use.
use super::{resolve::Code, uses::Used};
use crate::{
    index::{
        Result,
        custody::IndexSourceRoot,
        extract::{Grammar, find_words, lex},
    },
    search::{Budget, Hit, words},
};
use se_types::code::ReferenceKind;
use std::{
    cell::LazyCell,
    collections::{BTreeMap, BTreeSet, HashSet},
    rc::Rc,
};

/// Lines kept to be listed; any more are only counted.
const KEPT: usize = 20_000;
/// The nearest lines, looked at to tell those that cannot be a use.
const JUDGED: usize = 100;

/// Lines by their file and number.
pub(crate) type Places = HashSet<(Rc<str>, u32)>;

/// The certain uses told already, and whether they are more than imports.
/// Beside such uses many other lines are only counted.
pub(crate) type Told = (Places, bool);

/// The lines that say a name.
#[derive(Default)]
pub(crate) struct Said {
    /// Those neither told already nor its declaration, the nearest first, but
    /// what cannot be a use last.
    pub others: Vec<Used>,
    pub count: SaidLines,
}

/// How many lines say a name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SaidLines {
    /// Those neither told already nor its declaration.
    pub left: usize,
    /// How many of them may be a use, or 1 where only `cut` says so.
    pub open: usize,
    /// How many lines say it in all.
    pub total: usize,
    /// Files were left out, for want of time or as unreadable.
    pub cut: bool,
}

/// Whether a line opens with the call `Type.name(`, which declares no `name`
/// even where the index took it for a declaration.
fn calls(line: &str, name: &str) -> bool {
    let line = line.trim_start();
    let called = line.split_once('(').map_or("", |(called, _)| called);
    let of = called.strip_suffix(name).unwrap_or("");
    of.ends_with('.') && !of.contains(char::is_whitespace)
}

impl Code<'_> {
    /// The lines that say the name of one of the declarations `ids`, with
    /// those already `told` left out.
    pub(super) fn said(
        &mut self,
        root: &IndexSourceRoot,
        ids: impl Iterator<Item = i64>,
        (told, settled): &Told,
        budget: &Budget,
    ) -> Result<Said> {
        let (mut names, mut defs) = (BTreeSet::new(), Vec::new());
        for id in ids {
            let def = self.defs.get(id)?;
            // A Ruby setter `name=` is used as `name = value`.
            let name = self.spelled(&def)?.trim_end_matches('=').to_owned();
            // `[Audited]` uses the C# class `AuditedAttribute`.
            let short = name.strip_suffix("Attribute");
            let short = short.filter(|_| def.grammar == Grammar::CSharp);
            names.extend(short.map(str::to_owned));
            names.insert(name);
            defs.push(def);
        }
        let mut found = words(self.snapshot, root, &names, KEPT, budget)?;
        let mut left = found.matches;
        found.hits.sort_unstable_by_key(|hit| hit.line);
        for def in &defs {
            let own = found.hits.iter().position(|hit| {
                *hit.path == *def.path && (def.line..=def.end_line).contains(&hit.line)
            });
            // A line that says it twice may use it too.
            let only = |own: &usize| {
                let text = found.hits.get(*own).map_or("", |hit| &hit.text);
                find_words(text, &def.name, true).len() < 2 && !calls(text, &def.name)
            };
            if let Some(own) = own.filter(only) {
                found.hits.remove(own);
                left -= 1;
            }
        }
        let mut files: BTreeMap<String, Vec<Hit>> = BTreeMap::new();
        for hit in found.hits {
            match told.contains(&(Rc::from(&*hit.path), hit.line)) {
                true => left -= 1,
                false => files.entry(hit.path.clone()).or_default().push(hit),
            }
        }
        let mut count = SaidLines {
            left,
            open: left.max(usize::from(found.omitted_at_least)),
            total: found.matches,
            cut: found.omitted_at_least,
        };
        if *settled && left > JUDGED {
            let others = Vec::new();
            return Ok(Said { others, count });
        }
        let mut near = Vec::new();
        for (path, mut hits) in files {
            let away = |line: u32| {
                let here = defs.iter().filter(|def| *def.path == *path);
                here.map(|def| def.line.abs_diff(line)).min()
            };
            let file = self.defs.file_at(&path)?;
            let far = file.map_or(Ok((true, true)), |file| self.distance(file))?;
            hits.sort_by_key(|hit| away(hit.line));
            near.push((away(0).is_none(), far, path, file.unwrap_or_default(), hits));
        }
        near.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
        let (mut others, mut last) = (Vec::new(), Vec::new());
        for (.., path, file, hits) in near {
            let path: Rc<str> = path.into();
            let source = match others.len() + last.len() < JUDGED {
                true => self.sources.get(file)?,
                false => None,
            };
            // Without its comments.
            let bare = LazyCell::new(|| {
                let source = source.as_ref()?;
                let language = Grammar::detect(&source.path);
                Some(lex::mask_comments_for(language, source.raw()))
            });
            for hit in hits {
                let open = source.as_ref().is_none_or(|source| {
                    let start = source.start_of(hit.line);
                    names.iter().any(|name| {
                        let stands = |text: &str, at| text.get(at..at + name.len()) == Some(name);
                        let places = find_words(source.line(hit.line), name, true).into_iter();
                        places.map(|(at, _)| start + at).any(|at| {
                            !self.meant.contains(&(file, at))
                                && (!source.declared_at(name, at) || calls(&hit.text, name))
                                && (stands(source.masked(), at)
                                    || bare.as_ref().is_some_and(|text| stands(text, at)))
                        })
                    })
                });
                let list = if open { &mut others } else { &mut last };
                list.push(Used {
                    path: Rc::clone(&path),
                    line: hit.line,
                    kind: ReferenceKind::ValueUse,
                    certain: false,
                    reaches: BTreeSet::new(),
                    file,
                    column: hit.column as usize,
                    text: hit.text,
                });
            }
        }
        count.open = (left - last.len()).max(usize::from(count.cut));
        others.append(&mut last);
        Ok(Said { others, count })
    }
}
