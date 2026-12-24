//! Every line that says a name, found by the word search alone. Whatever the
//! trace makes of a line, an answer about uses counts it: only a name that
//! stands nowhere else has no use.
use super::{defs::Def, resolve::Code, uses::Used};
use crate::{
    index::{
        Result,
        custody::IndexSourceRoot,
        extract::{Grammar, find_words, lex},
    },
    query::{FileRef, refs::import_name, target::file_symbols},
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
/// Names a file declares that are looked for.
const NAMES: usize = 200;
/// Names so many files declare that they tell nothing of one.
const EVERYWHERE: [&str; 3] = ["init", "main", "tests"];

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

/// Where what is asked about stands, which is no use of it.
enum Home<'a> {
    Lines(&'a [Rc<Def>]),
    /// A file, by its path and what it goes by.
    File(&'a str, &'a str),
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

/// How a template may write the Vue component `name` of the file at `path`:
/// `SideNav` as `side-nav`.
pub(crate) fn vue_tag(path: &str, name: &str) -> Option<String> {
    let stem = path.strip_suffix(".vue")?;
    let own = stem.rsplit('/').next() == Some(name);
    let mut tag = String::new();
    for (at, c) in name.char_indices().filter(|_| own) {
        if at > 0 && c.is_uppercase() {
            tag.push('-');
        }
        tag.extend(c.to_lowercase());
    }
    tag.contains('-').then_some(tag)
}

impl Code<'_> {
    /// The lines that say the name of one of the declarations `ids`, with
    /// those already `told` left out.
    pub(super) fn said(
        &mut self,
        root: &IndexSourceRoot,
        ids: impl Iterator<Item = i64>,
        told: &Told,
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
            names.extend(vue_tag(&def.path, &name));
            names.insert(name);
            defs.push(def);
        }
        self.standing(root, &names, Home::Lines(&defs), told, budget)
    }

    /// The lines outside `file` that say what it goes by, or the name of
    /// something it declares: its language may need no import to use that.
    pub(super) fn said_of(
        &mut self,
        root: &IndexSourceRoot,
        file: &FileRef,
        told: &Told,
        budget: &Budget,
    ) -> Result<Said> {
        let goes_by = import_name(&file.path);
        let declared = file_symbols(self.snapshot, file.id)?.into_iter();
        let declared = declared.filter(|one| one.parent.is_none());
        let declared = declared.map(|one| one.name);
        let mut names: BTreeSet<String> = declared
            .filter(|name| !EVERYWHERE.contains(&name.as_str()))
            .collect();
        let more = names.len() > NAMES;
        names = names.into_iter().take(NAMES).collect();
        names.extend(vue_tag(&file.path, &goes_by));
        names.insert(goes_by.clone());
        let home = Home::File(&file.path, &goes_by);
        let mut said = self.standing(root, &names, home, told, budget)?;
        said.count.cut |= more;
        Ok(said)
    }

    /// The lines that say one of `names`, but for those already `told` and
    /// those at `home`.
    fn standing(
        &mut self,
        root: &IndexSourceRoot,
        names: &BTreeSet<String>,
        home: Home<'_>,
        (told, settled): &Told,
        budget: &Budget,
    ) -> Result<Said> {
        let mut found = words(self.snapshot, root, names, KEPT, budget)?;
        let mut left = found.matches;
        found.hits.sort_unstable_by_key(|hit| hit.line);
        let (defs, goes_by) = match home {
            Home::Lines(defs) => (defs, None),
            Home::File(path, goes_by) => {
                let all = found.hits.len();
                found.hits.retain(|hit| hit.path != path);
                left -= all - found.hits.len();
                (&[][..], Some(goes_by))
            }
        };
        for def in defs {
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
            let far_off = match goes_by {
                Some(name) => !hits.iter().any(|hit| hit.text.contains(name)),
                None => away(0).is_none(),
            };
            near.push((far_off, far, path, file.unwrap_or_default(), hits));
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
