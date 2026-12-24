//! Methods by the type they are called on: the type's own, what it inherits
//! or a trait gives it, and what a name could mean when nothing says whose
//! method it is.
use super::{
    common::standard,
    defs::{Def, Owner, only},
    resolve::{Code, Hint, MAX_PASSES, Reached, last_name, package_of},
    site::{How, Site},
    source::Source,
    text::byte_at,
    written::{PLAIN, listed},
};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind, find_word, same_family},
};
use std::{collections::HashSet, rc::Rc};

/// Classes above one another that a method is looked for in.
const MAX_BASES: usize = 8;

impl Code<'_> {
    /// The method `name` a trait of ours gives the type `owner` of another
    /// crate, which may share its name with a type here.
    pub(super) fn method_of_foreign(&mut self, owner: &str, name: &str) -> Result<Reached> {
        let named = self.defs.named(name)?;
        let (mut own, mut ours) = (Vec::new(), true);
        for def in named.iter() {
            // An `impl Type { .. }` can only be for a type of ours.
            ours &= match &def.owner {
                Some(block) => block.kind == SymbolKind::Impl && block.implements().is_none(),
                None => def.parent.is_none(),
            };
            let given = def.owner.as_ref().is_some_and(|block| {
                block.kind == SymbolKind::Impl
                    && block.name == owner
                    && block.implements().is_some()
            });
            if given && self.types_named(owner, def.file)?.is_empty() {
                own.push(Rc::clone(def));
            }
        }
        Ok(match own.is_empty() {
            true if ours && listed(PLAIN, owner) => Reached::elsewhere(),
            true => Reached::outside(),
            false => Reached::settled(own),
        })
    }

    /// The method `name` of the type spelled `owner` in `file`: its own, else
    /// one it inherits.
    pub(super) fn method_on(&mut self, owner: &str, file: i64, name: &str) -> Result<Reached> {
        let key = (owner.to_owned(), file, name.to_owned());
        if let Some(known) = self.methods.get(&key) {
            return Ok(known.clone());
        }
        let found = self.method_within(owner, file, name, MAX_PASSES)?;
        if !self.sources.expired() {
            self.methods.insert(key, found.clone());
        }
        Ok(found)
    }

    /// `left` ends a chain of aliases that leads back to itself.
    fn method_within(
        &mut self,
        owner: &str,
        file: i64,
        name: &str,
        left: usize,
    ) -> Result<Reached> {
        let named = self.defs.named(name)?;
        let types = self.types_named(owner, file)?;
        let alias = types.iter().find_map(|def| Some((def.file, aliased(def)?)));
        if let Some((file, meant)) = alias {
            let meant = meant.to_owned();
            let (meant, file) = self.type_at(file, &meant)?;
            if meant != owner && left > 0 {
                return self.method_within(&meant, file, name, left - 1);
            }
        }
        let homes: HashSet<i64> = types.iter().map(|def| def.id).collect();
        // An import may have renamed it.
        let renamed = types.first().filter(|def| !def.folded());
        let real = renamed.map_or(owner, |def| def.name.as_str());
        let own = only(&named, |def| {
            def.owner.as_ref().is_some_and(|o| o.name == real)
        });
        if !own.is_empty() {
            let places: HashSet<i64> = own.iter().map(|def| def.file).collect();
            if places.len() == 1 || homes.is_empty() {
                return Ok(Reached::settled(own));
            }
            let mut same = Vec::new();
            for def in &own {
                if self.sources.expired() {
                    return Ok(Reached::possible(own));
                }
                let inside = def.parent.is_some_and(|parent| homes.contains(&parent));
                if inside
                    || self
                        .types_named(real, def.file)?
                        .iter()
                        .any(|home| homes.contains(&home.id))
                {
                    same.push(Rc::clone(def));
                }
            }
            return Ok(match same.is_empty() {
                true => Reached::possible(own),
                false => Reached {
                    certain: same.len() == 1,
                    hint: Hint::Closed,
                    ..Reached::possible(same)
                },
            });
        }
        for home in homes {
            let home = self.defs.get(home)?;
            let found = self.inherited(&home, name, 0)?;
            if !found.defs.is_empty() {
                return Ok(found);
            }
        }
        let interface = types.iter().find(|def| def.kind == SymbolKind::Interface);
        if let Some(asked) = interface.filter(|def| def.grammar == Grammar::Go) {
            // Whatever has such a method satisfies it, and names it nowhere.
            let path = Rc::clone(&asked.path);
            return Ok(Reached::possible(only(&named, |def| {
                let told = !def.in_test_file || def.path == path;
                def.owner.is_some() && def.grammar == Grammar::Go && told
            })));
        }
        // A generic parameter named by its bound, or a type of another crate.
        let given = self.provided(real, name)?;
        // A type may get it from a macro or what it points to, but gets a
        // standard one from a standard trait.
        let known = named.first().map(|def| {
            // Kotlin's `companion object` has what is called on the class.
            def.grammar != Grammar::Kotlin && standard(def.grammar, name)
        });
        Ok(match given.defs.is_empty() && known == Some(true) {
            true => Reached::elsewhere(),
            false => given,
        })
    }

    /// `name` from the classes or traits `of` builds on, nearest first.
    pub(super) fn inherited(&mut self, of: &Def, name: &str, depth: usize) -> Result<Reached> {
        if depth >= MAX_BASES {
            return Ok(Reached::default());
        }
        if of.grammar == Grammar::Rust {
            return self.provided(&of.name, name);
        }
        for base in bases(of) {
            if self.sources.expired() {
                break;
            }
            let named = self.defs.named(name)?;
            for home in self.base_types(of, &base)? {
                let own = only(&named, |def| def.parent == Some(home.id));
                if !own.is_empty() {
                    return Ok(Reached::settled(own));
                }
                let above = self.inherited(&home, name, depth + 1)?;
                if !above.defs.is_empty() {
                    return Ok(above);
                }
            }
        }
        Ok(Reached::default())
    }

    /// The classes `base`, as the header of `of` spells it, can mean.
    pub(super) fn base_types(&mut self, of: &Def, base: &str) -> Result<Vec<Rc<Def>>> {
        let (name, file) = self.type_at(of.file, base)?;
        let mut found = self.types_named(&name, file)?;
        // `class Message(email.message.Message)` builds on another.
        found.retain(|def| def.id != of.id);
        Ok(found)
    }

    /// The declarations of `name` the class `of` would inherit.
    pub(super) fn inherited_by(&mut self, of: &Def, name: &str) -> Result<Vec<i64>> {
        let found = self.inherited(of, name, 0)?;
        Ok(found.defs.iter().map(|def| def.id).collect())
    }

    /// `name` as a trait that `owner` implements, extends or is provides it.
    fn provided(&mut self, owner: &str, name: &str) -> Result<Reached> {
        let traits = self.traits_of(owner)?;
        let named = self.defs.named(name)?;
        let gives = |o: &Owner| o.kind == SymbolKind::Interface && traits.contains(&o.name);
        let own = only(&named, |def| def.owner.as_ref().is_some_and(gives));
        Ok(Reached::settled(own))
    }

    /// The traits a Rust type implements or a trait builds on.
    fn traits_of(&mut self, owner: &str) -> Result<Rc<HashSet<String>>> {
        if let Some(known) = self.traits.get(owner) {
            return Ok(Rc::clone(known));
        }
        let mut found = HashSet::new();
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT s.sig, s.kind FROM sym s JOIN vocab v ON v.id = s.name
             WHERE v.tok=?1 AND s.kind IN (?2, ?3) AND s.sig IS NOT NULL",
        )?;
        let kinds = (SymbolKind::Impl.code(), SymbolKind::Interface.code());
        let rows = select.query_map(
            rusqlite::params![owner.to_lowercase(), kinds.0, kinds.1],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )?;
        for row in rows {
            let (sig, kind) = row?;
            if kind == kinds.0 {
                let block = Owner {
                    name: owner.to_owned(),
                    kind: SymbolKind::Impl,
                    sig,
                };
                found.extend(block.implements().map(str::to_owned));
            } else if let Some((_, above)) = sig.split_once(':') {
                found.extend(above.split('+').map(|t| last_name(t).to_owned()));
            }
        }
        found.retain(|name| !name.is_empty());
        let found = Rc::new(found);
        self.traits.insert(owner.to_owned(), Rc::clone(&found));
        Ok(found)
    }

    /// Every method of the name, when nothing says whose is called.
    /// Never certain: the value could be anyone's.
    pub(super) fn by_name_alone(
        &mut self,
        source: &Source,
        site: &Site,
        name: &str,
    ) -> Result<Reached> {
        let count = match site.how {
            How::Call { arguments } => arguments,
            _ => None,
        };
        let key = (source.id, name.to_owned(), count);
        if let Some(known) = self.by_name.get(&key) {
            return Ok(known.clone());
        }
        let found = self.likely(source, name, count)?;
        self.by_name.insert(key, found.clone());
        Ok(found)
    }

    fn likely(&mut self, source: &Source, name: &str, count: Option<usize>) -> Result<Reached> {
        let named = self.defs.named(name)?;
        let far = only(&named, |def| {
            // A Zig file is itself a type, its functions the methods.
            (def.owner.is_some() || def.grammar == Grammar::Zig)
                && same_family(&def.path, &source.path)
                && !def.associated()
                && count.is_none_or(|count| def.accepts(count, false))
        });
        let near = self.packages_used(source)?;
        let defs = only(&far, |def| {
            let home = package_of(&def.path);
            let own = home == package_of(&source.path);
            let tests = !def.in_test_file || (own && source.test);
            def.file == source.id || (tests && (own || near.contains(home)))
        });
        if standard(source.grammar, name) {
            // Only a type of the same file is likelier than a standard one.
            let near = only(&defs, |def| def.file == source.id);
            return Ok(match near.is_empty() {
                true => Reached {
                    hint: Hint::Guess,
                    ..Reached::possible(defs)
                },
                false => Reached::possible(near),
            });
        }
        if defs.is_empty() {
            // Not a likely call of one far away, but not none either.
            return Ok(Reached {
                hint: Hint::Guess,
                ..Reached::possible(far)
            });
        }
        let sole = defs.len() == 1;
        Ok(Reached {
            hint: if sole { Hint::Sole } else { Hint::Open },
            ..Reached::possible(defs)
        })
    }

    /// Packages the file's imports reach: a value it holds is likely one of
    /// theirs or its own package's.
    fn packages_used(&mut self, source: &Source) -> Result<Rc<HashSet<String>>> {
        if let Some(known) = self.used.get(&source.id) {
            return Ok(Rc::clone(known));
        }
        let found: HashSet<String> = self
            .snapshot
            .connection()
            .prepare_cached(
                "SELECT DISTINCT f.path FROM imp i JOIN files f ON f.id=i.target_file
                 WHERE i.file=?1",
            )?
            .query_map([source.id], |row| row.get::<_, String>(0))?
            .map(|path| path.map(|path| package_of(&path).to_owned()))
            .collect::<rusqlite::Result<_>>()?;
        let found = Rc::new(found);
        self.used.insert(source.id, Rc::clone(&found));
        Ok(found)
    }
}

/// What a type alias stands for, unless its header was cut.
fn aliased(def: &Def) -> Option<&str> {
    if def.kind != SymbolKind::Type || super::defs::cut_short(&def.sig) {
        return None;
    }
    let (_, meant) = def.sig.split_once('=')?;
    let meant = meant.trim().trim_end_matches(';');
    // An object type or a union is itself, not another name.
    let plain = meant.starts_with(|c: char| c.is_alphabetic()) && !meant.contains(['|', '{', '&']);
    plain.then_some(meant)
}

/// The names a class declaration builds on, in order.
pub(super) fn bases(def: &Def) -> Vec<String> {
    let sig = def.sig.as_str();
    let list = match def.grammar {
        Grammar::Python => {
            let Some(open) = sig.find('(') else {
                return Vec::new();
            };
            let close = super::text::close_of(sig, open).unwrap_or(sig.len());
            sig.get(open + 1..close).unwrap_or("").to_owned()
        }
        Grammar::Kotlin | Grammar::CSharp | Grammar::Cpp => sig
            .split_once(':')
            .map_or("", |(_, above)| above)
            .to_owned(),
        _ => {
            let from = ["extends", "implements"]
                .iter()
                .filter_map(|word| find_word(sig, word))
                .min();
            let Some(from) = from else {
                return Vec::new();
            };
            sig[from..]
                .replace("extends", ",")
                .replace("implements", ",")
        }
    };
    super::text::pieces(&list)
        .into_iter()
        .filter(|base| !base.contains('='))
        .map(|base| {
            let base = base.trim();
            let base = ["public ", "private ", "protected ", "virtual "]
                .iter()
                .fold(base, |base, word| base.trim_start_matches(word));
            // `Generic[T]` and `Base<T>` name their head.
            let end = base.find(['[', '<', '(', '{']).unwrap_or(base.len());
            base[..end].trim().to_owned()
        })
        .filter(|base| !base.is_empty() && !byte_at(base, 0).is_ascii_digit())
        .collect()
}
