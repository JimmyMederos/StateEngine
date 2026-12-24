//! Which declarations can run in place of which: what overrides a trait's or
//! a base class's, and what is built for another system.
use super::{calls::constructor, defs::Def, resolve::Code, text::pieces, written::listed};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind},
};
use std::rc::Rc;

impl Code<'_> {
    /// The declarations of the same name that `def` stands in for: its
    /// trait's, or a base class's.
    pub(super) fn overridden(&mut self, def: &Def) -> Result<Rc<[i64]>> {
        if let Some(known) = self.overridden.get(&def.id) {
            return Ok(Rc::clone(known));
        }
        let found: Rc<[i64]> = self.stands_in_for(def)?.into();
        if !self.sources.expired() {
            self.overridden.insert(def.id, Rc::clone(&found));
        }
        Ok(found)
    }

    /// What stands for `def` on other systems, in a file for each.
    pub(super) fn for_other_systems(&mut self, def: &Def) -> Result<Vec<i64>> {
        let place = any_system(&def.path);
        if place.len() == path_words(&def.path).count() {
            return Ok(Vec::new());
        }
        let named = self.defs.named(&def.name)?;
        let twins = named.iter().filter(|other| {
            other.id != def.id && other.shown() == def.shown() && any_system(&other.path) == place
        });
        Ok(twins.map(|other| other.id).collect())
    }

    fn stands_in_for(&mut self, def: &Def) -> Result<Vec<i64>> {
        let Some(owner) = def.owner.as_ref().filter(|_| !constructor(def)) else {
            return Ok(Vec::new());
        };
        let named = self.defs.named(&def.name)?;
        if named.len() < 2 {
            return Ok(Vec::new());
        }
        let of_interface = |other: &Def, name: Option<&str>| {
            let owner = other.owner.as_ref();
            owner.is_some_and(|owner| {
                owner.kind == SymbolKind::Interface && name.is_none_or(|name| owner.name == name)
            })
        };
        let above = match def.grammar {
            Grammar::Rust => match owner.implements() {
                Some(name) => Some(name),
                None => return Ok(Vec::new()),
            },
            // A Go type names no interface it satisfies: any that asks for
            // such a method could be one.
            Grammar::Go if owner.kind != SymbolKind::Interface => None,
            _ => {
                let (mut above, mut next) = (vec![def.id], def.parent);
                // What it overrides may override another in turn.
                while let Some(parent) = next {
                    let class = self.defs.get(parent)?;
                    let mut up = self.inherited_by(&class, &def.name)?;
                    up.retain(|id| !above.contains(id));
                    next = match up.first() {
                        Some(id) => self.defs.get(*id)?.parent,
                        None => None,
                    };
                    above.extend(up);
                }
                return Ok(above.split_off(1));
            }
        };
        let likewise = |other: &Def| match def.grammar {
            Grammar::Go => other.grammar == Grammar::Go && same_count(def, other),
            _ => true,
        };
        let above = named
            .iter()
            .filter(|other| of_interface(other, above) && likewise(other));
        Ok(above.map(|other| other.id).collect())
    }
}

fn path_words(path: &str) -> impl Iterator<Item = &str> {
    path.split(['/', '.', '_', '-'])
        .filter(|word| *word != "mod")
}

/// The words of a path that name no system.
fn any_system(path: &str) -> Vec<&str> {
    const SYSTEMS: &str = "linux macos darwin windows win32 unix posix android ios wasm fallback \
        unsupported other stub";
    path_words(path)
        .filter(|word| !listed(SYSTEMS, word))
        .collect()
}

/// Whether two functions declare as many parameters, as far as is known.
fn same_count(one: &Def, other: &Def) -> bool {
    let count = |def: &Def| def.parameters().map(|list| pieces(list).len());
    match (count(one), count(other)) {
        (Some(one), Some(other)) => one == other,
        _ => true,
    }
}
