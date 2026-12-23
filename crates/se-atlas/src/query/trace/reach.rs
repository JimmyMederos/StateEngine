//! What a name means across files: the types in reach of a file, and the
//! declarations a file offers under a name, its own or passed on from others.
use super::{
    defs::Def,
    imports::Bound,
    resolve::{Code, MAX_PASSES, Reached, package_of},
};
use crate::{
    index::{Result, extract::Grammar},
    query::dir_of,
};
use std::rc::Rc;

impl Code<'_> {
    /// The type declarations `name` can mean in `file`.
    pub(super) fn types_named(&mut self, name: &str, file: i64) -> Result<Vec<Rc<Def>>> {
        let named = self.defs.named(name)?;
        let types: Vec<Rc<Def>> = named.iter().filter(|def| def.is_type()).cloned().collect();
        // These languages use no name they did not import.
        let imports_all = {
            let grammar = Grammar::detect(&self.defs.path(file)?).base();
            super::defs::script(grammar) || grammar == Grammar::Python
        };
        if types.len() == 1 && !imports_all {
            return Ok(types);
        }
        let here = |def: &&Rc<Def>| def.file == file;
        if types.iter().any(|def| here(&def)) {
            return Ok(types.iter().filter(here).cloned().collect());
        }
        let bound = self.bound(file, name)?;
        let mut found = self.follow(&bound)?;
        for &glob in self.globs(file)?.iter() {
            if !found.is_empty() {
                break;
            }
            found = self.passed_on(glob, name)?.to_vec();
        }
        found.retain(|def| def.is_type());
        if !found.is_empty() {
            return Ok(found);
        }
        if types.is_empty() || imports_all {
            return Ok(Vec::new());
        }
        let path = self.defs.path(file)?;
        let near: Vec<Rc<Def>> = types
            .iter()
            .filter(|def| package_of(&def.path) == package_of(&path))
            .cloned()
            .collect();
        Ok(if near.is_empty() { types } else { near })
    }

    pub(super) fn follow(&mut self, bound: &[Bound]) -> Result<Vec<Rc<Def>>> {
        let mut out = Vec::new();
        for bound in bound {
            let found = match bound {
                Bound::Name { file, name } => self.passed_on(*file, name)?,
                Bound::Default { file } => self.passed_on(*file, "default")?,
                Bound::Module { .. } | Bound::Outside => continue,
            };
            out.extend(found.iter().cloned());
        }
        Ok(out)
    }

    /// What `file` declares as `name`, or passes on from what it imports.
    pub(super) fn passed_on(&mut self, file: i64, name: &str) -> Result<Rc<[Rc<Def>]>> {
        self.passed_within(file, name, MAX_PASSES)
    }

    fn passed_within(&mut self, file: i64, name: &str, left: usize) -> Result<Rc<[Rc<Def>]>> {
        let key = (file, name.to_owned());
        if let Some(known) = self.passed_on.get(&key) {
            return Ok(Rc::clone(known));
        }
        // Two files passing a name to each other end here.
        self.passed_on.insert(key.clone(), Rc::from([]));
        let found = self.look_in(file, name, left)?;
        let found: Rc<[Rc<Def>]> = found.into();
        self.passed_on.insert(key, Rc::clone(&found));
        Ok(found)
    }

    fn look_in(&mut self, file: i64, name: &str, left: usize) -> Result<Vec<Rc<Def>>> {
        let path = self.defs.path(file)?;
        let grammar = Grammar::detect(&path).base();
        let own: Vec<Rc<Def>> = if name == "default" {
            self.defaults_of(file)?
        } else {
            let named = self.defs.named(name)?;
            let declared = named.iter().filter(|def| {
                let same_package = grammar == Grammar::Go && dir_of(&def.path) == dir_of(&path);
                def.owner.is_none() && (def.file == file || same_package)
            });
            declared.cloned().collect()
        };
        if !own.is_empty() {
            let outer: Vec<Rc<Def>> = own
                .iter()
                .filter(|def| def.scope.is_none())
                .cloned()
                .collect();
            return Ok(if outer.is_empty() { own } else { outer });
        }
        if left == 0 {
            return Ok(Vec::new());
        }
        let Some(imports) = self.imports_of(file)? else {
            return Ok(Vec::new());
        };
        let script = super::defs::script(grammar);
        let mut bound = imports.exported(name).to_vec();
        bound.extend_from_slice(&self.bound(file, name)?);
        let mut out = Vec::new();
        for bound in bound {
            let (from, name) = match &bound {
                Bound::Name { file, name } => (*file, name.as_str()),
                Bound::Default { file } => (*file, "default"),
                Bound::Module { .. } | Bound::Outside => continue,
            };
            out.extend(self.passed_within(from, name, left - 1)?.iter().cloned());
        }
        let globs: Rc<[i64]> = match script {
            true => imports.export_globs.clone().into(),
            false => self.globs(file)?,
        };
        for &from in globs.iter() {
            if !out.is_empty() || name == "default" {
                break;
            }
            out.extend(self.passed_within(from, name, left - 1)?.iter().cloned());
        }
        Ok(out)
    }

    fn defaults_of(&mut self, file: i64) -> Result<Vec<Rc<Def>>> {
        let ids = self
            .snapshot
            .connection()
            .prepare_cached("SELECT id FROM sym WHERE file=?1 AND exported & 2 ORDER BY line")?
            .query_map([file], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        ids.into_iter().map(|id| self.defs.get(id)).collect()
    }

    /// What any of the module files `homes` declares or passes on.
    pub(super) fn declared_in(&mut self, homes: &[i64], name: &str) -> Result<Vec<Rc<Def>>> {
        let mut out: Vec<Rc<Def>> = Vec::new();
        for &home in homes {
            for def in self.passed_on(home, name)?.iter() {
                if out.iter().all(|known| known.id != def.id) {
                    out.push(Rc::clone(def));
                }
            }
        }
        Ok(out)
    }

    /// Put the function a header only announces in the announcement's place.
    pub(super) fn defined(&mut self, reached: &mut Reached) -> Result<()> {
        let before = reached.defs.len();
        let mut out: Vec<Rc<Def>> = Vec::new();
        for def in std::mem::take(&mut reached.defs) {
            let def = self.definition_of(def)?;
            if out.iter().all(|known| known.id != def.id) {
                out.push(def);
            }
        }
        reached.certain |= out.len() == 1 && before > 1;
        reached.defs = out;
        Ok(())
    }

    /// The one function with a body that a C or C++ declaration announces,
    /// or the declaration itself.
    pub(super) fn definition_of(&mut self, def: Rc<Def>) -> Result<Rc<Def>> {
        let announces = matches!(def.grammar, Grammar::C | Grammar::Cpp) && def.function();
        if !announces || self.has_body(&def)? {
            return Ok(def);
        }
        let owner = |def: &Def| def.owner.as_ref().map(|owner| owner.name.clone());
        let mut found = None;
        for other in self.defs.named(&def.name)?.iter() {
            let same = other.function()
                && matches!(other.grammar, Grammar::C | Grammar::Cpp)
                && owner(other) == owner(&def);
            if same && self.has_body(other)? && found.replace(Rc::clone(other)).is_some() {
                return Ok(def);
            }
        }
        Ok(found.unwrap_or(def))
    }

    fn has_body(&mut self, def: &Def) -> Result<bool> {
        let Some(source) = self.sources.get(def.file)? else {
            return Ok(false);
        };
        let (start, end) = source.range(def.line, def.end_line);
        Ok(source
            .masked()
            .get(start..end)
            .is_some_and(|text| text.contains('{')))
    }
}
