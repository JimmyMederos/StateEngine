//! What a name means across files: the types in reach of a file, and the
//! declarations a file offers under a name, its own or passed on from others.
use super::{
    defs::{Def, opening},
    imports::Bound,
    resolve::{Code, MAX_PASSES, Reached, package_of},
    text::{byte_at, close_of},
};
use crate::{
    index::{
        Result,
        extract::{Grammar, find_word},
    },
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
        if found.is_empty() {
            found = self.all_globbed(file, name)?;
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
        self.passed_within(file, name, MAX_PASSES, true)
    }

    /// What `file` gets as `name` by importing everything of others.
    pub(super) fn all_globbed(&mut self, file: i64, name: &str) -> Result<Vec<Rc<Def>>> {
        self.globbed(file, name, MAX_PASSES + 1, true)
    }

    /// `inside`: asked for `file` itself or a module it holds, which see what
    /// it keeps private.
    fn globbed(
        &mut self,
        file: i64,
        name: &str,
        left: usize,
        inside: bool,
    ) -> Result<Vec<Rc<Def>>> {
        let mut out: Vec<Rc<Def>> = Vec::new();
        let globs = self.globs(file)?;
        let mut parents = 0;
        for glob in globs.iter().filter(|glob| inside || glob.public) {
            // A module that several files hold means each one's own.
            if !out.is_empty() && !(glob.above && parents > 0) {
                break;
            }
            let found = self.passed_within(glob.file, name, left - 1, glob.above)?;
            parents += usize::from(glob.above && !found.is_empty());
            for def in found.iter() {
                if !out.iter().any(|known| known.id == def.id) {
                    out.push(Rc::clone(def));
                }
            }
        }
        Ok(out)
    }

    fn passed_within(
        &mut self,
        file: i64,
        name: &str,
        left: usize,
        inside: bool,
    ) -> Result<Rc<[Rc<Def>]>> {
        let key = (file, name.to_owned(), inside);
        if let Some(known) = self.passed_on.get(&key) {
            return Ok(Rc::clone(known));
        }
        if self.sources.expired() {
            return Ok(Rc::from([]));
        }
        // Two files passing a name to each other end here.
        self.passed_on.insert(key.clone(), Rc::from([]));
        let found = self.look_in(file, name, left, inside)?;
        let found: Rc<[Rc<Def>]> = found.into();
        self.passed_on.insert(key, Rc::clone(&found));
        Ok(found)
    }

    fn look_in(
        &mut self,
        file: i64,
        name: &str,
        left: usize,
        inside: bool,
    ) -> Result<Vec<Rc<Def>>> {
        let path = self.defs.path(file)?;
        let grammar = Grammar::detect(&path).base();
        let own: Vec<Rc<Def>> = if name == "default" {
            self.defaults_of(file)?
        } else {
            let named = self.defs.named(name)?;
            let declared = named.iter().filter(|def| {
                let same_package = grammar == Grammar::Go && dir_of(&def.path) == dir_of(&path);
                // `export default function name` offers no `name`.
                let by_default = super::defs::script(grammar) && def.exported == 2;
                def.owner.is_none()
                    && (def.file == file || same_package)
                    && (inside || !def.keeps_private())
                    && !by_default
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
            self.cut = true;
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
            out.extend(
                self.passed_within(from, name, left - 1, true)?
                    .iter()
                    .cloned(),
            );
        }
        if name == "default" || !out.is_empty() {
            return Ok(out);
        }
        if !script {
            return self.globbed(file, name, left, inside);
        }
        for &from in &imports.export_globs {
            out.extend(
                self.passed_within(from, name, left - 1, true)?
                    .iter()
                    .cloned(),
            );
            if !out.is_empty() {
                break;
            }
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

    /// The one function with a body that a C or C++ declaration announces, or
    /// that a script's overload header is one more signature of; otherwise the
    /// declaration itself.
    pub(super) fn definition_of(&mut self, def: Rc<Def>) -> Result<Rc<Def>> {
        let script = super::defs::script(def.grammar);
        let announces = def.function() && (script || c_family(&def));
        if !announces || self.has_body(&def)? {
            return Ok(def);
        }
        let owner = |def: &Def| def.owner.as_ref().map(|owner| owner.name.clone());
        let mut found = None;
        for other in self.defs.named(&def.name)?.iter() {
            let same = match script {
                true => other.file == def.file && other.parent == def.parent,
                false => c_family(other) && owner(other) == owner(&def),
            };
            let defines = same && other.function() && self.has_body(other)?;
            if defines && found.replace(Rc::clone(other)).is_some() {
                return Ok(def);
            }
            if self.sources.expired() {
                break;
            }
        }
        Ok(found.unwrap_or(def))
    }

    fn has_body(&mut self, def: &Def) -> Result<bool> {
        let Some(source) = self.sources.get(def.file)? else {
            return Ok(false);
        };
        let (start, end) = source.range(def.line, def.end_line);
        let text = source.masked().get(start..end).unwrap_or("");
        Ok(match super::defs::script(def.grammar) {
            true => script_body(text, &def.name),
            false => text.contains('{'),
        })
    }
}

/// Whether a script function's `text` goes on to a body after its header,
/// whose own types can be written in the same brackets.
fn script_body(text: &str, name: &str) -> bool {
    let Some(open) = opening(text, name) else {
        return true;
    };
    // `name = (..) => ..` has no header without a body.
    let head = text.get(..open).unwrap_or("");
    let assigned = head.contains('=') && find_word(head, "function").is_none();
    let Some(close) = close_of(text, open).filter(|_| !assigned) else {
        return true;
    };
    let mut at = close + 1;
    let mut before = b')';
    while at < text.len() {
        let byte = byte_at(text, at);
        match byte {
            b'{' if !matches!(before, b':' | b'|' | b'&' | b'<' | b',') => return true,
            b'{' | b'(' | b'[' => match close_of(text, at) {
                Some(close) => at = close,
                None => return true,
            },
            b';' => return false,
            _ => {}
        }
        if !byte.is_ascii_whitespace() {
            before = byte;
        }
        at += 1;
    }
    false
}

fn c_family(def: &Def) -> bool {
    matches!(def.grammar, Grammar::C | Grammar::Cpp)
}
