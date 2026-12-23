//! Which declarations one use of a name reaches.
//!
//! A bare name is looked up as the language would: enclosing scopes, the
//! file, its imports, then globs. A qualified one goes through its module or
//! type, and a member through its receiver's type ([`super::types`]). What
//! those settle is certain. A receiver whose type cannot be read leaves every
//! method of that name as a possibility, and one name with several equal
//! candidates stays several: nothing is picked by guess.
use super::{
    common::standard,
    defs::{Def, Defs, Owner},
    imports::{Bound, Imports},
    modules::Modules,
    packages::Packages,
    site::{Form, How, Site, qualifiers},
    source::{Source, Sources, runs},
    text::byte_at,
    types::Receiver,
    written::Value,
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{Grammar, SymbolKind, declared::qualifiers_match, find_word, same_family},
    store::ReadSnapshot,
};
use crate::query::dir_of;
use crate::search::Budget;
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

/// Steps from a file to the one that really declares a name it passes on.
pub(super) const MAX_PASSES: usize = 8;
/// Classes above one another that a method is looked for in.
const MAX_BASES: usize = 8;
/// Nested receiver, return and field types followed for one call.
pub(super) const FUEL: u8 = 6;

/// The declarations a use can mean.
#[derive(Clone, Debug, Default)]
pub(super) struct Reached {
    pub defs: Vec<Rc<Def>>,
    /// The scope, import or receiver settles it, rather than the name alone.
    pub certain: bool,
    /// The receiver's type is unknown and standard types have the name too:
    /// too weak to list.
    pub guess: bool,
}

impl Reached {
    fn none() -> Self {
        Self::default()
    }

    /// What a scope or type settled on. Several declarations at one place are
    /// one function written per platform or build; elsewhere they are rivals.
    fn settled(mut defs: Vec<Rc<Def>>) -> Self {
        // Overload headers stand above the one that has the body.
        if defs.len() > 1 && defs.iter().all(|def| super::defs::script(def.grammar)) {
            let last = defs.iter().rev().find(|def| def.function());
            if let Some(kept) = last.cloned() {
                defs.retain(|def| def.file != kept.file || def.parent != kept.parent);
                defs.push(kept);
            }
        }
        let one_place = defs
            .windows(2)
            .all(|pair| pair[0].file == pair[1].file && pair[0].owner == pair[1].owner);
        Self {
            certain: !defs.is_empty() && one_place,
            defs,
            guess: false,
        }
    }

    fn possible(defs: Vec<Rc<Def>>) -> Self {
        Self {
            defs,
            ..Self::default()
        }
    }
}

/// Everything one trace has read, and the lookups it repeats.
pub(super) struct Code<'a> {
    pub sources: Sources<'a>,
    pub defs: Defs<'a>,
    pub(super) snapshot: &'a ReadSnapshot<'a>,
    pub(super) modules: Modules,
    pub(super) packages: Packages,
    imports: HashMap<i64, Option<Rc<Imports>>>,
    pub(super) passed_on: HashMap<(i64, String), Rc<[Rc<Def>]>>,
    traits: HashMap<String, Rc<HashSet<String>>>,
    used: HashMap<i64, Rc<HashSet<String>>>,
    pub(super) holders: HashMap<i64, Rc<[i64]>>,
    /// What each expression asked about gives, with the depth it was allowed.
    pub(super) values: HashMap<(i64, usize), (Value, u8)>,
    /// The first file followed whose language's imports are not understood.
    pub unfollowed: Option<String>,
}

impl<'a> Code<'a> {
    pub fn new(
        snapshot: &'a ReadSnapshot<'a>,
        root: &'a IndexSourceRoot,
        budget: &'a Budget,
    ) -> Self {
        Self {
            sources: Sources::new(snapshot, root, budget),
            defs: Defs::new(snapshot),
            snapshot,
            modules: Modules::default(),
            packages: Packages::default(),
            imports: HashMap::new(),
            passed_on: HashMap::new(),
            traits: HashMap::new(),
            used: HashMap::new(),
            holders: HashMap::new(),
            values: HashMap::new(),
            unfollowed: None,
        }
    }

    /// Note that calls to or from what `path` declares can be missed, when
    /// its language's imports are not followed the way a compiler does.
    pub(super) fn note_followed(&mut self, path: &str) {
        if self.unfollowed.is_none() && !super::understood(path) {
            self.unfollowed = Some(path.to_owned());
        }
    }

    pub fn resolve(&mut self, source: &Rc<Source>, site: &Site) -> Result<Reached> {
        self.resolve_within(source, site, FUEL)
    }

    pub(super) fn resolve_within(
        &mut self,
        source: &Rc<Source>,
        site: &Site,
        fuel: u8,
    ) -> Result<Reached> {
        let name = source.masked().get(site.at..site.end).unwrap_or("");
        let mut reached = match site.form {
            Form::Bare => self.bare(source, site, name)?,
            Form::Path => self.qualified(source, site, name)?,
            Form::Member { receiver_end } => match self.receiver(source, receiver_end, fuel)? {
                Receiver::Type(typed) => {
                    let own = self.method_on(&typed.name, typed.file, name)?;
                    if own.defs.is_empty() && super::defs::script(source.grammar) {
                        self.in_namespace(&typed.name, typed.file, name)?
                    } else {
                        own
                    }
                }
                Receiver::Bases => match self.owner_at(source, site.at)? {
                    Some(def) => self.inherited(&def, name, 0)?,
                    None => Reached::none(),
                },
                Receiver::Module(file) => Reached::settled(self.passed_on(file, name)?.to_vec()),
                Receiver::Outside => Reached::none(),
                Receiver::Unknown => self.by_name_alone(source, site, name)?,
            },
        };
        if matches!(source.grammar, Grammar::C | Grammar::Cpp) {
            self.defined(&mut reached)?;
        }
        reached.defs.retain(|def| fits(def, site));
        if let How::Call {
            arguments: Some(count),
        } = site.how
            && reached.defs.len() > 1
        {
            let through_path = site.form == Form::Path;
            let fitting: Vec<_> = reached
                .defs
                .iter()
                .filter(|def| def.accepts(count, through_path))
                .cloned()
                .collect();
            if !fitting.is_empty() && fitting.len() < reached.defs.len() {
                reached.certain |= fitting.len() == 1 && site.form == Form::Path;
                reached.defs = fitting;
            }
        }
        reached.certain &= !reached.defs.is_empty();
        Ok(reached)
    }

    /// `name` of `namespace owner { .. }`, which may share its name with a
    /// class.
    fn in_namespace(&mut self, owner: &str, file: i64, name: &str) -> Result<Reached> {
        let Some(home) = self.namespace(file, owner, MAX_PASSES)? else {
            return Ok(Reached::none());
        };
        let named = self.defs.named(name)?;
        let own = named
            .iter()
            .filter(|def| def.file == home && def.scope.as_deref() == Some(owner));
        Ok(Reached::settled(own.cloned().collect()))
    }

    pub fn imports_of(&mut self, file: i64) -> Result<Option<Rc<Imports>>> {
        if let Some(known) = self.imports.get(&file) {
            return Ok(known.clone());
        }
        let table = match self.sources.get(file)? {
            Some(source) => {
                let snapshot = self.snapshot;
                let place = |spelling: &str| self.package_file(&source.path, spelling);
                Some(Rc::new(Imports::read(snapshot, &source, place)?))
            }
            None => None,
        };
        self.imports.insert(file, table.clone());
        Ok(table)
    }

    fn bare(&mut self, source: &Rc<Source>, site: &Site, name: &str) -> Result<Reached> {
        let named = self.defs.named(name)?;
        if site.how == How::Macro {
            let macros = named.iter().filter(|def| def.kind == SymbolKind::Macro);
            return Ok(self.nearest(&source.path, macros.cloned().collect()));
        }
        let here: Vec<Rc<Def>> = named
            .iter()
            .filter(|def| def.file == source.id && def.owner.is_none())
            .cloned()
            .collect();
        let mut scopes = Vec::new();
        let mut scope = source.enclosing(source.line_of(site.at));
        while let Some(symbol) = scope {
            scopes.push(symbol.id);
            let parent = symbol.parent.and_then(|id| source.symbol(id));
            // A declaration nested in a function is in scope before the
            // function's own variables are.
            if runs(symbol.kind) {
                let inner = in_scope(&here, Some(symbol.id));
                if !inner.is_empty() {
                    return Ok(Reached::settled(inner));
                }
            }
            scope = parent.filter(|_| scopes.len() < 16);
        }
        if self.is_local(source, site.at, name) {
            return Ok(Reached::none());
        }
        if implicit_this(source.grammar)
            && let Some(owner) = self.owner_at(source, site.at)?
        {
            let own = self.method_on(&owner.name, source.id, name)?;
            if !own.defs.is_empty() {
                return Ok(own);
            }
        }
        for scope in scopes.into_iter().map(Some).chain([None]) {
            let found = in_scope(&here, scope);
            if !found.is_empty() {
                return Ok(Reached::settled(found));
            }
        }
        let bound = self.bound(source.id, name)?;
        if !bound.is_empty() {
            return Ok(Reached::settled(self.follow(&bound)?));
        }
        // An inline module sees its file through `use super::*`.
        if !here.is_empty() {
            return Ok(Reached::settled(here));
        }
        for &file in self.globs(source.id)?.iter() {
            let found = self.passed_on(file, name)?;
            if !found.is_empty() {
                return Ok(Reached::settled(found.to_vec()));
            }
        }
        Ok(self.unimported(source, &named))
    }

    /// A bare name in a language whose files share names without importing.
    fn unimported(&self, source: &Source, named: &[Rc<Def>]) -> Reached {
        // These use no name they neither declare nor import.
        if matches!(
            source.grammar,
            Grammar::Rust | Grammar::TypeScript | Grammar::JavaScript | Grammar::Python
        ) {
            return Reached::none();
        }
        let free: Vec<Rc<Def>> = named
            .iter()
            .filter(|def| def.owner.is_none() && same_family(&def.path, &source.path))
            .cloned()
            .collect();
        let beside: Vec<Rc<Def>> = free
            .iter()
            .filter(|def| dir_of(&def.path) == dir_of(&source.path))
            .cloned()
            .collect();
        if !beside.is_empty() {
            return Reached::settled(beside);
        }
        if source.grammar == Grammar::Go {
            return Reached::none();
        }
        let package = package_of(&source.path);
        let far = free.iter().all(|def| package_of(&def.path) != package);
        let found = self.nearest(&source.path, free);
        // Another package's function, with nothing here naming it.
        Reached {
            certain: found.certain && !far,
            ..found
        }
    }

    /// One of several unrelated declarations: the only one, or the only one
    /// in the same package; otherwise all stay possible.
    fn nearest(&self, path: &str, defs: Vec<Rc<Def>>) -> Reached {
        let package = package_of(path);
        let near: Vec<Rc<Def>> = defs
            .iter()
            .filter(|def| package_of(&def.path) == package)
            .cloned()
            .collect();
        if near.is_empty() || defs.len() == 1 {
            return Reached::settled(defs);
        }
        Reached::settled(near)
    }

    fn qualified(&mut self, source: &Rc<Source>, site: &Site, name: &str) -> Result<Reached> {
        let text = source.masked();
        let path = qualifiers(text, site.at);
        let Some(&last) = path.last() else {
            return Ok(Reached::none());
        };
        if last == "Self" {
            let owner = self.owner_at(source, site.at)?;
            return match owner {
                Some(owner) => self.method_on(&owner.name, source.id, name),
                None => Ok(Reached::none()),
            };
        }
        if last.starts_with(|c: char| c.is_uppercase()) {
            return self.on_type_path(source, site.at, &path, name);
        }
        let homes = self.module_from(source, site.at, &path)?;
        if !homes.is_empty() {
            return Ok(Reached::settled(self.declared_in(&homes, name)?));
        }
        let head = self.bound(source.id, path.first().copied().unwrap_or(last))?;
        if *head == [Bound::Outside] {
            return Ok(Reached::none());
        }
        let named = self.defs.named(name)?;
        let inline: Vec<Rc<Def>> = named
            .iter()
            .filter(|def| def.file == source.id && def.scope.as_deref() == Some(last))
            .cloned()
            .collect();
        if !inline.is_empty() {
            return Ok(Reached::settled(inline));
        }
        if matches!(last, "self" | "super" | "crate") {
            let here = named.iter().filter(|def| {
                def.owner.is_none()
                    && (last != "crate" || package_of(&def.path) == package_of(&source.path))
            });
            let same_file = here.clone().filter(|def| def.file == source.id).cloned();
            let same_file: Vec<_> = same_file.collect();
            if last != "crate" {
                return Ok(Reached::settled(same_file));
            }
            return Ok(Reached::settled(here.cloned().collect()));
        }
        let matching: Vec<Rc<Def>> = named
            .iter()
            .filter(|def| def.owner.is_none() && same_family(&def.path, &source.path))
            .filter(|def| {
                let scope: Vec<String> = def.scope.clone().into_iter().collect();
                qualifiers_match(&path, &def.path, &scope).is_some()
            })
            .cloned()
            .collect();
        Ok(self.nearest(&source.path, matching))
    }

    /// `Type::name(..)`, the type possibly renamed by an import or inside a
    /// module path.
    fn on_type_path(
        &mut self,
        source: &Rc<Source>,
        at: usize,
        path: &[&str],
        name: &str,
    ) -> Result<Reached> {
        let Some((&last, modules)) = path.split_last() else {
            return Ok(Reached::none());
        };
        if modules.is_empty()
            && let Some(bound) = self.bound_of(source, at, last)
        {
            return self.method_on(&bound, source.id, name);
        }
        if !modules.is_empty() {
            let homes = self.module_from(source, at, modules)?;
            if let Some(&home) = homes.first() {
                return self.method_on(last, home, name);
            }
            if self.foreign(source.id, modules)? {
                return Ok(Reached::none());
            }
        }
        let bound = self.bound(source.id, last)?;
        if *bound == [Bound::Outside] {
            // A foreign type can still carry a method of a trait of ours.
            return self.method_of_foreign(last, name);
        }
        for at in bound.iter() {
            if let Bound::Name { file, name: real } = at {
                return self.method_on(real, *file, name);
            }
        }
        self.method_on(last, source.id, name)
    }

    fn method_of_foreign(&mut self, owner: &str, name: &str) -> Result<Reached> {
        let named = self.defs.named(name)?;
        let own = named.iter().filter(|def| {
            def.owner
                .as_ref()
                .is_some_and(|o| o.kind == SymbolKind::Impl && o.name == owner)
        });
        Ok(Reached::settled(own.cloned().collect()))
    }

    /// The method `name` of the type spelled `owner` in `file`: its own, else
    /// one it inherits.
    pub(super) fn method_on(&mut self, owner: &str, file: i64, name: &str) -> Result<Reached> {
        self.method_within(owner, file, name, MAX_PASSES)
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
        let real = types.first().map_or(owner, |def| def.name.as_str());
        let own: Vec<Rc<Def>> = named
            .iter()
            .filter(|def| def.owner.as_ref().is_some_and(|o| o.name == real))
            .cloned()
            .collect();
        if !own.is_empty() {
            let places: HashSet<i64> = own.iter().map(|def| def.file).collect();
            if places.len() == 1 || homes.is_empty() {
                return Ok(Reached::settled(own));
            }
            let mut same = Vec::new();
            for def in &own {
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
        // A generic parameter named by its bound, or a type of another crate.
        self.provided(real, name)
    }

    /// The type a path in `file` names, and the file to look its name up in.
    pub(super) fn type_at(&mut self, file: i64, path: &str) -> Result<(String, i64)> {
        let path = path.split(['<', '[']).next().unwrap_or(path).trim();
        let name = last_name(path).to_owned();
        if let Some((prefix, _)) = path.rsplit_once('.') {
            let home = self.dotted_module(file, prefix)?;
            return Ok((name, home.unwrap_or(file)));
        }
        let steps: Vec<&str> = path.split("::").map(str::trim).collect();
        let Some((_, modules)) = steps.split_last() else {
            return Ok((name, file));
        };
        if modules.is_empty() || modules.iter().any(|step| step.is_empty()) {
            return Ok((name, file));
        }
        let home = self.module_at(file, modules)?.first().copied();
        Ok((name, home.unwrap_or(file)))
    }

    /// `name` from the classes or traits `of` builds on, nearest first.
    fn inherited(&mut self, of: &Def, name: &str, depth: usize) -> Result<Reached> {
        if depth >= MAX_BASES {
            return Ok(Reached::none());
        }
        if of.grammar == Grammar::Rust {
            return self.provided(&of.name, name);
        }
        for base in bases(of) {
            let named = self.defs.named(name)?;
            for home in self.base_types(of, &base)? {
                let own: Vec<Rc<Def>> = named
                    .iter()
                    .filter(|def| def.parent == Some(home.id))
                    .cloned()
                    .collect();
                if !own.is_empty() {
                    return Ok(Reached::settled(own));
                }
                let above = self.inherited(&home, name, depth + 1)?;
                if !above.defs.is_empty() {
                    return Ok(above);
                }
            }
        }
        Ok(Reached::none())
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
        let own = named.iter().filter(|def| {
            def.owner
                .as_ref()
                .is_some_and(|o| o.kind == SymbolKind::Interface && traits.contains(&o.name))
        });
        Ok(Reached::settled(own.cloned().collect()))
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
    fn by_name_alone(&mut self, source: &Source, site: &Site, name: &str) -> Result<Reached> {
        let count = match site.how {
            How::Call { arguments } => arguments,
            _ => None,
        };
        let named = self.defs.named(name)?;
        let defs: Vec<Rc<Def>> = named
            .iter()
            .filter(|def| def.owner.is_some() && same_family(&def.path, &source.path))
            .filter(|def| !def.associated())
            .filter(|def| count.is_none_or(|count| def.accepts(count, false)))
            .cloned()
            .collect();
        let near = self.packages_used(source)?;
        let defs: Vec<Rc<Def>> = defs
            .into_iter()
            .filter(|def| {
                let home = package_of(&def.path);
                let own = home == package_of(&source.path);
                let tests = !def.in_test_file || (own && source.test);
                def.file == source.id || (tests && (own || near.contains(home)))
            })
            .collect();
        if standard(source.grammar, name) {
            // Only a type of the same file is likelier than a standard one.
            let here = |def: &&Rc<Def>| def.file == source.id;
            let near: Vec<Rc<Def>> = defs.iter().filter(here).cloned().collect();
            return Ok(match near.is_empty() {
                true => Reached {
                    guess: true,
                    ..Reached::possible(defs)
                },
                false => Reached::possible(near),
            });
        }
        // Only one type here has a method of this name.
        Ok(Reached {
            certain: defs.len() == 1,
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

    /// The type whose method or body holds byte `at`.
    pub(super) fn owner_at(&mut self, source: &Source, at: usize) -> Result<Option<Rc<Def>>> {
        let line = source.line_of(at);
        let mut symbol = source.enclosing(line);
        let mut hops = 0;
        while let Some(current) = symbol {
            let def = self.defs.get(current.id)?;
            if def.kind == SymbolKind::Class {
                return Ok(Some(def));
            }
            if let Some(owner) = &def.owner {
                let owner = owner.clone();
                return Ok(Some(match def.parent {
                    Some(parent) => self.defs.get(parent)?,
                    None => Rc::new(Def {
                        name: owner.name,
                        kind: owner.kind,
                        sig: owner.sig,
                        ..(*def).clone()
                    }),
                }));
            }
            hops += 1;
            symbol = current
                .parent
                .filter(|_| hops < 16)
                .and_then(|id| source.symbol(id));
        }
        Ok(None)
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

/// Whether a use of this shape can mean `def` at all.
fn fits(def: &Def, site: &Site) -> bool {
    match site.how {
        How::Call { .. } => def.callable() && def.kind != SymbolKind::Macro,
        How::Macro => def.kind == SymbolKind::Macro,
        How::New => matches!(def.kind, SymbolKind::Class | SymbolKind::Struct),
        How::Render => def.callable(),
        How::Value => def.function() && def.kind != SymbolKind::Macro,
    }
}

fn in_scope(defs: &[Rc<Def>], scope: Option<i64>) -> Vec<Rc<Def>> {
    let inside = defs.iter().filter(|def| def.parent == scope);
    inside.cloned().collect()
}

/// Whether a method can call another of its type with no `self.` before it.
fn implicit_this(grammar: Grammar) -> bool {
    !matches!(
        grammar,
        Grammar::Rust
            | Grammar::TypeScript
            | Grammar::JavaScript
            | Grammar::Python
            | Grammar::Go
            | Grammar::C
            | Grammar::Zig
            | Grammar::Shell
    )
}

/// The folder a file's package lives in: what stands before `src`, else its
/// top two folders.
pub(super) fn package_of(path: &str) -> &str {
    if let Some(at) = path.find("/src/").or_else(|| path.find("/tests/")) {
        return &path[..at];
    }
    let mut slashes = path.match_indices('/').map(|(at, _)| at);
    slashes.nth(1).map_or(dir_of(path), |at| &path[..at])
}

/// The last segment of a type path, generics aside.
pub(super) fn last_name(text: &str) -> &str {
    let text = text.trim();
    let head = text.split(['<', '(', '[', '{']).next().unwrap_or(text);
    let head = head.trim_end();
    head.rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .next()
        .unwrap_or(head)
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
