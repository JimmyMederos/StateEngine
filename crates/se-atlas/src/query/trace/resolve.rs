//! Which declarations one use of a name reaches.
//!
//! A bare name is looked up as the language would: enclosing scopes, the
//! file, its imports, then globs. A qualified one goes through its module or
//! type, and a member through its receiver's type ([`super::types`]). What
//! those settle is certain. A receiver whose type cannot be read leaves every
//! method of that name as a possibility, and one name with several equal
//! candidates stays several: nothing is picked by guess.
use super::{
    defs::{Def, Defs, only, overloaded},
    fields::Given,
    imports::{Bound, Imports},
    locals::Local,
    modules::Modules,
    patterns::taken_out,
    role::inside_test,
    site::{Form, How, Site, qualifiers},
    source::{Source, Sources, runs},
    types::Receiver,
    uses::Near,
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
    collections::{BTreeMap, HashMap, HashSet},
    rc::Rc,
};

/// Declarations around a use that are looked in.
pub(super) const MAX_AROUND: usize = 16;
/// Steps from a file to the one that really declares a name it passes on.
pub(super) const MAX_PASSES: usize = 8;
/// Nested receiver, return and field types followed for one call.
pub(super) const FUEL: u8 = 6;

/// The declarations a use can mean.
#[derive(Clone, Debug, Default)]
pub(super) struct Reached {
    pub defs: Vec<Rc<Def>>,
    /// The scope, import or receiver settles it, rather than the name alone.
    pub certain: bool,
    pub hint: Hint,
}

/// What is known of a use beside the declarations it can mean.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Hint {
    /// It may mean others too, or any when there are none.
    #[default]
    Open,
    /// It means one of them, or something else seen here, such as a variable.
    Closed,
    /// It seems to come from what the index does not hold, such as a library.
    Outside,
    /// The receiver's type is unknown and standard types have the name too:
    /// too weak to list.
    Guess,
    /// Nothing here but this one has the name, which proves nothing about a
    /// receiver whose type is unknown.
    Sole,
}

impl Reached {
    /// It means something seen to be no function here, such as a variable.
    pub(super) fn elsewhere() -> Self {
        Self {
            hint: Hint::Closed,
            ..Self::default()
        }
    }

    pub(super) fn outside() -> Self {
        Self {
            hint: Hint::Outside,
            ..Self::default()
        }
    }

    /// What a scope or type settled on. Several declarations at one place are
    /// one function written per platform or build; elsewhere they are rivals.
    pub(super) fn settled(mut defs: Vec<Rc<Def>>) -> Self {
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
            hint: match defs.is_empty() {
                true => Hint::Open,
                false => Hint::Closed,
            },
            defs,
        }
    }

    pub(super) fn possible(defs: Vec<Rc<Def>>) -> Self {
        Self {
            defs,
            ..Self::default()
        }
    }

    /// Keep the declarations a call passing `count` arguments can mean.
    fn choose(&mut self, count: usize, through_path: bool, overloads: bool) {
        let many = self.defs.len() > 1;
        if !many && !overloads {
            return;
        }
        let mut fitting = only(&self.defs, |def| overloads && def.takes_exactly(count));
        if fitting.is_empty() {
            fitting = only(&self.defs, |def| def.accepts(count, through_path));
        }
        if fitting.is_empty() {
            // An overload the index does not hold, or a count misread.
            self.certain &= !overloads;
        } else if fitting.len() < self.defs.len() {
            self.certain |= fitting.len() == 1 && through_path;
            self.defs = fitting;
        }
    }
}

/// A file, a name wanted of it, and whether what it keeps private counts.
pub(super) type Asked = (i64, String, bool);

/// Everything one trace has read, and the lookups it repeats.
pub(super) struct Code<'a> {
    pub sources: Sources<'a>,
    pub defs: Defs<'a>,
    pub(super) snapshot: &'a ReadSnapshot<'a>,
    pub(super) modules: Modules,
    imports: HashMap<i64, Option<Rc<Imports>>>,
    pub(super) passed_on: HashMap<Asked, Rc<[Rc<Def>]>>,
    pub(super) traits: HashMap<String, Rc<HashSet<String>>>,
    pub(super) used: HashMap<i64, Rc<HashSet<String>>>,
    /// Methods by the type they were asked of, its file and their name.
    pub(super) methods: HashMap<(String, i64, String), Reached>,
    /// The same when only the name and the count of arguments is known.
    pub(super) by_name: HashMap<(i64, String, Option<usize>), Reached>,
    /// Bindings of a name in one function, or in a whole script.
    pub(super) locals: HashMap<(i64, Option<i64>, String), Rc<[Local]>>,
    pub(super) holders: HashMap<i64, Rc<[i64]>>,
    /// What tells which files likely use what is asked about.
    pub(super) near: Near,
    /// What each expression asked about gives, with the depth it was allowed
    /// and whether a guess stands behind it.
    pub(super) values: HashMap<(i64, usize), (Value, u8, bool)>,
    /// What says the type of each field asked about, by its owner.
    pub(super) fields: HashMap<(i64, String), Option<Given>>,
    /// Whether a type used since the last question was only guessed.
    pub(super) doubt: bool,
    /// What each interface method runs, and what each method stands in for.
    pub(super) implementers: HashMap<i64, Rc<[i64]>>,
    pub(super) overridden: HashMap<i64, Rc<[i64]>>,
    /// Where a name was judged and cannot mean what is asked about.
    pub(super) meant: HashSet<(i64, usize)>,
    /// Files that hold a name followed, but no outline: minified, or past
    /// what is parsed.
    pub unparsed: BTreeMap<Rc<str>, i64>,
    /// Names passed on through more files than are followed.
    pub cut: bool,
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
            imports: HashMap::new(),
            passed_on: HashMap::new(),
            traits: HashMap::new(),
            used: HashMap::new(),
            methods: HashMap::new(),
            by_name: HashMap::new(),
            locals: HashMap::new(),
            holders: HashMap::new(),
            near: Near::default(),
            values: HashMap::new(),
            fields: HashMap::new(),
            doubt: false,
            implementers: HashMap::new(),
            overridden: HashMap::new(),
            meant: HashSet::new(),
            unparsed: BTreeMap::new(),
            cut: false,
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
        self.doubt = false;
        let mut reached = self.resolve_within(source, site, FUEL)?;
        // Nor is a call settled that a guess about another one led to.
        reached.certain &= !self.doubt && source.clear(site.at);
        if self.doubt && matches!(reached.hint, Hint::Closed | Hint::Outside) {
            reached.hint = Hint::Open;
        }
        Ok(reached)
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
                    None => Reached::default(),
                },
                Receiver::Module(file) => Reached::settled(self.passed_on(file, name)?.to_vec()),
                Receiver::Foreign(owner) => self.method_of_foreign(&owner, name)?,
                Receiver::Outside => Reached::outside(),
                Receiver::Unknown => self.by_name_alone(source, site, name)?,
            },
        };
        let headers = matches!(source.grammar, Grammar::C | Grammar::Cpp)
            || (reached.defs.len() > 1 && super::defs::script(source.grammar));
        if headers {
            self.defined(&mut reached)?;
        }
        reached.defs.retain(|def| fits(def, site));
        if let How::Call {
            arguments: Some(count),
        } = site.how
        {
            reached.choose(count, site.form == Form::Path, overloaded(source.grammar));
        }
        // Of several overloads left, their arguments' types pick one.
        reached.certain &= match reached.defs.len() {
            0 => false,
            1 => true,
            _ => !overloaded(source.grammar),
        };
        Ok(reached)
    }

    /// `name` of `namespace owner { .. }`, which may share its name with a
    /// class.
    fn in_namespace(&mut self, owner: &str, file: i64, name: &str) -> Result<Reached> {
        let Some(home) = self.namespace(file, owner)? else {
            return Ok(Reached::default());
        };
        let named = self.defs.named(name)?;
        Ok(Reached::settled(only(&named, |def| {
            def.file == home && def.scope.as_deref() == Some(owner)
        })))
    }

    pub fn imports_of(&mut self, file: i64) -> Result<Option<Rc<Imports>>> {
        if let Some(known) = self.imports.get(&file) {
            return Ok(known.clone());
        }
        let table = match self.sources.get(file)? {
            Some(source) => Some(Rc::new(Imports::read(self.snapshot, &source)?)),
            None => None,
        };
        self.imports.insert(file, table.clone());
        Ok(table)
    }

    fn bare(&mut self, source: &Rc<Source>, site: &Site, name: &str) -> Result<Reached> {
        let named = self.defs.named(name)?;
        if site.how == How::Macro {
            let macros = only(&named, |def| def.kind == SymbolKind::Macro);
            return Ok(self.nearest(&source.path, macros));
        }
        if site.how.is_value() && self.is_bound_at(source, site.at, name) {
            return Ok(match taken_out(source, site.at) {
                true => Reached::default(),
                false => Reached::elsewhere(),
            });
        }
        let line = source.line_of(site.at);
        let here = only(&named, |def| {
            def.file == source.id && def.owner.is_none() && !inside_test(source, def, line)
        });
        let local = self.local(source, site.at, name);
        let (found, until) = nested(source, site.at, &here);
        // Whichever of the two reaches less far is the nearer one.
        if !found.is_empty() && local.is_none_or(|local| local.until >= until) {
            return Ok(Reached::settled(found));
        }
        // A Python class body names its own methods alone.
        let class = source
            .enclosing(site.at)
            .filter(|_| source.grammar == Grammar::Python);
        if let Some(class) = class.filter(|class| class.kind == SymbolKind::Class) {
            let own = only(&named, |def| def.parent == Some(class.id));
            if !own.is_empty() {
                return Ok(Reached::settled(own));
            }
        }
        // A Java variable is never what a call names.
        let apart = source.grammar == Grammar::Java && !site.how.is_value();
        if let Some(local) = local.filter(|_| !apart) {
            return Ok(match taken_out(source, local.at) {
                true => Reached::default(),
                false => Reached::elsewhere(),
            });
        }
        if implicit_this(source.grammar)
            && site.how != How::New
            && let Some(owner) = self.owner_at(source, site.at)?
        {
            let own = self.method_on(&owner.name, source.id, name)?;
            if !own.defs.is_empty() {
                return Ok(own);
            }
        }
        let script = super::defs::script(source.grammar);
        for scope in scopes(source, site.at).into_iter().map(Some).chain([None]) {
            let found = only(&here, |def| def.parent == scope);
            if !found.is_empty() && !script {
                return Ok(Reached::settled(found));
            }
        }
        let bound = self.bound(source.id, name)?;
        if !bound.is_empty() && bound.iter().all(|bound| *bound == Bound::Outside) {
            return Ok(Reached::outside());
        }
        if !bound.is_empty() {
            return Ok(Reached::settled(self.follow(&bound)?));
        }
        // An inline module sees its file through `use super::*`.
        if !here.is_empty() && !script {
            return Ok(Reached::settled(here));
        }
        let found = self.all_globbed(source.id, name)?;
        if !found.is_empty() {
            return Ok(Reached::settled(found));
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
            return Reached::default();
        }
        let free = only(named, |def| {
            def.owner.is_none() && same_family(&def.path, &source.path)
        });
        let beside = only(&free, |def| dir_of(&def.path) == dir_of(&source.path));
        if !beside.is_empty() {
            return Reached::settled(beside);
        }
        if source.grammar == Grammar::Go {
            return Reached::outside();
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
        let near = only(&defs, |def| package_of(&def.path) == package);
        if near.is_empty() || defs.len() == 1 {
            return Reached::settled(defs);
        }
        Reached {
            hint: Hint::Open,
            ..Reached::settled(near)
        }
    }

    fn qualified(&mut self, source: &Rc<Source>, site: &Site, name: &str) -> Result<Reached> {
        let text = source.masked();
        let path = qualifiers(text, site.at);
        let Some(&last) = path.last() else {
            return Ok(Reached::default());
        };
        if last == "Self" {
            let owner = self.owner_at(source, site.at)?;
            return match owner {
                Some(owner) => self.method_on(&owner.name, source.id, name),
                None => Ok(Reached::default()),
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
            return Ok(Reached::outside());
        }
        let named = self.defs.named(name)?;
        let inline = only(&named, |def| {
            def.file == source.id && def.scope.as_deref() == Some(last)
        });
        if !inline.is_empty() {
            return Ok(Reached::settled(inline));
        }
        if matches!(last, "self" | "super" | "crate") {
            return Ok(Reached::settled(only(&named, |def| {
                def.owner.is_none()
                    && match last {
                        "crate" => package_of(&def.path) == package_of(&source.path),
                        _ => def.file == source.id,
                    }
            })));
        }
        let matching = only(&named, |def| {
            let scope: Vec<String> = def.scope.clone().into_iter().collect();
            def.owner.is_none()
                && same_family(&def.path, &source.path)
                && qualifiers_match(&path, &def.path, &scope).is_some()
        });
        let named = source.grammar == Grammar::Rust && !self.unnamed_crate();
        let own = matches!(path[0], "std" | "core" | "alloc");
        let library = own || (named && self.foreign(source.id, &path)?);
        Ok(match library && matching.is_empty() {
            true if own => Reached::elsewhere(),
            true => Reached::outside(),
            false => self.nearest(&source.path, matching),
        })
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
            return Ok(Reached::default());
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
            if self.foreign(source.id, modules)? && !self.unnamed_crate() {
                return Ok(Reached::outside());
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
        let found = self.method_on(last, source.id, name)?;
        // A type nothing here declares or brings in is a library's.
        if found.defs.is_empty() && self.types_named(last, source.id)?.is_empty() {
            return self.method_of_foreign(last, name);
        }
        Ok(found)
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

    /// The type whose method or body holds byte `at`.
    pub(super) fn owner_at(&mut self, source: &Source, at: usize) -> Result<Option<Rc<Def>>> {
        let mut symbol = source.enclosing(at);
        let mut hops = 0;
        while let Some(current) = symbol {
            let def = self.defs.get(current.id)?;
            if def.kind == SymbolKind::Class {
                return Ok(Some(def));
            }
            if let Some(owner) = &def.owner {
                let owner = owner.clone();
                // A C++ method defined outside its class stands in no type,
                // though perhaps in a namespace.
                let parent = match def.parent {
                    Some(parent) => Some(self.defs.get(parent)?),
                    None => None,
                };
                return Ok(Some(
                    match parent.filter(|parent| parent.name == owner.name) {
                        Some(parent) => parent,
                        None => Rc::new(Def {
                            name: owner.name,
                            kind: owner.kind,
                            sig: owner.sig,
                            ..(*def).clone()
                        }),
                    },
                ));
            }
            hops += 1;
            symbol = current
                .parent
                .filter(|_| hops < MAX_AROUND)
                .and_then(|id| source.symbol(id));
        }
        Ok(None)
    }
}

/// Whether a use of this shape can mean `def` at all.
fn fits(def: &Def, site: &Site) -> bool {
    match site.how {
        How::Call { .. } => def.callable() && def.kind != SymbolKind::Macro,
        How::Macro => def.kind == SymbolKind::Macro,
        How::New => {
            let old = super::defs::script(def.grammar) && def.function();
            old || matches!(def.kind, SymbolKind::Class | SymbolKind::Struct)
        }
        How::Render => def.callable(),
        How::Value | How::Named => def.function() && def.kind != SymbolKind::Macro,
    }
}

/// The declarations around byte `at`, innermost first.
fn scopes(source: &Source, at: usize) -> Vec<i64> {
    let mut out = Vec::new();
    let mut scope = source.enclosing(at);
    while let Some(symbol) = scope {
        out.push(symbol.id);
        let parent = symbol.parent.filter(|_| out.len() < MAX_AROUND);
        scope = parent.and_then(|id| source.symbol(id));
    }
    out
}

/// The nearest of a file's own declarations that the code at `at` sees, and
/// where it stops seeing them: those in a function around it or, in a script,
/// in any block around it.
pub(super) fn nested(source: &Source, at: usize, here: &[Rc<Def>]) -> (Vec<Rc<Def>>, usize) {
    if here.is_empty() {
        return (Vec::new(), 0);
    }
    if super::defs::script(source.grammar) {
        return in_block(source, at, here);
    }
    for scope in scopes(source, at) {
        let function = source.symbol(scope).is_some_and(|scope| runs(scope.kind));
        let found = match function {
            true => only(here, |def| def.parent == Some(scope)),
            false => Vec::new(),
        };
        if !found.is_empty() {
            return (found, source.end_of(scope));
        }
    }
    (Vec::new(), 0)
}

fn in_block(source: &Source, at: usize, here: &[Rc<Def>]) -> (Vec<Rc<Def>>, usize) {
    let mut nearest = (0, usize::MAX);
    let mut out = Vec::new();
    // A member is only ever reached through what holds it.
    let free = |def: &&Rc<Def>| def.callable() && def.kind != SymbolKind::Method;
    for def in here.iter().filter(free) {
        let line = source.start_of(def.line);
        let (_, end) = source.range(def.line, def.line);
        let named = source.masked().get(line..end);
        let named = named.and_then(|text| find_word(text, &def.name));
        let (open, close) = source.block(line + named.unwrap_or(0));
        if !(open..=close).contains(&at) || close - open > nearest.1 - nearest.0 {
            continue;
        }
        if (open, close) != nearest {
            out.clear();
            nearest = (open, close);
        }
        out.push(Rc::clone(def));
    }
    (out, nearest.1)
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
