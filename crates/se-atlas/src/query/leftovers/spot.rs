//! What a line of code that says a lost name means by it, when other
//! declarations share the name: the lost one or another. Judged by what
//! supplies the name where it stands, not by what else its file reaches, so a
//! file that uses both is told apart line by line.
use crate::index::{
    Result,
    custody::{GuardedRead, IndexSourceRoot},
    decode,
    extract::{Grammar, ImportKind, SymbolKind, find_words, lex::mask_for, reexport::ReexportSpec},
    store::ReadSnapshot,
};
use crate::query::{
    SymbolRef,
    blocks::package_of,
    leftovers::{declares, module_of, old::OldImports},
};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap, HashSet},
    time::Instant,
};

/// Other declarations of a lost name whose importers are read.
const MAX_RIVALS: usize = 24;
/// Files that one set of declarations is followed through.
const MAX_SUPPLIERS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Meaning {
    /// The declaration that is gone, or a way to it that now ends nowhere.
    Lost,
    /// The index cannot tell.
    Unclear,
    /// Another declaration, or something outside the index.
    Other,
}

/// Where a name can be had from: the files that declare it, and those that
/// pass it on.
#[derive(Default)]
struct Supply {
    homes: HashSet<i64>,
    files: HashSet<i64>,
    /// The declaring modules, as a path spells them.
    modules: BTreeSet<String>,
    /// The packages that hold them, by the last part of their name.
    packages: BTreeSet<String>,
}

impl Supply {
    /// Add the file at `path` and every file that passes `name` on from it.
    /// False when that was not read to the end.
    fn follow(
        &mut self,
        snapshot: &ReadSnapshot<'_>,
        name: &str,
        (home, path): (Option<i64>, &str),
        deadline: Instant,
    ) -> Result<bool> {
        self.modules.extend(module_of(path).map(str::to_owned));
        let package = package_of(snapshot, path)?;
        let package = package.rsplit('/').next().unwrap_or_default();
        self.packages.insert(package.to_owned());
        let Some(home) = home else { return Ok(true) };
        self.homes.insert(home);
        self.pass_on(snapshot, name, home, path, deadline)
    }

    /// Add `first` and every file that passes `name` on from it.
    fn pass_on(
        &mut self,
        snapshot: &ReadSnapshot<'_>,
        name: &str,
        first: i64,
        path: &str,
        deadline: Instant,
    ) -> Result<bool> {
        let rust = Grammar::detect(path) == Grammar::Rust;
        let mut select = snapshot.connection().prepare_cached(
            "SELECT file, reexport, reexport_names FROM imp WHERE target_file=?1 AND kind=?2",
        )?;
        let mut next = vec![first];
        while let Some(from) = next.pop() {
            if !self.files.insert(from) {
                continue;
            }
            if self.files.len() > MAX_SUPPLIERS || Instant::now() >= deadline {
                return Ok(false);
            }
            let mut rows = select.query(rusqlite::params![from, ImportKind::Import as i64])?;
            while let Some(row) = rows.next()? {
                let names: Option<String> = row.get(2)?;
                let exported: bool = row.get(1)?;
                let spec = ReexportSpec::decode(exported, names.as_deref());
                let same = |(source, local): &(String, String)| source == name && local == name;
                // Rust modules below a file see what it takes with `use`.
                let taken = rust && spec.import_aliases.iter().any(same);
                if exported && (spec.wildcard || spec.bindings.iter().any(same)) || taken {
                    next.push(row.get(0)?);
                }
            }
        }
        Ok(true)
    }
}

/// Where the lost name and the others like it can be had from.
pub(super) struct Sources<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    root: &'a IndexSourceRoot,
    old: &'a OldImports,
    name: &'a str,
    lost: Supply,
    others: Supply,
    /// Files that say the name at all.
    holders: HashSet<i64>,
    ends: RefCell<HashMap<i64, bool>>,
}

/// Where one import leads, for the name asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leads {
    Lost,
    Other,
    /// To an indexed file that does not give the name.
    Nowhere,
    Unknown,
}

impl Leads {
    fn meaning(self) -> Meaning {
        match self {
            Self::Lost | Self::Nowhere => Meaning::Lost,
            Self::Other => Meaning::Other,
            Self::Unknown => Meaning::Unclear,
        }
    }
}

/// One import of the file being read, or `require` in it.
struct Way {
    spelling: String,
    spec: ReexportSpec,
    leads: Leads,
    /// It names a module that is not indexed and not of this crate.
    outside: bool,
}

impl Way {
    fn names(&self, name: &str) -> bool {
        let named = |(source, local): &(String, String)| source == name || local == name;
        self.spec.import_aliases.iter().any(named) || self.spec.bindings.iter().any(named)
    }

    /// Whether code spells `path` for this import or for its last parts.
    fn spelled(&self, path: &str, name: &str) -> bool {
        let full = self.spelling.strip_suffix(name);
        let full = full.and_then(|full| full.strip_suffix("::"));
        [Some(self.spelling.as_str()), full]
            .into_iter()
            .flatten()
            .any(|full| {
                full.strip_suffix(path)
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with("::"))
            })
    }
}

impl<'a> Sources<'a> {
    /// `None` when the others are too many to read or were not all read, so
    /// that nothing can be told by them.
    pub(super) fn read(
        (snapshot, root): (&'a ReadSnapshot<'a>, &'a IndexSourceRoot),
        name: &'a str,
        old: &'a OldImports,
        others: &[&SymbolRef],
        holders: HashSet<i64>,
        deadline: Instant,
    ) -> Result<Option<Self>> {
        let (mut lost, mut all) = (Supply::default(), Supply::default());
        let home = (old.home, old.path.as_str());
        if others.len() > MAX_RIVALS || !lost.follow(snapshot, name, home, deadline)? {
            return Ok(None);
        }
        for one in others {
            let file = (Some(one.file.id), one.file.path.as_str());
            if !all.follow(snapshot, name, file, deadline)? {
                return Ok(None);
            }
        }
        // `pub use a::new_name as name` keeps the name for something else.
        let mut kept = snapshot.connection().prepare_cached(
            "SELECT f.id, f.path, i.reexport_names FROM imp i JOIN files f ON f.id = i.file
             WHERE i.reexport<>0 AND instr(i.reexport_names, '=' || ?1) > 0",
        )?;
        let mut rows = kept.query([name])?;
        while let Some(row) = rows.next()? {
            let (names, path): (Option<String>, String) = (row.get(2)?, row.get(1)?);
            let bindings = ReexportSpec::decode(true, names.as_deref()).bindings;
            let mut bindings = bindings.iter();
            if bindings.any(|(source, alias)| alias == name && source != name)
                && !all.pass_on(snapshot, name, row.get(0)?, &path, deadline)?
            {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            snapshot,
            root,
            old,
            name,
            lost,
            others: all,
            holders,
            ends: RefCell::default(),
        }))
    }

    /// Whether a declaration can be meant by its bare name or a path to it.
    pub(super) fn free(kind: SymbolKind) -> bool {
        !kind.is_member()
            && !matches!(
                kind,
                SymbolKind::Method | SymbolKind::Impl | SymbolKind::Test | SymbolKind::Macro
            )
    }

    /// How the file `id` can reach the name, or `None` for a language whose
    /// imports are not read name by name.
    pub(super) fn reach<'s>(
        &'s self,
        id: i64,
        path: &str,
        text: &'s str,
    ) -> Result<Option<Reach<'s>>> {
        let grammar = Grammar::detect(path);
        if !matches!(
            grammar,
            Grammar::Rust | Grammar::TypeScript | Grammar::JavaScript | Grammar::Python
        ) {
            return Ok(None);
        }
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT spelling, target_file, reexport, reexport_names, kind=?3 FROM imp
             WHERE file=?1 AND kind IN (?2, ?3)",
        )?;
        let (import, call) = (ImportKind::Import as i64, ImportKind::Dynamic as i64);
        let mut rows = select.query([id, import, call])?;
        let mut ways = Vec::new();
        while let Some(row) = rows.next()? {
            let spelling: String = row.get(0)?;
            let names: Option<String> = row.get(3)?;
            let target: Option<i64> = row.get(1)?;
            let first = spelling.split("::").next().unwrap_or_default();
            let own = matches!(first, "crate" | "self" | "super") || spelling.starts_with('.');
            let mut way = Way {
                spec: ReexportSpec::decode(row.get(2)?, names.as_deref()),
                leads: Leads::Unknown,
                outside: target.is_none() && !own,
                spelling,
            };
            if row.get(4)? && required(text, &way.spelling, self.name) {
                let name = self.name.to_owned();
                way.spec.import_aliases.push((name.clone(), name));
            }
            way.leads = match target {
                _ if self.old.meant(id, &way.spelling) => Leads::Lost,
                Some(target) => self.leads(target)?,
                None if way.outside && way.names(self.name) => self.by_package(&way.spelling),
                None => Leads::Unknown,
            };
            ways.push(way);
        }
        Ok(Some(Reach {
            sources: self,
            id,
            rust: grammar == Grammar::Rust,
            text,
            ways,
        }))
    }

    /// What a name imported from a package means whose files the index did
    /// not follow: `@scope/theme/tui` is of the package `theme`.
    fn by_package(&self, spelling: &str) -> Leads {
        let mut parts = spelling.split(['/', ':']);
        let first = parts.next().unwrap_or_default();
        if matches!(first, "@" | "~") || first.starts_with('#') {
            // A short name for a folder of the same project.
            return Leads::Unknown;
        }
        let package = match first.starts_with('@') {
            true => parts.next().unwrap_or_default(),
            false => first,
        };
        let holds = |supply: &Supply| {
            let mut packages = supply.packages.iter();
            packages.any(|one| one == package || one.replace('-', "_") == package)
        };
        match (holds(&self.lost), holds(&self.others)) {
            (true, false) => Leads::Lost,
            (true, true) => Leads::Unknown,
            // What is not indexed gives a name of its own.
            (false, _) => Leads::Other,
        }
    }

    fn leads(&self, target: i64) -> Result<Leads> {
        let known = |supply: &Supply| supply.files.contains(&target);
        Ok(match (known(&self.lost), known(&self.others)) {
            (true, false) => Leads::Lost,
            (false, true) => Leads::Other,
            (true, true) => Leads::Unknown,
            (false, false) if self.ends(target)? => Leads::Nowhere,
            (false, false) => Leads::Unknown,
        })
    }

    /// Whether `file` surely gives nothing of the name, and neither does any
    /// file it passes everything on from.
    fn ends(&self, file: i64) -> Result<bool> {
        if let Some(known) = self.ends.borrow().get(&file) {
            return Ok(*known);
        }
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT target_file, reexport_names FROM imp WHERE file=?1 AND reexport<>0 AND kind=?2",
        )?;
        let (mut seen, mut next) = (HashSet::new(), vec![file]);
        let mut ends = true;
        while let Some(from) = next.pop().filter(|_| ends) {
            if !seen.insert(from) {
                continue;
            }
            ends = seen.len() <= MAX_RIVALS && !self.gives(from)?;
            let mut rows = select.query(rusqlite::params![from, ImportKind::Import as i64])?;
            while let Some(row) = rows.next()? {
                let names: Option<String> = row.get(1)?;
                if !ReexportSpec::decode(true, names.as_deref()).wildcard {
                    continue;
                }
                match row.get(0)? {
                    Some(target) => next.push(target),
                    None => ends = false,
                }
            }
        }
        self.ends.borrow_mut().insert(file, ends);
        Ok(ends)
    }

    /// Whether the code of `file` declares the name, imports or exports it.
    /// One that only calls it, or tells of it in a comment, gives it to no
    /// one. True as well when that cannot be read.
    fn gives(&self, file: i64) -> Result<bool> {
        if !self.holders.contains(&file) {
            return Ok(false);
        }
        let connection = self.snapshot.connection();
        let mut select =
            connection.prepare_cached("SELECT reexport, reexport_names FROM imp WHERE file=?1")?;
        let mut rows = select.query([file])?;
        while let Some(row) = rows.next()? {
            let names: Option<String> = row.get(1)?;
            let spec = ReexportSpec::decode(row.get(0)?, names.as_deref());
            let mut named = spec.import_aliases.iter().chain(&spec.bindings);
            if named.any(|(_, local)| local == self.name) {
                return Ok(true);
            }
        }
        let mut select = connection.prepare_cached("SELECT path FROM files WHERE id=?1")?;
        let path: String = select.query_row([file], |row| row.get(0))?;
        let bytes = match self.root.read_guarded_file(&path) {
            Ok(GuardedRead::Source(source)) if !source.prefix_only => source.bytes,
            Ok(GuardedRead::Absent) => return Ok(false),
            Ok(_) | Err(_) => return Ok(true),
        };
        let Some(text) = decode::text(&bytes) else {
            return Ok(true);
        };
        let grammar = Grammar::detect_in(&path, &text);
        let bare = mask_for(grammar, &text);
        Ok(bare.lines().any(|line| {
            let spots = find_words(line, self.name, true);
            spots.into_iter().any(|(start, end)| {
                let before = line.get(..start).unwrap_or_default().trim_end();
                let after = line.get(end..).unwrap_or_default().trim_start();
                // `use` lists are known by their imports; `export { name }`
                // may stand on lines of its own.
                let listed = after.is_empty() || after.starts_with([',', '}']);
                declares(before, after) || grammar != Grammar::Rust && listed
            })
        }))
    }
}

/// How one file can reach the name.
pub(super) struct Reach<'s> {
    sources: &'s Sources<'s>,
    id: i64,
    rust: bool,
    text: &'s str,
    ways: Vec<Way>,
}

impl Reach<'_> {
    /// What the name means between `before` and `after` on a line of code.
    pub(super) fn meaning(&self, before: &str, after: &str) -> Meaning {
        let before = before.trim_end();
        if !self.rust {
            return match before.strip_suffix('.') {
                Some(object) => self.property(object.trim_end_matches('?')),
                None => self.bare(after),
            };
        }
        match before.strip_suffix("::") {
            Some(path) => self.by_path(path, after),
            None if before.ends_with('.') => Meaning::Unclear,
            None => self.bare(after),
        }
    }

    /// `path::name` in Rust.
    fn by_path(&self, before: &str, after: &str) -> Meaning {
        let part = |c: char| c.is_alphanumeric() || c == '_';
        let start = before
            .rfind(|c| !part(c) && c != ':')
            .map_or(0, |at| at + 1);
        let path = before.get(start..).unwrap_or_default();
        let last = path.rsplit("::").next().unwrap_or_default();
        if !last.starts_with(|c: char| c.is_lowercase() || c == '_') {
            // `Type::name` belongs to the type.
            return Meaning::Other;
        }
        // An inline `mod tests` says `super` for its own file.
        if last == "self" || last == "super" && self.declared() != Meaning::Unclear {
            return self.bare(after);
        }
        let ways = self.ways.iter();
        let spelled = ways.filter(|way| way.spelled(path, self.sources.name));
        let mut leads: Vec<Leads> = spelled.map(|way| way.leads).collect();
        if leads.iter().all(|leads| *leads == Leads::Unknown) {
            // `use crate::life;` and then `life::name`.
            let aliased = self.ways.iter().filter(|way| {
                let mut names = way.spec.import_aliases.iter();
                names.any(|(_, local)| local == last)
            });
            leads.extend(aliased.map(|way| match way.outside {
                true => Leads::Other,
                false => way.leads,
            }));
        }
        match agreed(leads) {
            Meaning::Unclear => {
                let held = |supply: &Supply| supply.modules.contains(last);
                match (held(&self.sources.lost), held(&self.sources.others)) {
                    (true, false) => Meaning::Lost,
                    (false, true) => Meaning::Other,
                    _ => Meaning::Unclear,
                }
            }
            known => known,
        }
    }

    /// The name on its own: what an import takes by it, then what the file
    /// declares, then what a Rust glob brings.
    fn bare(&self, after: &str) -> Meaning {
        let named = self.ways.iter().filter(|way| way.names(self.sources.name));
        let taken = agreed(named.map(|way| way.leads));
        if taken != Meaning::Unclear {
            return taken;
        }
        let declared = self.declared();
        if declared != Meaning::Unclear || !self.rust {
            return declared;
        }
        let globs: Vec<Leads> = self
            .ways
            .iter()
            .filter(|way| way.spec.import_wildcard && self.globbed(&way.spelling))
            .map(|way| way.leads)
            .collect();
        let gives = |leads| globs.contains(&leads);
        if gives(Leads::Lost) != gives(Leads::Other) {
            return if gives(Leads::Lost) {
                Meaning::Lost
            } else {
                Meaning::Other
            };
        }
        let ended = !globs.is_empty() && globs.iter().all(|leads| *leads == Leads::Nowhere);
        if ended && after.starts_with(['(', '{', '<']) && !self.local() {
            Meaning::Lost
        } else if gives(Leads::Lost) || gives(Leads::Unknown) {
            Meaning::Unclear
        } else {
            Meaning::Other
        }
    }

    /// `object.name` outside Rust: a module's name, or a property.
    fn property(&self, object: &str) -> Meaning {
        let part = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
        let start = object.rfind(|c| !part(c)).map_or(0, |at| at + 1);
        let object = object.get(start..).unwrap_or_default();
        let modules = self.ways.iter().filter(|way| {
            let mut names = way.spec.import_namespaces.iter();
            names.any(|local| local == object)
        });
        let known = agreed(modules.map(|way| way.leads));
        if known == Meaning::Unclear && self.ways.iter().any(|way| way.names(self.sources.name)) {
            // The file takes the declaration by its bare name.
            return Meaning::Other;
        }
        known
    }

    fn declared(&self) -> Meaning {
        if self.sources.others.homes.contains(&self.id) {
            Meaning::Other
        } else if self.sources.lost.homes.contains(&self.id) {
            Meaning::Lost
        } else {
            Meaning::Unclear
        }
    }

    /// Whether the file takes everything from the module it spells so. The
    /// index keeps a glob and a path through the module as one.
    fn globbed(&self, spelling: &str) -> bool {
        let last = spelling.rsplit("::").next().unwrap_or(spelling);
        let uses = find_words(self.text, last, true);
        uses.into_iter().any(|(_, end)| {
            let rest = self.text.get(end..).unwrap_or_default();
            rest.starts_with("::*") || rest.starts_with("::{*")
        })
    }

    /// Whether the file binds the name to a value of its own.
    fn local(&self) -> bool {
        let spots = find_words(self.text, self.sources.name, true);
        spots.into_iter().any(|(start, end)| {
            let before = self.text.get(..start).unwrap_or_default().trim_end();
            let after = self.text.get(end..).unwrap_or_default().trim_start();
            let word = before.rsplit(|c: char| !c.is_alphanumeric()).next();
            matches!(word, Some("let" | "mut" | "fn"))
                || before.ends_with('|')
                || after.starts_with('|')
                || after.starts_with(':') && !after.starts_with("::")
        })
    }
}

/// Whether `text` takes `name` out of what it requires as `spelling`. The
/// index keeps no names of `const { name } = require("./x")`.
fn required(text: &str, spelling: &str, name: &str) -> bool {
    text.match_indices(spelling).any(|(at, _)| {
        let before = text.get(..at).unwrap_or_default();
        let (left, call) = before.rsplit_once('=').unwrap_or_default();
        let list = left.trim_end().strip_suffix('}');
        let list = list.and_then(|left| left.rsplit('{').next());
        list.is_some_and(|list| !find_words(list, name, true).is_empty())
            && !call.contains(['\n', ';'])
    })
}

/// What imports that agree say; those that do not agree say nothing.
fn agreed(leads: impl IntoIterator<Item = Leads>) -> Meaning {
    let mut known = leads
        .into_iter()
        .map(Leads::meaning)
        .filter(|one| *one != Meaning::Unclear);
    let first = known.next().unwrap_or(Meaning::Unclear);
    if known.all(|one| one == first) {
        first
    } else {
        Meaning::Unclear
    }
}
