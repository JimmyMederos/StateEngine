//! The call edges around a set of functions: who calls them, found from the
//! index's name postings, and what they call, found from their own bodies.
//! Both directions judge each use with the same resolver, so an edge seen
//! from one end is the edge seen from the other.
use super::{
    defs::{Def, Owner, script},
    names::Alias,
    patterns::{MAX_PATTERN, opener, taken_out},
    resolve::{Code, Hint},
    site::{Form, How, Site, listed, may_use, names_other, qualifiers, uses_in, uses_of},
    source::{Source, runs},
    text::{byte_before, pieces, trim_back},
};
use crate::index::{
    Result,
    extract::{
        Grammar, SymbolKind, find_words, flags, is_prose_or_data, same_family,
        tokens::MAX_TOKEN_BYTES,
    },
};
use se_types::code::{ReferenceKind, TraceLink as Link};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// A name with more equally likely declarations than this says nothing.
pub(super) const MAX_CHOICES: usize = 6;
/// Renames of renames followed.
const MAX_RENAMES: usize = 8;
/// The longest piece the index keeps of a word.
const LONGEST: usize = 2 * MAX_TOKEN_BYTES;
/// Files a name may be in before `Type::name` is looked for instead.
const MAX_PLAIN: usize = 100;
/// Files counted when the cheaper end of a search is chosen.
const MAX_WEIGHED: usize = 1_000;

/// A function, type or constant, or the code at a file's top level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Node {
    Symbol(i64),
    File(i64),
}

/// One caller and callee, however many times the one names the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Edge {
    pub from: Node,
    pub to: Node,
    /// The first place, preferring a call to a mention.
    pub file: i64,
    pub line: u32,
    pub link: Link,
    pub certain: bool,
    /// Declarations the name could mean there.
    pub choices: usize,
    /// Further places in the same caller.
    pub more: usize,
}

/// Uses left out of an answer, each a reason it is not the whole truth.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unclear {
    /// Uses of the name whose receiver's type is unknown, while standard
    /// types or more than [`MAX_CHOICES`] here have such a method.
    pub uses: usize,
    /// Names called that no declaration in the index answers to.
    pub outside: usize,
    /// Places that say the names first asked about and are tied to nothing.
    pub untied: Option<usize>,
}

#[derive(Default)]
pub(super) struct Edges {
    by_pair: BTreeMap<(Node, Node), Edge>,
}

impl Edges {
    fn add(&mut self, edge: Edge) {
        let known = self.by_pair.entry((edge.from, edge.to)).or_insert(Edge {
            more: usize::MAX,
            ..edge
        });
        let more = known.more.wrapping_add(1);
        let better = (!edge.certain, edge.link) < (!known.certain, known.link);
        if better {
            *known = edge;
        }
        known.more = more;
    }

    pub fn into_vec(self) -> Vec<Edge> {
        self.by_pair.into_values().collect()
    }
}

/// One place that uses a target, or may.
pub(super) struct Use {
    pub from: Node,
    pub file: i64,
    pub at: usize,
    pub line: u32,
    pub link: Link,
    pub kind: ReferenceKind,
    /// The targets it can mean, and whether it is settled that it does.
    pub hits: Vec<(i64, bool)>,
    /// Declarations the name could mean there.
    pub choices: usize,
    /// Too many of them, or nothing but the name: too weak to follow.
    pub weak: bool,
}

/// The places found so far, and how they are looked for.
#[derive(Default)]
pub(super) struct Sites {
    pub found: Vec<Use>,
    /// Those too that import a target or name it without calling.
    pub all: bool,
    /// Time ran out to judge what is left: each is a possibility.
    pub late: bool,
    /// The likeliest files were all judged before time ran out.
    pub near_judged: bool,
    /// Places that say a name with nothing to tie them to a target, nor to
    /// prove that they mean something else.
    pub untied: Vec<Use>,
    /// The names already looked for in a file, kept when `all` are wanted.
    pub judged: HashSet<(String, i64)>,
}

/// What callers of one name are looked for as.
#[derive(Clone, Default)]
pub(super) struct Sought {
    pub targets: HashSet<i64>,
    /// Declarations the targets override: a call to one may run a target.
    above: HashMap<i64, Vec<i64>>,
    free: bool,
    members: bool,
    /// One is a trait's or an interface's own: calls to what stands in for it
    /// may be meant for it.
    asked: bool,
    /// Files that may hold a use, each looked through once.
    files: BTreeSet<i64>,
}

impl Sought {
    /// Look for everything `other` stands for under this name too.
    fn stands_for(&mut self, other: &Self) {
        self.targets.extend(&other.targets);
        for (up, below) in &other.above {
            self.above.entry(*up).or_default().extend(below);
        }
        self.free |= other.free;
        self.members |= other.members;
        self.asked |= other.asked;
    }
}

impl Code<'_> {
    /// The node calls to `def` are recorded at: a constructor's is its class.
    pub fn node_of(&mut self, def: &Def) -> Node {
        match def.parent {
            Some(parent) if constructor(def) => Node::Symbol(parent),
            _ => Node::Symbol(def.id),
        }
    }

    /// Every use of the functions in `targets`, as edges into them.
    pub fn callers_of(&mut self, targets: &[Node], unclear: &mut Unclear) -> Result<Vec<Edge>> {
        let mut edges = Edges::default();
        let mut sites = Sites::default();
        self.look(targets, &mut sites)?;
        unclear.untied.get_or_insert(sites.untied.len());
        for used in sites.found {
            if used.weak {
                unclear.uses += 1;
                continue;
            }
            for &(target, certain) in &used.hits {
                edges.add(Edge {
                    from: used.from,
                    to: Node::Symbol(target),
                    file: used.file,
                    line: used.line,
                    link: used.link,
                    certain,
                    choices: used.choices,
                    more: 0,
                });
            }
        }
        Ok(edges.into_vec())
    }

    /// Look through every file that may use the functions in `targets`,
    /// except for what `sites` has judged already.
    pub(super) fn look(&mut self, targets: &[Node], sites: &mut Sites) -> Result<()> {
        let mut sought: BTreeMap<String, Sought> = BTreeMap::new();
        let mut aliases = Vec::new();
        for target in targets {
            let id = match *target {
                Node::Symbol(id) => id,
                Node::File(file) => {
                    let path = self.defs.path(file)?;
                    self.note_followed(&path);
                    continue;
                }
            };
            if self.sources.expired() {
                break;
            }
            let def = self.defs.get(id)?;
            self.note_followed(&def.path);
            let above = self.overridden(&def)?;
            let holders = self.holders(&def)?;
            let name = self.spelled(&def)?;
            let entry = sought.entry(name.clone()).or_default();
            entry.targets.insert(id);
            entry.free |= def.owner.is_none();
            let asks = |owner: &Owner| owner.kind == SymbolKind::Interface;
            entry.asked |= def.owner.as_ref().is_some_and(asks);
            entry.members |= def.member() || self.in_object(&def)?;
            entry.files.extend(holders.iter());
            let elsewhere = self.for_other_systems(&def)?;
            for up in above.iter().chain(&elsewhere) {
                entry.above.entry(*up).or_default().push(id);
            }
            let named = self.default_names(&def)?;
            aliases.extend(named.into_iter().map(|alias| (name.clone(), alias)));
        }
        let mut waiting: Vec<(String, i64)> = Vec::new();
        for (name, sought) in &sought {
            waiting.extend(sought.files.iter().map(|file| (name.clone(), *file)));
        }
        let all = sites.all;
        for _ in 0..=MAX_RENAMES {
            waiting.extend(self.also_called(&mut sought, std::mem::take(&mut aliases))?);
            // The likelier files first: time may run out on the rest.
            let mut likely: BTreeMap<u8, Vec<(String, i64)>> = BTreeMap::new();
            for (name, file) in std::mem::take(&mut waiting) {
                let distance = self.distance(file)?;
                likely.entry(distance).or_default().push((name, file));
            }
            let budget = self.sources.budget();
            let used = |grammar: Grammar, text: &str, name: &str| {
                sought.get(name).is_some_and(|sought| {
                    may_use(grammar, text, name, budget, |site| {
                        could_mean(grammar, text, site, sought) && (all || site.how != How::Named)
                            || !shaped(grammar)
                    })
                })
            };
            for (distance, waiting) in likely {
                let mut files: BTreeMap<i64, Vec<String>> = BTreeMap::new();
                for (name, file) in &waiting {
                    files.entry(*file).or_default().push(name.clone());
                }
                let unused = self.sources.load_for(files.into_iter(), &used)?;
                for (name, file) in waiting {
                    if self.sources.expired() {
                        break;
                    }
                    let worth = match unused.get(&file) {
                        Some(unused) => !unused.contains(&name),
                        None => self.sources.holds(file, &name, &used),
                    };
                    if let Some(sought) = sought.get(&name).filter(|_| worth)
                        && let Some(source) = self.sources.get(file)?
                    {
                        self.uses(&source, &name, sought, sites)?;
                    }
                    aliases.extend(self.renamed(file, &name));
                }
                if distance == 0 && !sites.late {
                    sites.near_judged = !self.sources.expired();
                }
            }
            if aliases.is_empty() {
                break;
            }
        }
        if sites.all {
            for file in std::mem::take(&mut self.unparsed).into_values() {
                if let Some(source) = self.sources.get(file)? {
                    for (name, sought) in &sought {
                        self.unjudged(&source, name, sought, sites);
                    }
                }
            }
        }
        Ok(())
    }

    /// The other names the imports of `file` give `name`.
    fn renamed(&self, file: i64, name: &str) -> impl Iterator<Item = (String, Alias)> + use<> {
        let name = name.to_owned();
        let renamed = self.sources.renamed(file, &name).into_iter();
        renamed.map(move |(other, passed_on)| {
            let alias = Alias {
                name: other,
                file,
                passed_on,
            };
            (name.clone(), alias)
        })
    }

    /// Look for each name's targets under its alias too; the files that adds.
    fn also_called(
        &mut self,
        sought: &mut BTreeMap<String, Sought>,
        aliases: Vec<(String, Alias)>,
    ) -> Result<Vec<(String, i64)>> {
        let mut out = Vec::new();
        for (name, alias) in aliases {
            let Some(meant) = sought.get(&name).cloned() else {
                continue;
            };
            let mut files = vec![alias.file];
            if alias.passed_on && !self.sources.expired() {
                let path = self.defs.path(alias.file)?;
                files.extend(self.holding(&[token_of(&alias.name)], &path)?);
            }
            let entry = sought.entry(alias.name.clone()).or_default();
            entry.stands_for(&meant);
            files.retain(|file| entry.files.insert(*file));
            out.extend(files.into_iter().map(|file| (alias.name.clone(), file)));
        }
        Ok(out)
    }

    /// Files that must still be read to work out the edges of `nodes`.
    pub fn unread_for(&mut self, callers: bool, nodes: &[Node]) -> Result<usize> {
        let mut files: HashSet<i64> = HashSet::new();
        for node in nodes {
            match *node {
                Node::File(file) if !callers => {
                    files.insert(file);
                }
                Node::File(_) => {}
                Node::Symbol(id) => {
                    let def = self.defs.get(id)?;
                    match callers {
                        true => files.extend(self.holders(&def)?.iter()),
                        false => {
                            files.insert(def.file);
                        }
                    }
                }
            }
            // Past this many the other end is the better one anyway.
            if files.len() >= MAX_WEIGHED || self.sources.expired() {
                break;
            }
        }
        Ok(files
            .iter()
            .filter(|file| !self.sources.is_known(**file))
            .count())
    }

    fn uses(
        &mut self,
        source: &Rc<Source>,
        name: &str,
        sought: &Sought,
        sites: &mut Sites,
    ) -> Result<()> {
        let judged = (name.to_owned(), source.id);
        if sites.judged.contains(&judged) {
            return Ok(());
        }
        if sites.late {
            self.unjudged(source, name, sought, sites);
            return Ok(());
        }
        let before = (sites.found.len(), sites.untied.len());
        let text = source.masked();
        let said = find_words(text, name, true).into_iter();
        let mut said: BTreeSet<usize> = said.map(|(at, _)| at).collect();
        if sites.all && sought.free {
            self.imported(source, name, sought, (&mut sites.found, &mut said))?;
        } else {
            said.retain(|at| !source.in_import(*at));
        }
        let budget = self.sources.budget();
        for site in uses_of(source, name, budget) {
            let named = site.how == How::Named;
            let mentioned = named && !sites.all;
            if !could_mean(source.grammar, text, &site, sought) || mentioned {
                if mentioned || shaped(source.grammar) {
                    said.remove(&site.at);
                }
                continue;
            }
            let reached = self.resolve(source, &site)?;
            let mut hits = Vec::new();
            for def in &reached.defs {
                if sought.targets.contains(&def.id) {
                    hits.push((def.id, reached.certain));
                }
                let below = sought.above.get(&def.id).into_iter().flatten();
                hits.extend(below.map(|below| (*below, false)));
                if sought.asked {
                    let above = self.overridden(def)?;
                    let above = above.iter().filter(|up| sought.targets.contains(*up));
                    hits.extend(above.map(|up| (*up, false)));
                }
            }
            let choices = reached.defs.len();
            let weak = reached.hint == Hint::Guess || (!reached.certain && choices > MAX_CHOICES);
            let open = sites.all
                && !matches!(reached.hint, Hint::Closed | Hint::Outside)
                && self.still_open(source, &site, sought)?;
            let proven = reached.hint == Hint::Closed || (reached.certain && choices > 0);
            if open || proven || !hits.is_empty() {
                said.remove(&site.at);
            }
            if hits.is_empty() && !open {
                continue;
            }
            // One that is not even called is no more than a possibility.
            let weak = weak || hits.is_empty() || (named && !reached.certain);
            let (from, line) = self.caller_at(source, site.at);
            sites.found.push(Use {
                from,
                file: source.id,
                at: site.at,
                line,
                link: link(site.how),
                kind: kind(site.how),
                hits,
                choices,
                weak,
            });
        }
        for at in said {
            if !self.names_other(source, name, at) {
                let (from, line) = self.caller_at(source, at);
                sites.untied.push(Use {
                    from,
                    file: source.id,
                    at,
                    line,
                    link: Link::Passes,
                    kind: ReferenceKind::ValueUse,
                    hits: Vec::new(),
                    choices: 0,
                    weak: true,
                });
            }
        }
        if sites.all && self.sources.expired() {
            // Nothing told as the clock ran out can be trusted.
            sites.found.truncate(before.0);
            sites.untied.truncate(before.1);
        } else if sites.all {
            sites.judged.insert(judged);
        }
        Ok(())
    }

    /// Whether the `name` at `at` is seen to be no use of a function: it is
    /// declared there, or means a variable.
    fn names_other(&mut self, source: &Rc<Source>, name: &str, at: usize) -> bool {
        let variable = self.is_bound_at(source, at, name)
            || (self.local(source, at, name)).is_some_and(|local| !taken_out(source, local.at));
        variable
            || source.declared_at(name, at)
            || names_other(source.grammar, source.masked(), at, at + name.len())
    }

    /// Whether a use that resolves to nothing can still mean a target: a
    /// method by its type or a value, a function by its module or alone.
    fn still_open(&mut self, source: &Source, site: &Site, sought: &Sought) -> Result<bool> {
        Ok(match site.form {
            Form::Bare => sought.free || source.grammar == Grammar::Rust,
            // A Zig file is itself a type.
            Form::Member { .. } if sought.members || source.grammar == Grammar::Zig => true,
            // `load().then((module) => module.name())`.
            Form::Member { .. } => {
                let imports = self.imports_of(source.id)?;
                let homes = sought.targets.iter().map(|id| self.defs.get(*id));
                let homes = homes.collect::<Result<Vec<_>>>()?;
                imports.is_some_and(|known| homes.iter().any(|def| known.reaches(def.file)))
            }
            Form::Path => {
                let path = qualifiers(source.masked(), site.at);
                let typed = path
                    .last()
                    .is_none_or(|last| last.starts_with(char::is_uppercase) || *last == "Self");
                if typed { sought.members } else { sought.free }
            }
        })
    }

    /// Whether a script declares it in an object: `{ name: () => .. }`.
    fn in_object(&mut self, def: &Def) -> Result<bool> {
        let Some(parent) = def.parent.filter(|_| script(def.grammar)) else {
            return Ok(false);
        };
        Ok(!self.defs.get(parent)?.function())
    }

    pub(super) fn caller_at(&self, source: &Source, at: usize) -> (Node, u32) {
        let line = source.line_of(at);
        let node = source
            .enclosing(at)
            .map_or(Node::File(source.id), |symbol| Node::Symbol(symbol.id));
        (node, line)
    }

    /// Everything the code of `node` itself calls.
    pub fn calls_of(&mut self, node: Node, unclear: &mut Unclear) -> Result<Vec<Edge>> {
        let mut edges = Edges::default();
        let (file, bodies) = match node {
            Node::File(file) => (file, vec![(1, u32::MAX - 1)]),
            Node::Symbol(id) => {
                let def = self.defs.get(id)?;
                (def.file, self.bodies(&def)?)
            }
        };
        let path = self.defs.path(file)?;
        self.note_followed(&path);
        let Some(source) = self.sources.get(file)? else {
            return Ok(Vec::new());
        };
        let budget = self.sources.budget();
        let mut unknown: HashSet<&str> = HashSet::new();
        for (first, last) in bodies {
            let sites = uses_in(&source, source.range(first, last), budget);
            for site in sites.filter(|site| site.how != How::Named) {
                let name = source.masked().get(site.at..site.end).unwrap_or("");
                let line = source.line_of(site.at);
                // A nested function's calls are its own.
                let inside = source.enclosing(site.at).map(|symbol| symbol.id);
                let own = match node {
                    Node::File(_) => inside.is_none(),
                    Node::Symbol(id) => {
                        inside == Some(id)
                            || inside.is_some_and(|inside| {
                                source.symbol(inside).is_some_and(|symbol| {
                                    symbol.parent == Some(id) && symbol.line == first
                                })
                            })
                    }
                };
                if !own {
                    continue;
                }
                let reached = self.resolve(&source, &site)?;
                if reached.defs.is_empty() {
                    if site.how != How::Value {
                        unknown.insert(name);
                    }
                    continue;
                }
                let choices = reached.defs.len();
                if reached.hint == Hint::Guess || (!reached.certain && choices > MAX_CHOICES) {
                    unclear.uses += 1;
                    continue;
                }
                let edge = |to: Node, certain: bool| Edge {
                    from: node,
                    to,
                    file: source.id,
                    line,
                    link: link(site.how),
                    certain,
                    choices,
                    more: 0,
                };
                for def in &reached.defs {
                    let to = self.node_of(def);
                    edges.add(edge(to, reached.certain));
                    for below in self.implementers(def)?.iter() {
                        edges.add(edge(Node::Symbol(*below), false));
                    }
                }
            }
        }
        unclear.outside += unknown.len();
        Ok(edges.into_vec())
    }

    /// The lines whose code runs when `def` is called.
    fn bodies(&mut self, def: &Def) -> Result<Vec<(u32, u32)>> {
        if !def.is_type() {
            return Ok(vec![(def.line, def.end_line)]);
        }
        let members = self.defs.members(def)?;
        Ok(members
            .iter()
            .filter(|member| constructor(member) && member.file == def.file)
            .map(|member| (member.line, member.end_line))
            .collect())
    }

    /// Functions that run when an interface's or trait's `def` is called on
    /// one of its implementers. Few enough to name, or none.
    fn implementers(&mut self, def: &Def) -> Result<Rc<[i64]>> {
        let interface = |owner: &Owner| owner.kind == SymbolKind::Interface;
        if !def.owner.as_ref().is_some_and(interface) {
            return Ok(Rc::from([]));
        }
        if let Some(known) = self.implementers.get(&def.id) {
            return Ok(Rc::clone(known));
        }
        let named = self.defs.named(&def.name)?;
        let mut out = Vec::new();
        for other in named.iter().filter(|other| other.id != def.id) {
            if out.len() >= MAX_CHOICES || self.sources.expired() {
                break;
            }
            if self.overridden(other)?.contains(&def.id) {
                out.push(other.id);
            }
        }
        let out: Rc<[i64]> = out.into();
        self.implementers.insert(def.id, Rc::clone(&out));
        Ok(out)
    }

    /// The declarations of the same name that `def` stands in for: its
    /// trait's, or a base class's.
    fn overridden(&mut self, def: &Def) -> Result<Rc<[i64]>> {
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
    fn for_other_systems(&mut self, def: &Def) -> Result<Vec<i64>> {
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
                let Some(parent) = def.parent else {
                    return Ok(Vec::new());
                };
                let class = self.defs.get(parent)?;
                let above = self.inherited_by(&class, &def.name)?;
                return Ok(above.into_iter().filter(|id| *id != def.id).collect());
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

    /// The name of `def` as its uses spell it. The index keeps a very long
    /// one in lower case only.
    fn spelled(&mut self, def: &Def) -> Result<String> {
        if !def.folded() {
            return Ok(def.name.clone());
        }
        let source = self.sources.get(def.file)?;
        let written = source.and_then(|source| {
            let line = source.line(def.line);
            let at = line.to_ascii_lowercase().find(&def.name)?;
            line.get(at..at + def.name.len()).map(str::to_owned)
        });
        Ok(written.unwrap_or_else(|| def.name.clone()))
    }

    /// Files that hold the name of `def` where a call to it could be.
    fn holders(&mut self, def: &Def) -> Result<Rc<[i64]>> {
        if let Some(known) = self.holders.get(&def.id) {
            return Ok(Rc::clone(known));
        }
        let name = token_of(&def.name);
        // A generic `T::name` can call what a trait declares.
        let of_trait = |owner: &Owner| owner.kind == SymbolKind::Interface;
        let behind_trait = def.associated()
            && (def.owner.as_ref().is_some_and(of_trait) || !self.overridden(def)?.is_empty());
        let tokens = match &def.owner {
            // `Type::name` is a token of its own, so a common `new` does not
            // read every file that makes anything. One that is not common is
            // found where the type goes by another name too.
            Some(owner) if def.associated() && !behind_trait && self.common(&name)? => vec![
                format!(".{}.{name}", owner.name.to_lowercase()),
                format!(".self.{name}"),
            ],
            _ => vec![name],
        };
        let found: Rc<[i64]> = self.holding(&tokens, &def.path)?.into();
        self.holders.insert(def.id, Rc::clone(&found));
        Ok(found)
    }

    fn common(&self, token: &str) -> Result<bool> {
        let id = self.snapshot.token_id(token)?;
        let held = id.map(|id| self.snapshot.read_postings(id)).transpose()?;
        Ok(held.is_some_and(|files| files.len() > MAX_PLAIN))
    }

    /// Code files of the language family of `path` that hold any of `tokens`.
    /// One the index keeps no declarations or imports of is noted instead:
    /// what it calls cannot be told.
    pub(super) fn holding(&mut self, tokens: &[String], path: &str) -> Result<Vec<i64>> {
        let mut out = Vec::new();
        for token in tokens {
            let Some(id) = self.snapshot.token_id(token)? else {
                continue;
            };
            for (file, _) in self.snapshot.read_postings(id)? {
                if self.sources.expired() {
                    return Ok(out);
                }
                let held = self.defs.path(file)?;
                if !same_family(&held, path) || is_prose_or_data(&held) {
                    continue;
                }
                if self.defs.flags(file)? & (flags::MINIFIED | flags::EXTRACT_FAILED) != 0 {
                    self.unparsed.insert(held, file);
                    continue;
                }
                out.push(file);
            }
        }
        Ok(out)
    }
}

/// The word the index lists files under for `name`. It keeps one longer than
/// [`LONGEST`] in pieces.
pub(super) fn token_of(name: &str) -> String {
    let mut word = name.to_lowercase();
    word.truncate(word.ceil_char_boundary(LONGEST));
    word
}

/// Whether two functions declare as many parameters, as far as is known.
fn same_count(one: &Def, other: &Def) -> bool {
    let count = |def: &Def| def.parameters().map(|list| pieces(list).len());
    match (count(one), count(other)) {
        (Some(one), Some(other)) => one == other,
        _ => true,
    }
}

pub(super) fn link(how: How) -> Link {
    match how {
        How::Call { .. } | How::New | How::Macro => Link::Calls,
        How::Render => Link::Renders,
        How::Value | How::Named => Link::Passes,
    }
}

pub(super) fn kind(how: How) -> ReferenceKind {
    match how.is_value() {
        true => ReferenceKind::ValueUse,
        false => ReferenceKind::Call,
    }
}

/// Whether the shape of a use can mean one of the targets, before anything
/// is looked up.
pub(super) fn could_mean(grammar: Grammar, text: &str, site: &Site, sought: &Sought) -> bool {
    match (grammar, site.form) {
        // `forward!(self, name(..))` may put any receiver before it.
        (Grammar::Rust, Form::Bare) => {
            let called = matches!(site.how, How::Call { .. });
            sought.free || (called && macro_argument(text, site.at))
        }
        (Grammar::Rust, Form::Member { .. }) => sought.members,
        (Grammar::TypeScript | Grammar::JavaScript | Grammar::Go, Form::Bare) => sought.free,
        _ => true,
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

/// Whether the shape of a use alone proves what it cannot mean: elsewhere a
/// method can be handed over as a value and called by its bare name.
fn shaped(grammar: Grammar) -> bool {
    grammar == Grammar::Rust
}

fn macro_argument(text: &str, at: usize) -> bool {
    let open = opener(text, at, MAX_PATTERN);
    open.is_some_and(|open| byte_before(text, trim_back(text, open)) == b'!')
}

/// A method that runs when its class is instantiated.
pub(super) fn constructor(def: &Def) -> bool {
    let class = def
        .owner
        .as_ref()
        .is_some_and(|owner| owner.kind == SymbolKind::Class);
    class
        && runs(def.kind)
        && match def.grammar {
            Grammar::Python => matches!(def.name.as_str(), "__init__" | "__new__"),
            Grammar::TypeScript | Grammar::JavaScript => def.name == "constructor",
            Grammar::Java | Grammar::CSharp | Grammar::Cpp => def
                .owner
                .as_ref()
                .is_some_and(|owner| owner.name == def.name),
            _ => false,
        }
}
