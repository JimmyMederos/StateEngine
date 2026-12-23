//! The call edges around a set of functions: who calls them, found from the
//! index's name postings, and what they call, found from their own bodies.
//! Both directions judge each use with the same resolver, so an edge seen
//! from one end is the edge seen from the other.
use super::{
    defs::{Def, Owner},
    names::Alias,
    resolve::Code,
    site::{Form, How, Site, may_use, uses_in, uses_of},
    source::{Source, runs},
};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind, is_prose_or_data, same_family},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// A name with more equally likely declarations than this says nothing.
pub(super) const MAX_CHOICES: usize = 6;
/// Renames of renames followed.
const MAX_RENAMES: usize = 2;
/// Files counted when the cheaper end of a search is chosen.
const MAX_WEIGHED: usize = 1_000;

/// A function, type or constant, or the code at a file's top level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Node {
    Symbol(i64),
    File(i64),
}

/// How the caller's code uses the callee.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Link {
    Calls,
    /// Renders it as a component.
    Renders,
    /// Hands it to something that may call it.
    Passes,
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

/// What callers of one name are looked for as.
#[derive(Clone, Default)]
struct Sought {
    targets: HashSet<i64>,
    /// Declarations the targets override: a call to one may run a target.
    above: HashMap<i64, Vec<i64>>,
    free: bool,
    members: bool,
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
            let entry = sought.entry(def.name.clone()).or_default();
            entry.targets.insert(id);
            entry.free |= def.owner.is_none();
            entry.members |= def.owner.is_some();
            entry.files.extend(holders.iter());
            for up in above {
                entry.above.entry(up).or_default().push(id);
            }
            let named = self.default_names(&def)?;
            aliases.extend(named.into_iter().map(|alias| (def.name.clone(), alias)));
        }
        let mut waiting: Vec<(String, i64)> = Vec::new();
        for (name, sought) in &sought {
            waiting.extend(sought.files.iter().map(|file| (name.clone(), *file)));
        }
        let mut edges = Edges::default();
        for _ in 0..=MAX_RENAMES {
            waiting.extend(self.also_called(&mut sought, std::mem::take(&mut aliases))?);
            let mut files: BTreeMap<i64, Vec<String>> = BTreeMap::new();
            for (name, file) in &waiting {
                files.entry(*file).or_default().push(name.clone());
            }
            let used = |grammar: Grammar, text: &str, name: &str| {
                sought.get(name).is_some_and(|sought| {
                    may_use(grammar, text, name, |site| {
                        could_mean(grammar, site, sought)
                    })
                })
            };
            let unused = self.sources.load_for(files.into_iter(), &used)?;
            for (name, file) in std::mem::take(&mut waiting) {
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
                    self.uses(&source, &name, sought, &mut edges, unclear)?;
                }
                aliases.extend(self.renamed(file, &name));
            }
            if aliases.is_empty() {
                break;
            }
        }
        Ok(edges.into_vec())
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
                files.extend(self.holding(&[alias.name.to_lowercase()], &path)?);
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
        edges: &mut Edges,
        unclear: &mut Unclear,
    ) -> Result<()> {
        for site in uses_of(source, name) {
            if !could_mean(source.grammar, &site, sought) {
                continue;
            }
            let reached = self.resolve(source, &site)?;
            let choices = reached.defs.len();
            let hits = |def: &&Rc<Def>| sought.targets.contains(&def.id);
            if reached.guess || (!reached.certain && choices > MAX_CHOICES) {
                unclear.uses += usize::from(reached.defs.iter().any(|def| hits(&def)));
                continue;
            }
            let (from, line) = self.caller_at(source, &site);
            let edge = |to: i64, certain: bool| Edge {
                from,
                to: Node::Symbol(to),
                file: source.id,
                line,
                link: link(site.how),
                certain,
                choices,
                more: 0,
            };
            for def in &reached.defs {
                if hits(&def) {
                    edges.add(edge(def.id, reached.certain));
                }
                for &below in sought.above.get(&def.id).into_iter().flatten() {
                    edges.add(edge(below, false));
                }
            }
        }
        Ok(())
    }

    fn caller_at(&self, source: &Source, site: &Site) -> (Node, u32) {
        let line = source.line_of(site.at);
        let node = source
            .enclosing(line)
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
        let mut unknown: HashSet<&str> = HashSet::new();
        for (first, last) in bodies {
            for site in uses_in(&source, source.range(first, last)) {
                if self.sources.expired() {
                    return Ok(edges.into_vec());
                }
                let name = source.masked().get(site.at..site.end).unwrap_or("");
                let line = source.line_of(site.at);
                // A nested function's calls are its own.
                let inside = source.enclosing(line).map(|symbol| symbol.id);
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
                if reached.guess || (!reached.certain && choices > MAX_CHOICES) {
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
                    for below in self.implementers(def)? {
                        edges.add(edge(Node::Symbol(below.id), false));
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
    fn implementers(&mut self, def: &Def) -> Result<Vec<Rc<Def>>> {
        let Some(owner) = def.owner.as_ref() else {
            return Ok(Vec::new());
        };
        if owner.kind != SymbolKind::Interface {
            return Ok(Vec::new());
        }
        let named = self.defs.named(&def.name)?;
        let mut out = Vec::new();
        for other in named.iter() {
            if other.id != def.id && self.overridden(other)?.contains(&def.id) {
                out.push(Rc::clone(other));
            }
        }
        out.truncate(MAX_CHOICES);
        Ok(out)
    }

    /// The declarations of the same name that `def` stands in for: its
    /// trait's, or a base class's.
    fn overridden(&mut self, def: &Def) -> Result<Vec<i64>> {
        let Some(owner) = def.owner.as_ref() else {
            return Ok(Vec::new());
        };
        if constructor(def) {
            return Ok(Vec::new());
        }
        let named = self.defs.named(&def.name)?;
        if named.len() < 2 {
            return Ok(Vec::new());
        }
        if def.grammar == Grammar::Rust {
            let Some(above) = owner.implements() else {
                return Ok(Vec::new());
            };
            return Ok(named
                .iter()
                .filter(|other| {
                    other.owner.as_ref().is_some_and(|other| {
                        other.kind == SymbolKind::Interface && other.name == above
                    })
                })
                .map(|other| other.id)
                .collect());
        }
        let Some(parent) = def.parent else {
            return Ok(Vec::new());
        };
        let class = self.defs.get(parent)?;
        let above = self.inherited_by(&class, &def.name)?;
        Ok(above.into_iter().filter(|id| *id != def.id).collect())
    }

    /// Files that hold the name of `def` where a call to it could be.
    fn holders(&mut self, def: &Def) -> Result<Rc<[i64]>> {
        if let Some(known) = self.holders.get(&def.id) {
            return Ok(Rc::clone(known));
        }
        let name = def.name.to_lowercase();
        // A generic `T::name` can call what a trait declares.
        let of_trait = |owner: &Owner| owner.kind == SymbolKind::Interface;
        let behind_trait = def.associated()
            && (def.owner.as_ref().is_some_and(of_trait) || !self.overridden(def)?.is_empty());
        let tokens = match &def.owner {
            // `Type::name` is a token of its own, so a common `new` does not
            // read every file that makes anything.
            Some(owner) if def.associated() && !behind_trait => vec![
                format!(".{}.{name}", owner.name.to_lowercase()),
                format!(".self.{name}"),
            ],
            _ => vec![name],
        };
        let found: Rc<[i64]> = self.holding(&tokens, &def.path)?.into();
        self.holders.insert(def.id, Rc::clone(&found));
        Ok(found)
    }

    /// Code files of the language family of `path` that hold any of `tokens`.
    fn holding(&mut self, tokens: &[String], path: &str) -> Result<Vec<i64>> {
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
                if same_family(&held, path) && !is_prose_or_data(&held) {
                    out.push(file);
                }
            }
        }
        Ok(out)
    }
}

fn link(how: How) -> Link {
    match how {
        How::Call { .. } | How::New | How::Macro => Link::Calls,
        How::Render => Link::Renders,
        How::Value => Link::Passes,
    }
}

/// Whether the shape of a use can mean one of the targets, before anything
/// is looked up.
fn could_mean(grammar: Grammar, site: &Site, sought: &Sought) -> bool {
    match (grammar, site.form) {
        (Grammar::Rust, Form::Bare) => sought.free,
        (Grammar::Rust, Form::Member { .. }) => sought.members,
        (Grammar::Python | Grammar::TypeScript | Grammar::JavaScript | Grammar::Go, Form::Bare) => {
            sought.free
        }
        _ => true,
    }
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
