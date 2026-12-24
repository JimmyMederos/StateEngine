//! The call graph at the level of functions, worked out when asked: who calls
//! a function, what it calls, and how one function reaches another.
//!
//! The index keeps no calls. It keeps which files hold a name, what each file
//! imports, and the lines every declaration spans; the calls are read from
//! the source of just the files those point at. Nothing is stored, so nothing
//! can be out of date, and one deadline bounds it all.
//!
//! Every step is marked by what settled it. A call is certain when scope,
//! import or the receiver's written type names one declaration. When several
//! could be meant, a trait or base class stands between, or nothing says what
//! the receiver is, it is possible.
mod bindings;
mod calls;
mod common;
mod defs;
mod fields;
mod imports;
mod layout;
mod locals;
mod methods;
mod modules;
mod names;
mod patterns;
mod reach;
mod resolve;
mod role;
mod site;
mod source;
mod spans;
mod text;
mod types;
mod uses;
mod walk;
mod written;

pub use calls::{Link, Unclear};
pub use role::Role;
pub use source::Reads;
pub(crate) use uses::{Used, followed, uses};

use super::{
    Answer, SymbolRef, Target, TargetOf,
    target::{FileRef, resolve_in},
};
use crate::index::{
    Result,
    custody::IndexSourceRoot,
    extract::{ImportSupport, SymbolKind, import_support},
    store::Reader,
};
use crate::search::{Budget, hit_text};
use calls::{Edge, Node};
use defs::Def;
use resolve::Code;
use std::{
    collections::{BTreeMap, HashMap},
    rc::Rc,
    time::Duration,
};
use walk::{Graph, Reach, Way};

/// Callers or calls listed to this many hops unless asked otherwise.
pub const DEFAULT_DEPTH: u32 = 2;
pub const MAX_DEPTH: u32 = 8;
/// Different ways from one function to another listed at most.
pub const MAX_WAYS: usize = 3;
/// Past it a trace returns what it has worked out.
pub const DEFAULT_DEADLINE: Duration = Duration::from_millis(450);

#[derive(Clone, Debug)]
pub struct TraceRequest {
    /// Where the calls start. Without it, everything that reaches `to`.
    pub from: Option<Target>,
    /// Where they end. Without it, everything `from` calls.
    pub to: Option<Target>,
    /// Hops listed when one end is left open; zero means the default.
    pub depth: u32,
    pub deadline: Duration,
}

/// A place code runs: a function, a class being made, a constant's value, or
/// a file's top level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub path: String,
    /// `Type::name` for a method; the file's own name for its top level.
    pub name: String,
    /// `None` for a file's top level.
    pub kind: Option<SymbolKind>,
    pub key: Option<Vec<u8>>,
    pub line: u32,
    pub end_line: u32,
    pub role: Option<Role>,
    /// Hops from the function asked about, when the answer is a tree.
    pub level: u32,
    /// Its own callers or calls were not looked for.
    pub unfollowed: bool,
}

/// One caller using one callee; both are indexes into [`Trace::places`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub from: usize,
    pub to: usize,
    /// The first line that does, in the caller's file.
    pub line: u32,
    pub text: String,
    pub link: Link,
    pub certain: bool,
    /// Declarations the name could mean there.
    pub choices: usize,
    /// Further places in the same caller that do the same.
    pub more: usize,
}

/// One end of the question.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct End {
    /// The functions it stands for, as indexes into [`Trace::places`]: more
    /// than one for a type, a file, or a name declared several times.
    pub places: Vec<usize>,
    /// What was asked for, resolved: a function, `type Name` or a path.
    pub shown: String,
    /// The separate declarations sharing the name.
    pub declarations: usize,
}

/// How far a search from one end went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Looked {
    pub depth: u32,
    pub places: usize,
    /// Nothing was left to follow, so what was not met is not reached.
    pub whole: bool,
}

/// What a way from one function to another found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ways {
    /// Each way as indexes into [`Trace::calls`], in order, shortest first.
    Found(Vec<Vec<usize>>),
    /// None was found within what was looked at.
    None {
        from: Looked,
        to: Looked,
        /// The places nearest each other the two searches reached, one from
        /// each end, with something in common.
        nearest: Option<(usize, usize)>,
        /// The other direction does have a way.
        reversed: Vec<usize>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    pub from: Option<End>,
    pub to: Option<End>,
    pub places: Vec<Place>,
    pub calls: Vec<Call>,
    /// Set when both ends were given.
    pub ways: Option<Ways>,
    pub depth: u32,
    pub unclear: Unclear,
    pub reads: Reads,
    /// Files holding a name followed whose calls the index cannot tell: they
    /// are minified, or could not be outlined.
    pub unparsed: Vec<String>,
    /// The first file followed whose language's imports are not understood:
    /// what was not found there is unknown, not none.
    pub unfollowed: Option<String>,
    /// The cap on functions visited was met.
    pub capped: bool,
    pub deadline_reached: bool,
}

/// Which end of the question a refusal is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    From,
    To,
}

/// A trace, or the end of the question that named nothing to follow.
#[derive(Clone, Debug)]
pub enum Traced {
    Found(Box<Trace>),
    Unresolved(Which, Answer<()>),
    /// The name is indexed but is no code that calls or is called.
    NotCode {
        which: Which,
        name: String,
        kind: Option<SymbolKind>,
        /// Its language's imports are understood, so nothing calls it.
        followed: bool,
    },
}

/// The functions one end stands for.
struct Ends {
    nodes: Vec<Node>,
    shown: String,
    declarations: usize,
}

pub fn trace(reader: &Reader, root: &IndexSourceRoot, request: &TraceRequest) -> Result<Traced> {
    let budget = Budget::start(request.deadline);
    let snapshot = reader.snapshot()?;
    let mut code = Code::new(&snapshot, root, &budget);
    let mut ends = [None, None];
    for (slot, which, target) in [(0, Which::From, &request.from), (1, Which::To, &request.to)] {
        let Some(target) = target else {
            continue;
        };
        let target = match Answer::unresolved(resolve_in(&snapshot, target)?) {
            Ok(target) => target,
            Err(answer) => return Ok(Traced::Unresolved(which, answer)),
        };
        let found = ends_of(&mut code, &target, which)?;
        if found.nodes.is_empty() {
            let symbol = target.symbols().first();
            return Ok(Traced::NotCode {
                which,
                name: found.shown,
                kind: symbol.and_then(|symbol| symbol.kind),
                followed: target.files().iter().all(|file| understood(&file.path)),
            });
        }
        ends[slot] = Some(found);
    }
    let mut graph = Graph::new(&mut code);
    let mut out = match ends {
        [Some(from), Some(to)] => between(&mut graph, from, to)?,
        [Some(from), None] => around(&mut graph, Way::Calls, from, request.depth)?,
        [None, Some(to)] => around(&mut graph, Way::Callers, to, request.depth)?,
        [None, None] => Trace::default(),
    };
    out.unclear = graph.unclear;
    out.reads = graph.code.sources.reads;
    out.unparsed = graph
        .code
        .unparsed
        .keys()
        .map(|path| path.to_string())
        .collect();
    out.unfollowed = graph.code.unfollowed.take();
    out.deadline_reached = budget.expired();
    Ok(Traced::Found(Box::new(out)))
}

/// Whether calls between files of this kind are followed as its language
/// resolves them, so that finding none means there is none.
pub fn understood(path: &str) -> bool {
    import_support(path) == ImportSupport::Understood
}

/// The functions a resolved target stands for: itself, a type's methods, or
/// everything a file declares.
fn ends_of(code: &mut Code<'_>, target: &TargetOf, which: Which) -> Result<Ends> {
    let mut nodes = Vec::new();
    let (shown, declarations) = match target {
        TargetOf::File(FileRef { id, path, .. }) => {
            for def in code.defs.code_of(*id)? {
                nodes.push(code.node_of(&def));
            }
            // A file whose code is not understood still stands for itself.
            if which == Which::From || nodes.is_empty() && !understood(path) {
                nodes.push(Node::File(*id));
            }
            (path.clone(), 1)
        }
        TargetOf::Symbols { symbols, .. } => symbol_ends(code, symbols, &mut nodes)?,
    };
    nodes.sort_unstable();
    nodes.dedup();
    Ok(Ends {
        nodes,
        shown,
        declarations,
    })
}

fn symbol_ends(
    code: &mut Code<'_>,
    symbols: &[SymbolRef],
    nodes: &mut Vec<Node>,
) -> Result<(String, usize)> {
    let mut shown = String::new();
    let mut declarations = 0;
    for symbol in symbols {
        let def = code.defs.get(symbol.id)?;
        let block = symbol.kind == Some(SymbolKind::Impl);
        let holds = block || def.is_type();
        if holds {
            for member in code.defs.members(&def)? {
                nodes.push(code.node_of(&member));
            }
            // A type and the blocks that add to it are one declaration.
            declarations += usize::from(!block);
        } else if !def.callable() {
            continue;
        }
        if def.callable() {
            let def = code.definition_of(Rc::clone(&def))?;
            let node = code.node_of(&def);
            if !nodes.contains(&node) {
                nodes.push(node);
                declarations += usize::from(!holds);
            }
        }
        if shown.is_empty() {
            shown = def.shown();
        }
    }
    if shown.is_empty() {
        shown = symbols.first().map_or(String::new(), |s| s.name.clone());
    }
    Ok((shown, declarations.max(1)))
}

/// Everything within `depth` calls of one end.
fn around(graph: &mut Graph<'_, '_>, way: Way, end: Ends, depth: u32) -> Result<Trace> {
    let depth = match depth {
        0 => DEFAULT_DEPTH,
        depth => depth.min(MAX_DEPTH),
    };
    let tree = graph.tree(way, &end.nodes, depth, |code, node| match node {
        Node::File(_) => Ok(way == Way::Callers),
        // A test's callers are the test runner.
        Node::Symbol(id) => {
            let def = code.defs.get(id)?;
            Ok(way == Way::Callers && code.role(&def)? == Some(Role::Test))
        }
    })?;
    let mut table = Table::default();
    let start = table.end(graph.code, &end)?;
    let mut nodes: Vec<(u32, Node)> = tree
        .levels
        .iter()
        .map(|(node, level)| (*level, *node))
        .collect();
    nodes.sort_unstable();
    for (level, node) in nodes {
        // An end's own functions nobody calls are not listed.
        let index = table.place(graph.code, node)?;
        if let Some(place) = table.places.get_mut(index) {
            place.level = level;
            place.unfollowed = tree.unfollowed.contains(&node);
        }
    }
    for edge in &tree.edges {
        table.call(graph.code, edge)?;
    }
    let mut out = Trace {
        places: table.places,
        calls: table.calls,
        depth,
        capped: tree.capped,
        ..Trace::default()
    };
    match way {
        Way::Callers => out.to = Some(start),
        Way::Calls => out.from = Some(start),
    }
    Ok(out)
}

/// The shortest ways from one end to the other.
fn between(graph: &mut Graph<'_, '_>, from: Ends, to: Ends) -> Result<Trace> {
    // What both ends name is no way between them; the rest of one may be.
    let without = |nodes: &[Node], others: &[Node]| -> Vec<Node> {
        let apart = nodes.iter().filter(|node| !others.contains(node));
        apart.copied().collect()
    };
    let mut apart = without(&from.nodes, &to.nodes);
    let mut goal = to.nodes.clone();
    if apart.is_empty() {
        // A method and its own type: the way is to the rest of the type.
        goal = without(&to.nodes, &from.nodes);
        if !goal.is_empty() {
            apart.clone_from(&from.nodes);
        }
    }
    let found = graph.ways(&apart, &goal, MAX_WAYS)?;
    let mut table = Table::default();
    let start = table.end(graph.code, &from)?;
    let stop = table.end(graph.code, &to)?;
    let mut ways = Vec::new();
    for way in &found.ways {
        let calls = way.iter().map(|edge| table.call(graph.code, edge));
        ways.push(calls.collect::<Result<Vec<_>>>()?);
    }
    let ways = if ways.is_empty() {
        let nearest = match nearest(graph, &found.from, &found.to)? {
            Some((ahead, behind)) => Some((
                table.place(graph.code, ahead)?,
                table.place(graph.code, behind)?,
            )),
            None => None,
        };
        let back = graph.ways(&goal, &apart, 1)?;
        let reversed = match back.ways.first() {
            Some(way) => {
                let calls = way.iter().map(|edge| table.call(graph.code, edge));
                calls.collect::<Result<Vec<_>>>()?
            }
            None => Vec::new(),
        };
        Ways::None {
            from: looked(&found.from),
            to: looked(&found.to),
            nearest,
            reversed,
        }
    } else {
        Ways::Found(ways)
    };
    Ok(Trace {
        from: Some(start),
        to: Some(stop),
        places: table.places,
        calls: table.calls,
        ways: Some(ways),
        ..Trace::default()
    })
}

fn looked(reach: &Reach) -> Looked {
    Looked {
        depth: reach.depth,
        places: reach.levels.len(),
        whole: reach.exhausted,
    }
}

/// The closest pair the two searches reached that share a file, else a
/// folder.
fn nearest(graph: &mut Graph<'_, '_>, from: &Reach, to: &Reach) -> Result<Option<(Node, Node)>> {
    for folder in [false, true] {
        let mut near: BTreeMap<String, (u32, Node)> = BTreeMap::new();
        for (&node, &level) in &to.levels {
            let key = place_key(graph, node, folder)?;
            let known = near.entry(key).or_insert((level, node));
            *known = (*known).min((level, node));
        }
        let mut best: Option<(u32, Node, Node)> = None;
        for (&node, &level) in &from.levels {
            let Some(&(other_level, other)) = near.get(&place_key(graph, node, folder)?) else {
                continue;
            };
            let found = (level + other_level, node, other);
            if best.is_none_or(|best| found < best) {
                best = Some(found);
            }
        }
        if let Some((_, ahead, behind)) = best {
            return Ok(Some((ahead, behind)));
        }
    }
    Ok(None)
}

fn place_key(graph: &mut Graph<'_, '_>, node: Node, folder: bool) -> Result<String> {
    let file = match node {
        Node::File(file) => file,
        Node::Symbol(id) => graph.code.defs.get(id)?.file,
    };
    let path = graph.code.defs.path(file)?;
    Ok(if folder {
        super::dir_of(&path).to_owned()
    } else {
        path.to_string()
    })
}

/// The places and calls of an answer, each listed once.
#[derive(Default)]
struct Table {
    places: Vec<Place>,
    calls: Vec<Call>,
    known: HashMap<Node, usize>,
    /// Each call by its two places.
    paired: HashMap<(usize, usize), usize>,
}

impl Table {
    fn end(&mut self, code: &mut Code<'_>, end: &Ends) -> Result<End> {
        let places = end.nodes.iter().map(|node| self.place(code, *node));
        Ok(End {
            places: places.collect::<Result<Vec<_>>>()?,
            shown: end.shown.clone(),
            declarations: end.declarations,
        })
    }

    fn place(&mut self, code: &mut Code<'_>, node: Node) -> Result<usize> {
        if let Some(&known) = self.known.get(&node) {
            return Ok(known);
        }
        let place = match node {
            Node::Symbol(id) => {
                let def: Rc<Def> = code.defs.get(id)?;
                Place {
                    path: def.path.to_string(),
                    name: def.shown(),
                    kind: Some(def.kind),
                    key: Some(def.key.clone()),
                    line: def.line,
                    end_line: def.end_line,
                    role: code.role(&def)?,
                    level: 0,
                    unfollowed: false,
                }
            }
            Node::File(file) => {
                let path = code.defs.path(file)?;
                let program = code
                    .sources
                    .get(file)?
                    .is_some_and(|source| role::runs_as_program(&source));
                Place {
                    path: path.to_string(),
                    name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
                    kind: None,
                    key: None,
                    line: 1,
                    end_line: 0,
                    role: program.then_some(Role::Main),
                    level: 0,
                    unfollowed: false,
                }
            }
        };
        let index = self.places.len();
        self.places.push(place);
        self.known.insert(node, index);
        Ok(index)
    }

    fn call(&mut self, code: &mut Code<'_>, edge: &Edge) -> Result<usize> {
        let (from, to) = (self.place(code, edge.from)?, self.place(code, edge.to)?);
        if let Some(&known) = self.paired.get(&(from, to)) {
            return Ok(known);
        }
        let source = code.sources.get(edge.file)?;
        let text = source.map_or(String::new(), |source| {
            let line = source.line(edge.line);
            let callee = self.places.get(to).and_then(|to| line.find(&to.name));
            hit_text(line, callee.unwrap_or(0))
        });
        self.paired.insert((from, to), self.calls.len());
        self.calls.push(Call {
            from,
            to,
            line: edge.line,
            text,
            link: edge.link,
            certain: edge.certain,
            choices: edge.choices,
            more: edge.more,
        });
        Ok(self.calls.len() - 1)
    }
}
