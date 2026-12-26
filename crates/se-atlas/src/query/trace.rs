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
mod said;
mod site;
mod source;
mod spans;
mod standins;
mod text;
mod types;
mod uses;
mod walk;
mod written;

pub use said::SaidLines;
pub(crate) use said::{Told as Certain, other_name};
pub(crate) use site::commands;
pub use source::Reads;
pub(crate) use uses::{Used, Uses, by_name, followed, uses};

use super::{
    Answer, SymbolRef, Target, TargetOf,
    target::{FileRef, resolve_in},
    wire_kind,
};
use crate::index::{
    IndexError, Result,
    custody::IndexSourceRoot,
    extract::{ImportSupport, SymbolKind, import_support},
    store::Reader,
};
use crate::search::{Budget, hit_text};
use calls::{Edge, Edges, Node, Use};
use defs::Def;
use resolve::Code;
use se_types::code::{
    ReferenceKind, RelativePath, Trace as Told, TraceCall, TraceEnd, TraceGap, TraceLooked,
    TracePlace, TraceRole, TraceUnparsed, TraceWays,
};
use std::{collections::HashMap, rc::Rc, time::Duration};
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

/// A trace, and what kept it from being whole.
#[derive(Clone, Debug)]
pub struct Trace {
    pub told: Told,
    pub reads: Reads,
    /// The first file followed whose language's imports are not understood:
    /// what was not found there is unknown, not none.
    pub unfollowed: Option<String>,
    /// The cap on functions visited was met.
    pub capped: bool,
    pub deadline_reached: bool,
    pub own: OwnCalls,
    /// The lines that say the names asked who calls them.
    pub said: SaidLines,
}

/// What `refs` tells too when asked who calls one function.
#[derive(Clone, Debug, Default)]
pub struct OwnCalls {
    /// Every file that may call it was read.
    pub read: bool,
    /// Its type, once every file naming that was read.
    pub type_read: Option<(String, u64)>,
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
    // The callers of one function are what `refs` finds, in the same time.
    let clock = Budget::start(request.deadline * 4 / 9);
    let snapshot = reader.snapshot()?;
    let mut code = Code::new(&snapshot, root, &budget);
    let mut ends = [None, None];
    let (mut own, mut said) = (None, SaidLines::default());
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
        if which == Which::To && request.from.is_none() {
            let mut told = Certain::default();
            if followed(target.symbols()) {
                code.sources.go_on(&clock);
                let places = code.places(&found.nodes, target.symbols())?;
                own = Some(own_calls(&code, &places, &mut told));
                code.sources.go_on(&budget);
                code.holders.clear();
            }
            let ids = found.nodes.iter().filter_map(|node| match node {
                Node::Symbol(id) => Some(*id),
                Node::File(_) => None,
            });
            said = code.said(root, ids, &told, &budget)?.count;
        }
        ends[slot] = Some(found);
    }
    let mut told = Told::default();
    let mut graph = Graph::new(&mut code);
    let own = own.zip(ends[1].as_ref()).map(|((edges, own), to)| {
        graph.know_callers(&to.nodes, edges);
        graph.unclear.untied = Some(0);
        told.own_read = Some(own.read);
        own
    });
    let capped = match ends {
        [Some(from), Some(to)] => between(&mut graph, from, to, &mut told)?,
        [Some(from), None] => around(&mut graph, Way::Calls, from, request.depth, &mut told)?,
        [None, Some(to)] => around(&mut graph, Way::Callers, to, request.depth, &mut told)?,
        [None, None] => false,
    };
    let reads = graph.code.sources.reads;
    told.files_read = reads.read as u64;
    if let Some(first) = graph.code.unparsed.keys().next() {
        told.unparsed = Some(TraceUnparsed {
            files: graph.code.unparsed.len() as u64,
            first: relative(first)?,
        });
    }
    let unclear = &graph.unclear;
    told.unclear_uses = (unclear.uses + unclear.untied.unwrap_or(0)) as u64;
    told.outside_names = graph.unclear.outside as u64;
    Ok(Traced::Found(Box::new(Trace {
        told,
        reads,
        deadline_reached: budget.expired() || graph.code.near.late,
        unfollowed: graph.code.unfollowed.take(),
        capped,
        own: own.unwrap_or_default(),
        said,
    })))
}

/// The calls of the one function asked about, as `refs` finds them.
fn own_calls(
    code: &Code<'_>,
    places: &[(uses::Rank, Use)],
    told: &mut Certain,
) -> (Vec<Edge>, OwnCalls) {
    let mut edges = Edges::default();
    let imports = |used: &Use| matches!(used.kind, ReferenceKind::Import | ReferenceKind::Export);
    let calls = |rank: &uses::Rank, used: &Use| !rank.0 && !used.weak && !imports(used);
    told.1 |= places.iter().any(|(rank, used)| calls(rank, used));
    for (rank, used) in places {
        if !used.weak && !imports(used) {
            edges.add_use(used);
        }
        // An import is not shown here; alone it still says the name.
        if !rank.0 && (told.1 || !imports(used)) {
            told.0.insert((Rc::clone(&rank.4), used.line));
        }
    }
    let reads = code.sources.reads;
    let unread = reads.unread + reads.unreadable + reads.refused + reads.partly;
    let own = OwnCalls {
        read: !code.near.late && !code.cut && unread == 0,
        type_read: code.type_read(),
    };
    (edges.into_vec(), own)
}

fn relative(path: &str) -> Result<RelativePath> {
    RelativePath::new(path).map_err(|_| IndexError::Corrupt("a file path"))
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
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

/// Everything within `depth` calls of one end; whether a cap ended it.
fn around(
    graph: &mut Graph<'_, '_>,
    way: Way,
    end: Ends,
    depth: u32,
    told: &mut Told,
) -> Result<bool> {
    let depth = match depth {
        0 => DEFAULT_DEPTH,
        depth => depth.min(MAX_DEPTH),
    };
    let tree = graph.tree(way, &end.nodes, depth, |code, node| match node {
        Node::File(_) => Ok(way == Way::Callers),
        // A test's callers are the test runner.
        Node::Symbol(id) => {
            let def = code.defs.get(id)?;
            Ok(way == Way::Callers && code.role(&def)? == Some(TraceRole::Test))
        }
    })?;
    let mut table = Table::new(told);
    let start = Some(table.end(graph.code, &end)?);
    let mut nodes: Vec<(u32, Node)> = tree
        .levels
        .iter()
        .map(|(node, level)| (*level, *node))
        .collect();
    nodes.sort_unstable();
    for (level, node) in nodes {
        // An end's own functions nobody calls are not listed.
        let index = table.place(graph.code, node)?;
        if let Some(place) = table.told.places.get_mut(index as usize) {
            place.level = level;
            place.unfollowed = tree.unfollowed.contains(&node);
        }
    }
    for edge in &tree.edges {
        table.call(graph.code, edge)?;
    }
    told.depth = u8::try_from(depth).unwrap_or(u8::MAX);
    match way {
        Way::Callers => told.to = start,
        Way::Calls => told.from = start,
    }
    Ok(tree.capped)
}

/// The shortest ways from one end to the other.
fn between(graph: &mut Graph<'_, '_>, from: Ends, to: Ends, told: &mut Told) -> Result<bool> {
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
    let mut table = Table::new(told);
    let start = table.end(graph.code, &from)?;
    let stop = table.end(graph.code, &to)?;
    let mut ways = Vec::new();
    for way in &found.ways {
        ways.push(table.way(graph.code, way)?);
    }
    let ways = match ways.is_empty() {
        false => TraceWays::Found(ways),
        true => {
            let back = graph.ways(&goal, &apart, 1)?;
            let back = back.ways.first().map_or(&[][..], Vec::as_slice);
            TraceWays::None(TraceGap {
                from: looked(&found.from),
                to: looked(&found.to),
                reversed: table.way(graph.code, back)?,
            })
        }
    };
    (told.from, told.to, told.ways) = (Some(start), Some(stop), Some(ways));
    Ok(false)
}

fn looked(reach: &Reach) -> TraceLooked {
    TraceLooked {
        depth: reach.depth,
        places: count(reach.levels.len()),
        whole: reach.exhausted,
    }
}

/// The places and calls of an answer, each listed once.
struct Table<'t> {
    told: &'t mut Told,
    known: HashMap<Node, u32>,
    /// Each call by its two places.
    paired: HashMap<(u32, u32), u32>,
}

impl<'t> Table<'t> {
    fn new(told: &'t mut Told) -> Self {
        Self {
            told,
            known: HashMap::new(),
            paired: HashMap::new(),
        }
    }

    fn end(&mut self, code: &mut Code<'_>, end: &Ends) -> Result<TraceEnd> {
        let places = end.nodes.iter().map(|node| self.place(code, *node));
        Ok(TraceEnd {
            places: places.collect::<Result<Vec<_>>>()?,
            name: end.shown.clone(),
            declarations: count(end.declarations),
            omitted: 0,
        })
    }

    fn way(&mut self, code: &mut Code<'_>, way: &[Edge]) -> Result<Vec<u32>> {
        way.iter().map(|edge| self.call(code, edge)).collect()
    }

    fn place(&mut self, code: &mut Code<'_>, node: Node) -> Result<u32> {
        if let Some(&known) = self.known.get(&node) {
            return Ok(known);
        }
        let place = match node {
            Node::Symbol(id) => {
                let def: Rc<Def> = code.defs.get(id)?;
                TracePlace {
                    path: relative(&def.path)?,
                    name: def.shown(),
                    kind: Some(wire_kind(def.kind)),
                    lines: (def.line, def.end_line),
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
                TracePlace {
                    path: relative(&path)?,
                    name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
                    kind: None,
                    lines: (1, 0),
                    role: program.then_some(TraceRole::Main),
                    level: 0,
                    unfollowed: false,
                }
            }
        };
        let index = count(self.told.places.len());
        self.told.places.push(place);
        self.known.insert(node, index);
        Ok(index)
    }

    fn call(&mut self, code: &mut Code<'_>, edge: &Edge) -> Result<u32> {
        let (from, to) = (self.place(code, edge.from)?, self.place(code, edge.to)?);
        if let Some(&known) = self.paired.get(&(from, to)) {
            return Ok(known);
        }
        let source = code.sources.get(edge.file)?;
        let text = source.map_or(String::new(), |source| {
            let line = source.line(edge.line);
            let callee = self.told.places.get(to as usize);
            let callee = callee.and_then(|to| line.find(&to.name));
            hit_text(line, callee.unwrap_or(0))
        });
        let index = count(self.told.calls.len());
        self.paired.insert((from, to), index);
        self.told.calls.push(TraceCall {
            from,
            to,
            line: edge.line,
            text,
            link: edge.link,
            certain: edge.certain,
            choices: count(edge.choices),
            more: count(edge.more),
        });
        Ok(index)
    }
}
