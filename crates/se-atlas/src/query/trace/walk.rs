//! Walking the call graph: a tree of callers or callees to a depth, and the
//! shortest ways from one function to another, searched from both ends.
use super::{
    calls::{Edge, MAX_CHOICES, Node, Unclear},
    resolve::Code,
};
use crate::index::Result;
use se_types::code::TraceLink;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Functions one walk visits at most.
pub(super) const MAX_NODES: usize = 1_500;
/// Calls followed from either end of a search for a way.
const MAX_REACH: u32 = 12;
/// A name that could be this many functions is followed no further.
const FOLLOWED_CHOICES: usize = 3;
/// Steps taken past the first way for others a little longer, and the files
/// one such step may read.
const MAX_FURTHER: usize = 2;
const MAX_FURTHER_FILES: usize = 8;
/// Meeting points, routes through one, and forks at one function kept while
/// the found ways are written out.
const MAX_MIDDLES: usize = 24;
const MAX_ROUTES: usize = 12;
const MAX_FORKS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Way {
    Callers,
    Calls,
}

/// The call graph as far as it has been worked out, each function once.
pub(super) struct Graph<'c, 'a> {
    pub code: &'c mut Code<'a>,
    into: HashMap<Node, Vec<Edge>>,
    out_of: HashMap<Node, Vec<Edge>>,
    pub unclear: Unclear,
}

/// The functions around a start, with the calls between them.
#[derive(Debug, Default)]
pub(super) struct Tree {
    /// Hops from the start, for every function met.
    pub levels: BTreeMap<Node, u32>,
    pub edges: Vec<Edge>,
    /// Functions met whose own callers or calls were not looked for: the
    /// depth asked for ends at them, or a cap does.
    pub unfollowed: BTreeSet<Node>,
    pub capped: bool,
}

/// How far one end of a search reached.
#[derive(Clone, Debug, Default)]
pub(super) struct Reach {
    pub levels: HashMap<Node, u32>,
    frontier: Vec<Node>,
    pub depth: u32,
    /// Nothing was left to follow.
    pub exhausted: bool,
}

pub(super) struct Search {
    /// Each way as its calls in order, shortest first.
    pub ways: Vec<Vec<Edge>>,
    pub from: Reach,
    pub to: Reach,
}

impl<'c, 'a> Graph<'c, 'a> {
    pub fn new(code: &'c mut Code<'a>) -> Self {
        Self {
            code,
            into: HashMap::new(),
            out_of: HashMap::new(),
            unclear: Unclear::default(),
        }
    }

    /// Take `edges` as all the calls of `nodes`.
    pub fn know_callers(&mut self, nodes: &[Node], edges: Vec<Edge>) {
        self.into
            .extend(nodes.iter().map(|node| (*node, Vec::new())));
        for edge in edges {
            self.into.entry(edge.to).or_default().push(edge);
        }
    }

    pub fn expired(&self) -> bool {
        self.code.sources.expired()
    }

    /// Work out the edges of every node of `nodes` not yet known.
    fn expand(&mut self, way: Way, nodes: &[Node]) -> Result<()> {
        match way {
            Way::Calls => {
                let files: Vec<i64> = self.files_of(nodes)?;
                self.code.sources.load(&files)?;
                for &node in nodes {
                    if self.out_of.contains_key(&node) || self.expired() {
                        continue;
                    }
                    let edges = self.code.calls_of(node, &mut self.unclear)?;
                    if !self.expired() {
                        self.out_of.insert(node, edges);
                    }
                }
            }
            Way::Callers => {
                let unknown: Vec<Node> = nodes
                    .iter()
                    .filter(|node| !self.into.contains_key(node))
                    .copied()
                    .collect();
                if unknown.is_empty() {
                    return Ok(());
                }
                let found = self.code.callers_of(&unknown, &mut self.unclear)?;
                self.know_callers(&unknown, found);
            }
        }
        Ok(())
    }

    fn files_of(&mut self, nodes: &[Node]) -> Result<Vec<i64>> {
        nodes
            .iter()
            .map(|node| match *node {
                Node::File(file) => Ok(file),
                Node::Symbol(id) => Ok(self.code.defs.get(id)?.file),
            })
            .collect()
    }

    fn edges(&self, way: Way, node: Node) -> &[Edge] {
        let known = match way {
            Way::Callers => &self.into,
            Way::Calls => &self.out_of,
        };
        known.get(&node).map_or(&[], Vec::as_slice)
    }

    /// Everything within `depth` calls of `start`. `stop` names functions
    /// listed but never followed, such as tests.
    pub fn tree(
        &mut self,
        way: Way,
        start: &[Node],
        depth: u32,
        mut stop: impl FnMut(&mut Code<'a>, Node) -> Result<bool>,
    ) -> Result<Tree> {
        let mut out = Tree {
            levels: start.iter().map(|node| (*node, 0)).collect(),
            ..Tree::default()
        };
        let mut frontier = start.to_vec();
        for level in 1..=depth {
            if frontier.is_empty() {
                break;
            }
            self.expand(way, &frontier)?;
            let mut next = Vec::new();
            for &node in &frontier {
                for edge in self.edges(way, node).to_vec() {
                    let far = far_end(way, &edge);
                    out.edges.push(edge);
                    if out.levels.contains_key(&far) {
                        continue;
                    }
                    if out.levels.len() >= MAX_NODES {
                        out.capped = true;
                        continue;
                    }
                    out.levels.insert(far, level);
                    let unsure = !edge.certain && edge.choices > FOLLOWED_CHOICES;
                    if unsure {
                        out.unfollowed.insert(far);
                    } else if !stop(self.code, far)? {
                        next.push(far);
                    }
                }
            }
            frontier = next;
            if self.expired() {
                break;
            }
        }
        out.unfollowed.extend(frontier);
        Ok(out)
    }

    /// Up to `count` shortest ways from any of `from` to any of `to`: ways
    /// of certain calls alone when there is one, else with possible calls.
    pub fn ways(&mut self, from: &[Node], to: &[Node], count: usize) -> Result<Search> {
        let sure = self.search(from, to, count, true)?;
        if !sure.ways.is_empty() || self.expired() {
            return Ok(sure);
        }
        self.search(from, to, count, false)
    }

    fn search(
        &mut self,
        from: &[Node],
        to: &[Node],
        count: usize,
        certain: bool,
    ) -> Result<Search> {
        let mut ahead = Reach::start(from);
        let mut behind = Reach::start(to);
        let mut ways: Vec<Vec<Edge>> = Vec::new();
        let mut further = MAX_FURTHER;
        loop {
            let met: Vec<Node> = ahead
                .levels
                .keys()
                .filter(|node| behind.levels.contains_key(node))
                .copied()
                .collect();
            if !met.is_empty() {
                ways = self.join(&ahead, &behind, met, count, certain);
                if ways.len() >= count || further == 0 {
                    break;
                }
                further -= 1;
            }
            // One end with nothing left to follow settles that no way exists.
            if ahead.exhausted || behind.exhausted || self.expired() {
                break;
            }
            let Some((way, unread)) = self.cheaper_end(&ahead, &behind)? else {
                break;
            };
            if !ways.is_empty() && unread > MAX_FURTHER_FILES {
                break;
            }
            let reach = match way {
                Way::Calls => &mut ahead,
                Way::Callers => &mut behind,
            };
            self.advance(way, reach, certain)?;
        }
        Ok(Search {
            ways,
            from: ahead,
            to: behind,
        })
    }

    /// The end with fewer files left to read for its next step, and how many.
    fn cheaper_end(&mut self, ahead: &Reach, behind: &Reach) -> Result<Option<(Way, usize)>> {
        let mut found: Option<(usize, usize, Way)> = None;
        for (way, reach) in [(Way::Calls, ahead), (Way::Callers, behind)] {
            if !reach.open() {
                continue;
            }
            let unread = self.code.unread_for(way == Way::Callers, &reach.frontier)?;
            let cost = (unread, reach.frontier.len());
            if found.is_none_or(|(files, nodes, _)| cost < (files, nodes)) {
                found = Some((cost.0, cost.1, way));
            }
        }
        Ok(found.map(|(unread, _, way)| (way, unread)))
    }

    /// Move one end a call further.
    fn advance(&mut self, way: Way, reach: &mut Reach, certain: bool) -> Result<()> {
        let frontier = std::mem::take(&mut reach.frontier);
        self.expand(way, &frontier)?;
        let mut next = Vec::new();
        for &node in &frontier {
            for edge in self.edges(way, node) {
                let far = far_end(way, edge);
                if followed(edge, certain) && !reach.levels.contains_key(&far) {
                    reach.levels.insert(far, reach.depth + 1);
                    next.push(far);
                }
            }
        }
        reach.depth += 1;
        reach.exhausted = next.is_empty() && !self.expired();
        reach.frontier = next;
        Ok(())
    }

    /// The shortest ways through any function both ends reached.
    fn join(
        &self,
        ahead: &Reach,
        behind: &Reach,
        met: Vec<Node>,
        count: usize,
        certain: bool,
    ) -> Vec<Vec<Edge>> {
        let length = |node: &Node| {
            ahead.levels.get(node).copied().unwrap_or(0)
                + behind.levels.get(node).copied().unwrap_or(0)
        };
        let mut met = met;
        met.sort_by_key(|node| (length(node), *node));
        met.truncate(MAX_MIDDLES);
        let back_steps = self.steps(Way::Callers, certain);
        let on_steps = self.steps(Way::Calls, certain);
        let mut ways: Vec<Vec<Edge>> = Vec::new();
        for middle in met {
            for back in to_end(Way::Callers, &back_steps, &ahead.levels, middle) {
                for on in to_end(Way::Calls, &on_steps, &behind.levels, middle) {
                    let mut way: Vec<Edge> = back.iter().rev().copied().collect();
                    way.extend(on);
                    if !ways.contains(&way) {
                        ways.push(way);
                    }
                }
            }
        }
        ways.sort_by_key(|way| {
            let unsure = way.iter().filter(|edge| !edge.certain).count();
            let passes = way.iter().filter(|edge| edge.link != TraceLink::Calls);
            (way.len(), unsure, passes.count())
        });
        distinct(ways, count)
    }

    /// Every followed call by the function a route would leave through it.
    /// The search from the other end is what worked these out.
    fn steps(&self, way: Way, certain: bool) -> HashMap<Node, Vec<Edge>> {
        let found = match way {
            Way::Callers => &self.out_of,
            Way::Calls => &self.into,
        };
        let mut out: HashMap<Node, Vec<Edge>> = HashMap::new();
        for edge in found.values().flatten() {
            if followed(edge, certain) {
                let near = match way {
                    Way::Callers => edge.to,
                    Way::Calls => edge.from,
                };
                out.entry(near).or_default().push(*edge);
            }
        }
        out
    }
}

/// Routes from `middle` to a function at level zero, each step to a lower
/// level.
fn to_end(
    way: Way,
    steps: &HashMap<Node, Vec<Edge>>,
    levels: &HashMap<Node, u32>,
    middle: Node,
) -> Vec<Vec<Edge>> {
    let mut out = Vec::new();
    let mut open: VecDeque<(Node, Vec<Edge>)> = VecDeque::from([(middle, Vec::new())]);
    while let Some((node, route)) = open.pop_front() {
        let level = levels.get(&node).copied().unwrap_or(0);
        if level == 0 {
            out.push(route);
            if out.len() >= MAX_ROUTES {
                break;
            }
            continue;
        }
        let lower = |edge: &&Edge| {
            let far = levels.get(&far_end(way, edge));
            far.is_some_and(|far| *far < level)
        };
        let mut next: Vec<&Edge> = steps
            .get(&node)
            .into_iter()
            .flatten()
            .filter(lower)
            .collect();
        next.sort_by_key(|edge| (!edge.certain, edge.link, edge.from, edge.to));
        for edge in next.into_iter().take(MAX_FORKS) {
            if open.len() < MAX_ROUTES * MAX_FORKS {
                let mut route = route.clone();
                route.push(*edge);
                open.push_back((far_end(way, edge), route));
            }
        }
    }
    out
}

impl Reach {
    fn start(nodes: &[Node]) -> Self {
        Self {
            levels: nodes.iter().map(|node| (*node, 0)).collect(),
            frontier: nodes.to_vec(),
            depth: 0,
            exhausted: nodes.is_empty(),
        }
    }

    fn open(&self) -> bool {
        !self.frontier.is_empty() && self.depth < MAX_REACH && self.levels.len() < MAX_NODES
    }
}

fn far_end(way: Way, edge: &Edge) -> Node {
    match way {
        Way::Callers => edge.from,
        Way::Calls => edge.to,
    }
}

fn followed(edge: &Edge, certain: bool) -> bool {
    edge.certain || (!certain && edge.choices <= MAX_CHOICES)
}

/// Ways that differ in what they pass through, not in one shared start or
/// end: each kept way brings at least one function the kept ones lack.
fn distinct(ways: Vec<Vec<Edge>>, count: usize) -> Vec<Vec<Edge>> {
    let mut seen: HashSet<Node> = HashSet::new();
    let mut out: Vec<Vec<Edge>> = Vec::new();
    for way in ways {
        let fresh = way.iter().any(|edge| !seen.contains(&edge.to));
        if out.is_empty() || fresh {
            seen.extend(way.iter().map(|edge| edge.to));
            out.push(way);
        }
        if out.len() == count {
            break;
        }
    }
    out
}
