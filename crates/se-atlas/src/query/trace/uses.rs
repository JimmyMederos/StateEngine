//! Every line that uses a function, for an answer about the function itself:
//! its calls, the places that name or import it, and those that only might
//! mean it, which are told apart and never dropped in silence.
use super::{
    Reads,
    calls::{Node, Sites, Sought, Use, token_of},
    defs::{only, script},
    imports::Bound,
    names::renamed_to,
    resolve::{Code, package_of},
    said::{Places, Said, Told},
    source::Source,
    symbol_ends, understood,
};
use crate::{
    index::{
        Result,
        custody::IndexSourceRoot,
        extract::{Grammar, SymbolKind, find_word},
        store::ReadSnapshot,
    },
    query::{
        SymbolRef, TargetOf, dir_of,
        refs::{EnclosingSymbol, RefLine},
    },
    search::{Budget, hit_text},
};
use se_types::code::{ReferenceKind, TraceLink as Link};
use std::{
    collections::{BTreeSet, HashSet},
    rc::Rc,
    time::{Duration, Instant},
};

/// The least time the lines that say the name are counted in.
const COUNTING: Duration = Duration::from_millis(50);

/// One line that uses the functions asked about, or may.
pub(crate) struct Used {
    pub path: Rc<str>,
    pub line: u32,
    pub kind: ReferenceKind,
    /// Scope, an import or the receiver's type settles it.
    pub certain: bool,
    /// The files declaring what it can mean, among those asked about.
    pub reaches: BTreeSet<Rc<str>>,
    /// Its file, and the byte of its line where the name stands.
    pub file: i64,
    pub column: usize,
    /// What the line says, where the trace has not read it.
    pub text: String,
}

/// The uses found, with what was read to find them.
pub(crate) struct Uses<'a> {
    pub lines: Vec<Used>,
    pub reads: Reads,
    /// Time ran out before every line was judged.
    pub late: bool,
    /// The type of the method asked about, once every file naming it was read.
    pub type_read: Option<(String, u64)>,
    /// Whether a line is certain to use it, and not just to bring it in.
    pub settled: bool,
    /// The lines that say the name, by the word search. When it is not
    /// `settled`, all of them are among `lines`.
    pub said: Said,
    code: Code<'a>,
}

/// Where a use ranks in an answer: whether it is unsettled, no more than its
/// name, how far its file is, and its place.
pub(super) type Rank = (bool, bool, (bool, bool), bool, Rc<str>, u32);

/// Whether what `symbols` name is code whose calls are followed.
pub(crate) fn followed(symbols: &[SymbolRef]) -> bool {
    let followed = |symbol: &SymbolRef| {
        let path = &symbol.file.path;
        let runs = matches!(
            symbol.kind,
            Some(SymbolKind::Function | SymbolKind::Method | SymbolKind::Test)
        );
        runs && (understood(path)
            || matches!(Grammar::detect(path), Grammar::CSharp | Grammar::Shell))
    };
    !symbols.is_empty() && symbols.iter().all(followed)
}

/// The functions asked about, by the files declaring them, and the files that
/// import those or name the type of a method.
#[derive(Default)]
pub(super) struct Near {
    /// One has no type: it is imported by its name.
    untyped: bool,
    types: Vec<String>,
    homes: Vec<Rc<str>>,
    files: HashSet<i64>,
    /// How many of those were not judged before time ran out.
    left: Option<usize>,
    /// No other file is looked through.
    pub only: bool,
    pub late: bool,
}

/// The lines that use `symbols`, the likelier first; see [`Code::places`].
pub(crate) fn uses<'a>(
    snapshot: &'a ReadSnapshot<'a>,
    root: &'a IndexSourceRoot,
    symbols: &[SymbolRef],
    (clock, last, more): (&'a Budget, &'a Budget, &'a Budget),
) -> Result<Uses<'a>> {
    let mut code = Code::new(snapshot, root, clock);
    let mut nodes = Vec::new();
    symbol_ends(&mut code, symbols, &mut nodes)?;
    let mut places = code.places(&nodes, symbols)?;
    let settled = code.near.left == Some(0) || places.iter().any(|(rank, _)| !rank.0);
    if code.near.late && !settled && !more.expired() {
        // Anew: nothing worked out as time ran out may be built on.
        code = Code::new(snapshot, root, more);
        code.near.only = true;
        places = code.places(&nodes, symbols)?;
    }
    // A line that does several things is told once, by the surest of them.
    let mut seen = BTreeSet::new();
    places.retain(|(_, site)| seen.insert((site.file, site.line)));
    let mut lines = Vec::new();
    for ((unsettled, .., path, line), site) in places {
        let mut reaches = BTreeSet::new();
        for (target, _) in &site.hits {
            reaches.insert(Rc::clone(&code.defs.get(*target)?.path));
        }
        let source = code.sources.get(site.file)?;
        let start = source.map_or(site.at, |source| source.start_of(line));
        lines.push(Used {
            path,
            line,
            kind: site.kind,
            certain: !unsettled,
            reaches,
            file: site.file,
            column: site.at - start,
            text: String::new(),
        });
    }
    let mut out = Uses {
        lines,
        reads: code.sources.reads,
        late: code.near.late,
        type_read: code.type_read(),
        settled: false,
        said: Said::default(),
        code,
    };
    out.reads.unread += usize::from(out.code.cut);
    let imports = |used: &Used| matches!(used.kind, ReferenceKind::Import | ReferenceKind::Export);
    out.settled = (out.lines.iter()).any(|used| used.certain && !imports(used));
    let told = (out.places(true).collect(), out.settled);
    // All the time left, so that it can read even the largest files.
    let left = last.until().map_or(COUNTING, |until| {
        until
            .saturating_duration_since(Instant::now())
            .max(COUNTING)
    });
    out.code.sources.go_on(last);
    let ids = symbols.iter().map(|symbol| symbol.id);
    out.said = (out.code).said(root, ids, &told, &Budget::start(left))?;
    if !out.settled {
        let doubts: Places = out.places(false).collect();
        let others = std::mem::take(&mut out.said.others).into_iter();
        let others = others.filter(|used| !doubts.contains(&(used.path.clone(), used.line)));
        out.lines.extend(others);
    }
    Ok(out)
}

/// The lines that say the name of `target`, which is no code whose calls are
/// followed, listed when what is `told` already does not settle it.
pub(crate) fn by_name<'a>(
    snapshot: &'a ReadSnapshot<'a>,
    root: &'a IndexSourceRoot,
    target: &TargetOf,
    told: &Told,
    budget: &'a Budget,
) -> Result<Uses<'a>> {
    let mut code = Code::new(snapshot, root, budget);
    for symbol in target.symbols() {
        code.note_near(symbol)?;
    }
    let ids = target.symbols().iter().map(|symbol| symbol.id);
    let file = target.files().into_iter().next();
    let mut said = match file.filter(|_| target.symbols().is_empty()) {
        Some(file) => {
            code.near.homes.push(Rc::from(&*file.path));
            code.said_of(root, file, told, budget)?
        }
        None => code.said(root, ids, told, budget)?,
    };
    let mut lines = std::mem::take(&mut said.others);
    if told.1 {
        lines.truncate(said.count.open);
    }
    Ok(Uses {
        lines,
        reads: code.sources.reads,
        late: said.count.cut,
        type_read: None,
        settled: told.1,
        said,
        code,
    })
}

impl Uses<'_> {
    /// Where the lines stand that are `certain` uses, or that are not.
    fn places(&self, certain: bool) -> impl Iterator<Item = (Rc<str>, u32)> {
        let lines = self
            .lines
            .iter()
            .filter(move |used| used.certain == certain);
        lines.map(|used| (used.path.clone(), used.line))
    }

    /// Fill in what `line` of the file at `path` says, and where it stands.
    pub fn tell(&mut self, path: &str, line: &mut RefLine) -> Result<()> {
        let mut lines = self.lines.iter();
        if let Some(used) = lines.find(|used| used.line == line.line && *used.path == *path) {
            let (in_test, text, enclosing) = told(&mut self.code, used)?;
            (line.in_test, line.text, line.enclosing) = (Some(in_test), text, enclosing);
        }
        Ok(())
    }
}

/// Whether a line is test code, its text, and the function it stands in.
fn told(code: &mut Code<'_>, used: &Used) -> Result<(bool, String, Option<EnclosingSymbol>)> {
    let Some(source) = code.sources.get(used.file)? else {
        return Ok((false, used.text.clone(), None));
    };
    let text = hit_text(source.line(used.line), used.column);
    let at = source.start_of(used.line) + used.column;
    let (Node::Symbol(id), _) = code.caller_at(&source, at) else {
        return Ok((source.test, text, None));
    };
    let def = code.defs.get(id)?;
    let (key, name) = (def.key.clone(), def.shown());
    Ok((
        code.in_test(def)?,
        text,
        Some(EnclosingSymbol { key, name }),
    ))
}

impl<'a> Code<'a> {
    /// The places that use `symbols`: the settled ones first, those of the
    /// defining files ahead, then the ones that may, the likelier before what
    /// has only the name, and the nearer files before the others, as far as
    /// the clock allows.
    pub(super) fn places(
        &mut self,
        nodes: &[Node],
        symbols: &[SymbolRef],
    ) -> Result<Vec<(Rank, Use)>> {
        for symbol in symbols {
            self.note_near(symbol)?;
        }
        let mut sites = Sites {
            all: true,
            ..Sites::default()
        };
        self.look(nodes, &mut sites)?;
        self.near.left = sites.near_left;
        self.near.late = self.sources.expired() || self.near.only;
        let mut found = Vec::new();
        for site in sites.found {
            let certain = !site.weak && site.hits.iter().any(|(_, certain)| *certain);
            let path = self.defs.path(site.file)?;
            let away = !symbols.iter().any(|symbol| symbol.file.id == site.file);
            let distance = match certain {
                true => (false, false),
                false => self.distance(site.file)?,
            };
            let rank = (!certain, site.weak, distance, away, path, site.line);
            found.push((rank, site));
        }
        found.sort_by(|(a, one), (b, other)| a.cmp(b).then_with(|| one.link.cmp(&other.link)));
        Ok(found)
    }

    /// The type of the method whose places were looked for, when every file
    /// naming it was read and judged, or how many were not in the time added.
    pub(super) fn type_read(&self) -> Option<(String, u64)> {
        let (near, reads) = (&self.near, self.sources.reads);
        let left = near.left.filter(|left| *left == 0 || near.only)?;
        let told = !near.untyped && reads.unreadable + reads.refused + reads.partly == 0;
        let name = near.types.last().filter(|_| told)?;
        Some((name.clone(), left as u64))
    }

    /// Whether the files judged so far are all that can use the script
    /// function in `targets`: it stands in another, or its module does not
    /// export it, and its file does not hand it on.
    pub(super) fn kept(&mut self, targets: &[Node], sites: &Sites) -> Result<bool> {
        let [Node::Symbol(id)] = *targets else {
            return Ok(false);
        };
        let def = self.defs.get(id)?;
        let passes = |used: &Use| used.link == Link::Passes;
        let handed = sites.untied > 0 || sites.found.iter().any(passes);
        if handed || !sites.all || !script(def.grammar) || def.exported != 0 || def.member() {
            return Ok(false);
        }
        if let Some(parent) = def.parent {
            return Ok(self.defs.get(parent)?.function());
        }
        let source = self.sources.get(def.file)?;
        Ok(source.is_some_and(|source| source.imports().next().is_some()))
    }

    fn note_near(&mut self, symbol: &SymbolRef) -> Result<()> {
        let def = self.defs.get(symbol.id)?;
        let mut select = self
            .snapshot
            .connection()
            .prepare_cached("SELECT file FROM imp WHERE target_file=?1")?;
        for file in select.query_map([def.file], |row| row.get(0))? {
            self.near.files.insert(file?);
        }
        if let Some(owner) = &def.owner {
            let named = self.holding(&[token_of(&owner.name)], &def.path)?;
            self.near.files.extend(named);
            self.near.types.push(owner.name.clone());
            self.near.types.dedup();
        }
        self.near.untyped |= def.owner.is_none();
        self.near.files.insert(def.file);
        self.near.homes.push(Rc::clone(&def.path));
        Ok(())
    }

    /// How unlikely `file` is to use what is asked about: whether it cannot
    /// name it, then whether it shares no folder or package with it.
    pub(super) fn distance(&mut self, file: i64) -> Result<(bool, bool)> {
        let path = self.defs.path(file)?;
        let shares =
            |home: &Rc<str>| dir_of(home) == dir_of(&path) || package_of(home) == package_of(&path);
        let named = self.near.files.contains(&file);
        Ok((!named, !self.near.homes.iter().any(shares)))
    }

    /// The import statements that bring a target into `source` as `name`.
    pub(super) fn imported(
        &mut self,
        source: &Rc<Source>,
        name: &str,
        sought: &Sought,
        out: &mut Vec<Use>,
    ) -> Result<()> {
        for (start, statement) in source.imports() {
            let mut from = 0;
            while let Some(found) = statement.get(from..).and_then(|rest| find_word(rest, name)) {
                let at = from + found;
                from = at + name.len();
                let rest = statement.get(from..).unwrap_or("");
                if source.grammar == Grammar::Rust && rest.starts_with("::") {
                    // `use name::Other;` names a module.
                    self.meant.insert((source.id, start + at));
                    continue;
                }
                let other = renamed_to(statement, from);
                let local = if other.is_empty() { name } else { other };
                let (hits, open, known) = self.brought(source, name, local, sought)?;
                if known && !open {
                    self.meant.insert((source.id, start + at));
                }
                if hits.is_empty() && !open {
                    continue;
                }
                let (from, line) = self.caller_at(source, start + at);
                let passes = ["pub", "export"]
                    .iter()
                    .any(|word| statement.starts_with(word));
                out.push(Use {
                    from,
                    file: source.id,
                    at: start + at,
                    line,
                    link: Link::Passes,
                    kind: match passes {
                        true => ReferenceKind::Export,
                        false => ReferenceKind::Import,
                    },
                    weak: hits.is_empty(),
                    hits: hits.into_iter().map(|id| (id, true)).collect(),
                    choices: 1,
                });
            }
        }
        Ok(())
    }

    /// The targets an import of `name` in `source` binds to `local`, whether
    /// it may bind others, as nothing says what the name is, and whether
    /// either tells what it does.
    fn brought(
        &mut self,
        source: &Rc<Source>,
        name: &str,
        local: &str,
        sought: &Sought,
    ) -> Result<(Vec<i64>, bool, bool)> {
        let mut bound = self.bound(source.id, local)?.to_vec();
        if let Some(imports) = self.imports_of(source.id)? {
            bound.extend_from_slice(imports.exported(local));
        }
        let mut found = self.follow(&bound)?;
        if bound.is_empty() {
            // `export { name }` passes on what the file itself declares.
            let named = self.defs.named(name)?;
            found.extend(only(&named, |def| def.file == source.id));
        }
        let named = |bound: &Bound| matches!(bound, Bound::Name { .. } | Bound::Default { .. });
        let open = found.is_empty() && bound.iter().all(named);
        let module = !bound.is_empty() && !bound.contains(&Bound::Outside);
        let ids = found.iter().map(|def| def.id);
        let hits = ids.filter(|id| sought.targets.contains(id)).collect();
        Ok((hits, open, open || module || !found.is_empty()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::{
        fixture::{Repo, TestResult},
        target::{Resolved, Target, resolve_in},
    };
    use std::time::Duration;

    #[test]
    fn uses_found_after_the_clock_ran_out_are_all_possible() -> TestResult {
        let repo = Repo::build(&[
            (
                "src/save.ts",
                "export function save(n: number) { return n; }\n",
            ),
            (
                "src/app.ts",
                "import { save } from './save';\nsave(1);\nconst kept = save;\n",
            ),
        ])?;
        let reader = repo.reader()?;
        let snapshot = reader.snapshot()?;
        let wanted = Target::Symbol("save".into());
        let Resolved::Symbols { symbols, .. } = resolve_in(&snapshot, &wanted)? else {
            return Err("save must resolve".into());
        };
        let (early, late) = (
            Budget::start(Duration::ZERO),
            Budget::start(Duration::from_secs(30)),
        );
        let lines = |found: &Uses<'_>| -> Vec<(u32, bool)> {
            let lines = found.lines.iter();
            lines.map(|used| (used.line, used.certain)).collect()
        };
        let found = uses(&snapshot, &repo.root, &symbols, (&late, &late, &late))?;
        assert_eq!(lines(&found), [(1, true), (2, true), (3, true)]);
        let found = uses(&snapshot, &repo.root, &symbols, (&early, &late, &early))?;
        assert_eq!(lines(&found), [(1, false), (2, false), (3, false)]);
        Ok(())
    }
}
