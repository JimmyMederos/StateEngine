//! Every line that uses a function, for an answer about the function itself:
//! its calls, the places that name or import it, and those that only might
//! mean it, which are told apart and never dropped in silence.
use super::{
    Reads,
    calls::{MANY, Node, Sites, Sought, Use, could_mean, kind, link, token_of},
    defs::{only, script},
    imports::Bound,
    names::renamed_to,
    resolve::{Code, package_of},
    site::uses_of,
    source::Source,
    symbol_ends,
    text::{byte_before, trim_back},
    understood,
};
use crate::{
    index::{
        Result,
        custody::IndexSourceRoot,
        extract::{Grammar, SymbolKind, find_word, find_words, lex, same_family},
        store::ReadSnapshot,
    },
    query::{
        SymbolRef, dir_of,
        refs::{EnclosingSymbol, RefLine},
    },
    search::{Budget, hit_text},
};
use se_types::code::{ReferenceKind, TraceLink as Link};
use std::{
    collections::{BTreeSet, HashSet},
    rc::Rc,
};

/// One line that uses the functions asked about, or may.
pub(crate) struct Used {
    pub path: Rc<str>,
    pub line: u32,
    pub kind: ReferenceKind,
    /// Scope, an import or the receiver's type settles it.
    pub certain: bool,
    /// The files declaring what it can mean, among those asked about.
    pub reaches: BTreeSet<Rc<str>>,
    /// Where it stands in which file, and in which function.
    place: (i64, usize, Node),
}

/// The uses found, with what was read to find them.
pub(crate) struct Uses<'a> {
    pub lines: Vec<Used>,
    pub reads: Reads,
    /// Time ran out before every line was judged.
    pub late: bool,
    /// The type of the method asked about, once every file naming it was read.
    pub type_read: Option<(String, u64)>,
    /// How many lines say the name with nothing to tie them to it or to show
    /// that they mean something else; any that may use it where no code outside
    /// tests is certain to.
    pub untied: usize,
    /// What [`said`] counts, when no code outside tests uses it.
    pub said: usize,
    code: Code<'a>,
}

/// Where a use ranks in an answer: whether it is unsettled, no more than its
/// name, tied to nothing, how far its file is, and its place.
pub(super) type Rank = (bool, bool, bool, (bool, bool), bool, Rc<str>, u32);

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
    let mut places = code.places(&nodes, symbols, last)?;
    let settled = code.near.left == Some(0) || places.iter().any(|(rank, _)| !rank.0);
    if code.near.late && !settled && !more.expired() {
        // Anew: nothing worked out as time ran out may be built on.
        code = Code::new(snapshot, root, more);
        code.near.only = true;
        places = code.places(&nodes, symbols, last)?;
    }
    // A line that does several things is told once, by the surest of them.
    let mut seen = BTreeSet::new();
    places.retain(|(_, site)| seen.insert((site.file, site.line)));
    let untied = places.iter().filter(|(rank, _)| rank.2).count();
    let mut lines = Vec::new();
    for ((unsettled, .., path, line), site) in places {
        let mut reaches = BTreeSet::new();
        for (target, _) in &site.hits {
            reaches.insert(Rc::clone(&code.defs.get(*target)?.path));
        }
        lines.push(Used {
            path,
            line,
            kind: site.kind,
            certain: !unsettled,
            reaches,
            place: (site.file, site.at, site.from),
        });
    }
    let mut out = Uses {
        lines,
        untied,
        reads: code.sources.reads,
        late: code.near.late,
        type_read: code.type_read(),
        said: 0,
        code,
    };
    out.reads.unread += usize::from(out.code.cut);
    if out.untied == 0 && !out.settled()? {
        out.untied = out.lines.iter().filter(|used| !used.certain).count();
        if out.untied == 0 {
            let (said, cut) = said(snapshot, root, symbols, last)?;
            (out.said, out.late) = (said, out.late || cut);
        }
    }
    Ok(out)
}

/// How many lines hold the name of `symbols` where no code uses it, though
/// something may find it by that name: in a string, a template or settings,
/// or as a parameter, which a test framework fills by its name. Also whether
/// files were left out, for want of time or as too many.
pub(crate) fn said(
    snapshot: &ReadSnapshot<'_>,
    root: &IndexSourceRoot,
    symbols: &[SymbolRef],
    budget: &Budget,
) -> Result<(usize, bool)> {
    let mut code = Code::new(snapshot, root, budget);
    let Some((name, home)) = symbols.first().map(|s| (&*s.name, &*s.file.path)) else {
        return Ok((0, false));
    };
    let Some(token) = snapshot.token_id(&token_of(name))? else {
        return Ok((0, false));
    };
    let mut lines = 0;
    let files = snapshot.read_postings(token)?;
    for (at, &(file, _)) in files.iter().enumerate() {
        if lines >= MANY {
            break;
        }
        // Thousands of files may hold a common word, few of them spelled so.
        if at % MANY == 0 {
            let some = files.iter().skip(at).take(MANY);
            let some = some.map(|(file, _)| (*file, vec![name.to_owned()]));
            code.sources.load_for(some, &|_, _, _| true)?;
        }
        if !code.sources.writes(file, name) {
            continue;
        }
        let path = code.defs.path(file)?;
        let language = Grammar::detect(&path);
        // Prose tells of a function without using it.
        if matches!(language, Grammar::Markdown | Grammar::Text) {
            continue;
        }
        let Some(source) = code.sources.get(file)? else {
            continue;
        };
        let settings = matches!(
            language,
            Grammar::Listed(_) | Grammar::Toml | Grammar::Json | Grammar::Yaml
        ) && !same_family(&path, home);
        let (told, text) = (
            lex::mask_comments_for(language, source.raw()),
            source.masked(),
        );
        let mut found = find_words(&told, name, true);
        found.retain(|&(at, end)| {
            let quoted = text.get(at..end) != Some(name);
            let listed = matches!(byte_before(text, trim_back(text, at)), b'(' | b',');
            settings || quoted || listed && code.is_bound_at(&source, at, name)
        });
        found.dedup_by_key(|(at, _)| source.line_of(*at));
        lines += found.len();
    }
    Ok((lines, lines < MANY && code.sources.reads.unread > 0))
}

impl Uses<'_> {
    /// Whether a line outside tests is certain to use it.
    fn settled(&mut self) -> Result<bool> {
        for used in self.lines.iter().filter(|used| used.certain) {
            if !told(&mut self.code, used)?.0 {
                return Ok(true);
            }
        }
        Ok(false)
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
    let (file, at, from) = used.place;
    let source = code.sources.get(file)?;
    let text = source.as_ref().map(|source| {
        let column = at.saturating_sub(source.start_of(used.line));
        hit_text(source.line(used.line), column)
    });
    let text = text.unwrap_or_default();
    let Node::Symbol(id) = from else {
        return Ok((source.is_some_and(|source| source.test), text, None));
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
    /// has only the name, and the nearer files before the others. Once the
    /// clock ran out nothing more is settled, and what is left is a
    /// possibility until `last`.
    pub(super) fn places(
        &mut self,
        nodes: &[Node],
        symbols: &[SymbolRef],
        last: &'a Budget,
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
        if self.sources.expired() || self.near.only {
            self.sources.go_on(last);
            self.holders.clear();
            (sites.late, self.near.late) = (true, true);
            self.look(nodes, &mut sites)?;
        }
        let tied = sites.found.len();
        let mut found = Vec::new();
        for (at, site) in sites.found.into_iter().chain(sites.untied).enumerate() {
            let certain = !site.weak && site.hits.iter().any(|(_, certain)| *certain);
            let path = self.defs.path(site.file)?;
            let away = !symbols.iter().any(|symbol| symbol.file.id == site.file);
            let distance = match certain {
                true => (false, false),
                false => self.distance(site.file)?,
            };
            let rank = (
                !certain,
                site.weak,
                at >= tied,
                distance,
                away,
                path,
                site.line,
            );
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
        let mut places = sites.found.iter().chain(&sites.untied);
        let handed = places.any(|used| used.link == Link::Passes);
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
    /// The places of those known to bring in something are dropped from the
    /// second of `out`.
    pub(super) fn imported(
        &mut self,
        source: &Rc<Source>,
        name: &str,
        sought: &Sought,
        out: (&mut Vec<Use>, &mut BTreeSet<usize>),
    ) -> Result<()> {
        for (start, statement) in source.imports() {
            let mut from = 0;
            while let Some(found) = statement.get(from..).and_then(|rest| find_word(rest, name)) {
                let at = from + found;
                from = at + name.len();
                let rest = statement.get(from..).unwrap_or("");
                if source.grammar == Grammar::Rust && rest.starts_with("::") {
                    // `use name::Other;` names a module.
                    out.1.remove(&(start + at));
                    continue;
                }
                let other = renamed_to(statement, from);
                let local = if other.is_empty() { name } else { other };
                let (hits, open, known) = self.brought(source, name, local, sought)?;
                if known {
                    out.1.remove(&(start + at));
                }
                if hits.is_empty() && !open {
                    continue;
                }
                let (from, line) = self.caller_at(source, start + at);
                let passes = ["pub", "export"]
                    .iter()
                    .any(|word| statement.starts_with(word));
                out.0.push(Use {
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

    /// The places of `source` that may use a target, with no time to tell.
    pub(super) fn unjudged(&self, source: &Source, name: &str, sought: &Sought, sites: &mut Sites) {
        let places = uses_of(source, name, self.sources.budget());
        let places =
            places.filter(|site| could_mean(source.grammar, source.masked(), site, sought));
        sites.found.extend(places.map(|site| {
            let (from, line) = self.caller_at(source, site.at);
            Use {
                from,
                file: source.id,
                at: site.at,
                line,
                link: link(site.how),
                kind: kind(site.how),
                hits: Vec::new(),
                choices: 0,
                weak: true,
            }
        }));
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
        assert_eq!(lines(&found), [(2, false), (3, false)]);
        Ok(())
    }
}
