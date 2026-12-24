//! Every line that uses a function, for an answer about the function itself:
//! its calls, the places that name or import it, and those that only might
//! mean it, which are told apart and never dropped in silence.
use super::{
    Reads,
    calls::{Node, Sites, Sought, Use, could_mean, kind, link},
    defs::only,
    imports::Bound,
    names::renamed_to,
    resolve::Code,
    site::uses_of,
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
    query::SymbolRef,
    search::{Budget, hit_text},
};
use se_types::code::{ReferenceKind, TraceLink as Link};
use std::{collections::BTreeSet, rc::Rc};

/// One line that uses the functions asked about, or may.
pub(crate) struct Used {
    pub path: Rc<str>,
    pub line: u32,
    pub text: String,
    pub kind: ReferenceKind,
    /// The key and name of the function the line stands in.
    pub within: Option<(Vec<u8>, String)>,
    pub in_test: bool,
    /// Scope, an import or the receiver's type settles it.
    pub certain: bool,
    /// The files declaring what it can mean, among those asked about.
    pub reaches: BTreeSet<Rc<str>>,
}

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

/// The lines that use `symbols`: the settled ones first, those of the
/// defining files ahead, then the ones that may, the likelier before what
/// has only the name. Past `clock` nothing more is settled, and what is left
/// is listed as a possibility until `last`.
pub(crate) fn uses<'a>(
    snapshot: &'a ReadSnapshot<'a>,
    root: &'a IndexSourceRoot,
    symbols: &[SymbolRef],
    (clock, last): (&'a Budget, &'a Budget),
) -> Result<(Vec<Used>, Reads)> {
    let mut code = Code::new(snapshot, root, clock);
    let mut nodes = Vec::new();
    symbol_ends(&mut code, symbols, &mut nodes)?;
    let mut sites = Sites {
        all: true,
        ..Sites::default()
    };
    code.look(&nodes, &mut sites)?;
    if clock.expired() {
        code.sources.go_on(last);
        code.holders.clear();
        sites.late = true;
        code.look(&nodes, &mut sites)?;
    }
    let mut found = Vec::new();
    for site in sites.found {
        let certain = !site.weak && site.hits.iter().any(|(_, certain)| *certain);
        let path = code.defs.path(site.file)?;
        let away = !symbols.iter().any(|symbol| symbol.file.id == site.file);
        found.push(((!certain, site.weak, away, path, site.line), site));
    }
    // A line that does several things is told once, by the surest of them.
    found.sort_by(|(a, one), (b, other)| a.cmp(b).then_with(|| one.link.cmp(&other.link)));
    let mut seen = BTreeSet::new();
    found.retain(|(_, site)| seen.insert((site.file, site.line)));
    let mut out = Vec::new();
    for ((unsettled, _, _, path, line), site) in found {
        let Some(source) = code.sources.get(site.file)? else {
            continue;
        };
        let mut reaches = BTreeSet::new();
        for (target, _) in &site.hits {
            reaches.insert(Rc::clone(&code.defs.get(*target)?.path));
        }
        let (within, in_test) = match site.from {
            Node::Symbol(id) => {
                let def = code.defs.get(id)?;
                let within = (def.key.clone(), def.shown());
                (Some(within), code.in_test(def)?)
            }
            Node::File(_) => (None, source.test),
        };
        let column = site.at.saturating_sub(source.start_of(line));
        out.push(Used {
            path,
            line,
            text: hit_text(source.line(line), column),
            kind: site.kind,
            within,
            in_test,
            certain: !unsettled,
            reaches,
        });
    }
    let mut reads = code.sources.reads;
    reads.unread += usize::from(code.cut);
    Ok((out, reads))
}

impl Code<'_> {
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
                let other = renamed_to(statement, from);
                let local = if other.is_empty() { name } else { other };
                let (hits, open) = self.brought(source, name, local, sought)?;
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

    /// The targets an import of `name` in `source` binds to `local`, and
    /// whether it may bind others: nothing says what the name is.
    fn brought(
        &mut self,
        source: &Rc<Source>,
        name: &str,
        local: &str,
        sought: &Sought,
    ) -> Result<(Vec<i64>, bool)> {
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
        let ids = found.iter().map(|def| def.id);
        let hits = ids.filter(|id| sought.targets.contains(id)).collect();
        Ok((hits, open))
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
        let lines = |used: &[Used]| -> Vec<(u32, bool)> {
            used.iter().map(|used| (used.line, used.certain)).collect()
        };
        let (found, _) = uses(&snapshot, &repo.root, &symbols, (&late, &late))?;
        assert_eq!(lines(&found), [(1, true), (2, true), (3, true)]);
        let (found, _) = uses(&snapshot, &repo.root, &symbols, (&early, &late))?;
        assert_eq!(lines(&found), [(2, false), (3, false)]);
        Ok(())
    }
}
