//! Exported symbol bindings, edge decoding, and token-posting matchers.
use crate::index::{
    Result,
    extract::{
        SymbolKind,
        declared::{display_name, file_module_segments, norm_segment},
        go,
        imports::python::submodule,
        reexport::{ReexportSpec, is_rust_module_reexport, rust_module_stem},
        tokens,
    },
    store::ReadSnapshot,
};
use crate::query::cached_postings;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// How an importer file can reference a target symbol reached directly or
/// through re-export barrels.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SymbolMatch {
    /// Identifier spelling to look up and scan in the importer file.
    pub scan: String,
    /// Namespace or container identifier that must also appear in the importer file.
    pub required_namespace: Option<String>,
    /// True when `required_namespace` is a module namespace (`import * as ns`,
    /// `export * as ns`, `use m as ns`) that must directly qualify `scan`.
    pub qualifier_only: bool,
}

impl SymbolMatch {
    fn new(scan: impl Into<String>, ns: Option<String>, qualifier_only: bool) -> Self {
        Self {
            scan: scan.into(),
            required_namespace: ns,
            qualifier_only,
        }
    }

    pub fn direct(name: impl Into<String>) -> Self {
        Self::new(name, None, false)
    }

    pub fn namespaced(namespace: impl Into<String>, member: impl Into<String>) -> Self {
        Self::new(member, Some(namespace.into()), false)
    }

    pub fn namespace_member(namespace: impl Into<String>, member: impl Into<String>) -> Self {
        Self::new(member, Some(namespace.into()), true)
    }

    pub fn encoded_scan(&self) -> String {
        if self.qualifier_only
            && let Some(ns) = &self.required_namespace
            && !self.scan.starts_with('.')
        {
            return format!(":{ns}:{}", self.scan);
        }
        self.scan.clone()
    }
}

pub(crate) fn symbol_match_present(
    snapshot: &ReadSnapshot<'_>,
    cache: &mut HashMap<String, HashSet<i64>>,
    file: i64,
    m: &SymbolMatch,
) -> Result<bool> {
    if m.qualifier_only
        && let Some(ns) = &m.required_namespace
        && !m.scan.starts_with('.')
    {
        let qualified = format!(".{ns}.{}", m.scan);
        if qualified.len() <= tokens::MAX_TOKEN_BYTES {
            return Ok(cached_postings(snapshot, cache, &qualified)?.contains(&file));
        }
    }
    if let Some(ns) = &m.required_namespace
        && !cached_postings(snapshot, cache, ns)?.contains(&file)
    {
        return Ok(false);
    }
    Ok(cached_postings(snapshot, cache, &m.scan)?.contains(&file))
}

/// Return the `(SymbolMatch, chain)` entries from `match_chains` whose required
/// tokens are present in `file`.
pub(crate) fn matched_symbol_entries<'a>(
    snapshot: &ReadSnapshot<'_>,
    cache: &mut HashMap<String, HashSet<i64>>,
    file: i64,
    match_chains: &'a BTreeMap<SymbolMatch, Vec<i64>>,
) -> Result<Vec<(&'a SymbolMatch, &'a [i64])>> {
    let mut out = Vec::new();
    for (m, chain) in match_chains {
        if symbol_match_present(snapshot, cache, file, m)? {
            out.push((m, chain.as_slice()));
        }
    }
    Ok(out)
}

/// Return the matching scan names from `matches` that `file` actually holds in
/// its token postings.
pub(crate) fn matched_scan_names(
    snapshot: &ReadSnapshot<'_>,
    cache: &mut HashMap<String, HashSet<i64>>,
    file: i64,
    matches: &BTreeSet<SymbolMatch>,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for m in matches {
        if symbol_match_present(snapshot, cache, file, m)? {
            out.push(m.encoded_scan());
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Normalized `::` qualifiers valid for one importer reached via `chain` and
/// `matches`, including the name it imports a crate root by, which no path tells.
pub(crate) fn match_qualifiers<'a>(
    snapshot: &ReadSnapshot<'_>,
    matches: impl IntoIterator<Item = &'a SymbolMatch>,
    chain: &[i64],
) -> Result<HashSet<String>> {
    let mut quals = HashSet::new();
    for m in matches {
        if let Some(ns) = &m.required_namespace {
            quals.insert(norm_segment(ns));
        }
    }
    if chain.len() > 2 {
        let mut path_of = snapshot
            .connection()
            .prepare_cached("SELECT path FROM files WHERE id=?1")?;
        for &barrel_id in &chain[1..chain.len() - 1] {
            let path: String = path_of.query_row([barrel_id], |row| row.get(0))?;
            quals.extend(file_module_segments(&path).into_iter().map(norm_segment));
        }
    }
    if let [.., supplier, importer] = *chain {
        let mut spelled = snapshot.connection().prepare_cached(
            "SELECT i.spelling FROM imp i JOIN files f ON f.id = i.target_file
             WHERE i.file=?1 AND i.target_file=?2
               AND (f.path = 'lib.rs' OR f.path LIKE '%/lib.rs')",
        )?;
        for spelling in spelled.query_map([importer, supplier], |row| row.get::<_, String>(0))? {
            let spelling = spelling?;
            let name = spelling.split("::").next().unwrap_or_default();
            if !matches!(name, "" | "crate" | "self" | "super") && !name.starts_with("mod ") {
                quals.insert(norm_segment(name));
            }
        }
    }
    Ok(quals)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum ExportedBinding {
    Direct {
        name: String,
        is_default: bool,
    },
    Namespaced {
        namespace: String,
        member: String,
        nested: bool,
    },
    MemberOf {
        container: String,
        member: String,
    },
}

pub(super) struct EdgeBindings<'a> {
    spec: ReexportSpec,
    /// What an import takes the file itself by, as a module.
    module: Option<&'a str>,
    go_pkg: Option<&'a str>,
    is_reexport: bool,
    rust_reexport_mod: bool,
}

impl<'a> EdgeBindings<'a> {
    pub(super) fn decode(
        current_path: &'a str,
        go_pkg: Option<&'a str>,
        spelling: &str,
        is_reexport: bool,
        raw_names: Option<&str>,
    ) -> Self {
        let spec = ReexportSpec::decode(is_reexport, raw_names);
        let rust = rust_module_stem(current_path).filter(|stem| {
            let suffix = format!("::{stem}");
            let doubled = format!("::{stem}::{stem}");
            spelling.ends_with(&suffix) && !spelling.ends_with(&doubled)
        });
        let module = rust.or_else(|| submodule(current_path, spelling));
        let rust_reexport_mod =
            is_reexport && is_rust_module_reexport(current_path, spelling, &spec.bindings);
        Self {
            spec,
            module,
            go_pkg,
            is_reexport,
            rust_reexport_mod,
        }
    }

    fn local_names<'s>(&'s self, source: &'s str, include_ns_passthrough: bool) -> Vec<&'s str> {
        let (mut out, mut renamed, mut kept_direct, mut has_module) =
            (Vec::new(), false, false, false);
        let push_unique = |out: &mut Vec<&'s str>, name: &'s str| {
            if !out.contains(&name) {
                out.push(name);
            }
        };
        for (src, local) in &self.spec.import_aliases {
            if self.module == Some(src.as_str()) {
                has_module = true;
            } else if src == source {
                if local == source {
                    kept_direct = true;
                } else {
                    renamed = true;
                    push_unique(&mut out, local.as_str());
                }
            }
        }
        if kept_direct
            || (self.spec.import_wildcard && !renamed)
            || (include_ns_passthrough
                && (has_module
                    || !self.spec.import_namespaces.is_empty()
                    || self.spec.import_pkg_default.is_present()))
        {
            push_unique(&mut out, source);
        }
        if self.is_reexport {
            if self.spec.wildcard || self.rust_reexport_mod {
                push_unique(&mut out, source);
            }
            for (src, alias) in &self.spec.bindings {
                if src == source {
                    push_unique(&mut out, source);
                    if alias != "default" {
                        push_unique(&mut out, alias.as_str());
                    }
                }
            }
        }
        out
    }
}

impl EdgeBindings<'_> {
    pub(super) fn consumer_matches(
        &self,
        state: &ExportedBinding,
        spelling: &str,
    ) -> Vec<SymbolMatch> {
        match state {
            ExportedBinding::Direct {
                name,
                is_default: false,
            } => {
                let mut out: Vec<SymbolMatch> = self
                    .local_names(name, false)
                    .into_iter()
                    .map(SymbolMatch::direct)
                    .collect();
                for (src, local) in &self.spec.import_aliases {
                    if self.module == Some(src.as_str()) {
                        out.push(SymbolMatch::namespace_member(local.clone(), name.clone()));
                    }
                }
                out.extend(
                    self.spec
                        .import_namespaces
                        .iter()
                        .map(|ns| SymbolMatch::namespace_member(ns.clone(), name.clone())),
                );
                if self.spec.import_pkg_default.is_present()
                    && let Some(pkg) = self.go_pkg.or_else(|| go::default_pkg_segment(spelling))
                {
                    let m = SymbolMatch::namespace_member(pkg.to_owned(), name.clone());
                    if !out.contains(&m) {
                        out.push(m);
                    }
                }
                out
            }
            ExportedBinding::Direct {
                is_default: true, ..
            } => {
                let mut out: Vec<SymbolMatch> = self
                    .spec
                    .import_defaults
                    .iter()
                    .cloned()
                    .map(SymbolMatch::direct)
                    .collect();
                out.extend(
                    self.spec
                        .import_namespaces
                        .iter()
                        .map(|ns| SymbolMatch::direct(format!(".{ns}.default"))),
                );
                if self.spec.dynamic_default {
                    out.push(SymbolMatch::direct(format!(".={spelling}")));
                }
                out
            }
            ExportedBinding::Namespaced {
                namespace,
                member,
                nested,
            } => self
                .local_names(namespace, true)
                .into_iter()
                .map(|local| {
                    if member == ".default" {
                        SymbolMatch::direct(format!(".{local}.default"))
                    } else if !*nested {
                        SymbolMatch::namespace_member(local.to_owned(), member.clone())
                    } else {
                        SymbolMatch::namespaced(local.to_owned(), member.clone())
                    }
                })
                .collect(),
            ExportedBinding::MemberOf { container, member } => self
                .local_names(container, true)
                .into_iter()
                .map(|local| SymbolMatch::namespaced(local.to_owned(), member.clone()))
                .collect(),
        }
    }

    pub(super) fn forward(&self, state: &ExportedBinding) -> Vec<ExportedBinding> {
        if !self.spec.has_reexport() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let passthrough = self.spec.wildcard || self.rust_reexport_mod;
        match state {
            ExportedBinding::Direct { name, is_default } => {
                if passthrough && !*is_default {
                    out.push(ExportedBinding::Direct {
                        name: name.clone(),
                        is_default: false,
                    });
                }
                for (src, alias) in &self.spec.bindings {
                    if (!*is_default && src == name) || (*is_default && src == "default") {
                        let next_name = if alias == "default" { name } else { alias };
                        out.push(ExportedBinding::Direct {
                            name: next_name.clone(),
                            is_default: alias == "default",
                        });
                    }
                }
                let member = if *is_default {
                    ".default"
                } else {
                    name.as_str()
                };
                for ns in &self.spec.namespaces {
                    out.push(ExportedBinding::Namespaced {
                        namespace: ns.clone(),
                        member: member.to_owned(),
                        nested: false,
                    });
                }
            }
            ExportedBinding::Namespaced {
                namespace: owner,
                member,
                ..
            }
            | ExportedBinding::MemberOf {
                container: owner,
                member,
            } => {
                let ns_nested = match state {
                    ExportedBinding::Namespaced { nested, .. } => Some(*nested),
                    _ => None,
                };
                if passthrough {
                    out.push(state.clone());
                }
                for (src, alias) in &self.spec.bindings {
                    if src == owner {
                        out.push(match ns_nested {
                            Some(nested) => ExportedBinding::Namespaced {
                                namespace: alias.clone(),
                                member: member.clone(),
                                nested,
                            },
                            None => ExportedBinding::MemberOf {
                                container: alias.clone(),
                                member: member.clone(),
                            },
                        });
                    }
                }
                let next_member = if ns_nested.is_some() && member == ".default" {
                    format!(".{owner}.default")
                } else {
                    member.clone()
                };
                for ns in &self.spec.namespaces {
                    out.push(ExportedBinding::Namespaced {
                        namespace: ns.clone(),
                        member: next_member.clone(),
                        nested: true,
                    });
                }
            }
        }
        out
    }
}

pub(super) fn initial_bindings(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    symbol: &str,
) -> Result<Vec<ExportedBinding>> {
    let lower = symbol.to_lowercase();
    let (named, default): (i64, i64) = snapshot.connection().query_row(
        "SELECT COALESCE(MAX(s.exported & 1), 0), COALESCE(MAX(s.exported & 2), 0)
         FROM sym s JOIN vocab v ON v.id = s.name
         WHERE s.file = ?1 AND v.tok = ?2",
        rusqlite::params![target, lower],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut out = Vec::new();
    if named != 0 || default == 0 {
        out.push(ExportedBinding::Direct {
            name: symbol.to_owned(),
            is_default: symbol == "default",
        });
    }
    if default != 0 {
        let binding = ExportedBinding::Direct {
            name: symbol.to_owned(),
            is_default: true,
        };
        if !out.contains(&binding) {
            out.push(binding);
        }
    }
    for container in containers(snapshot, target, symbol, &lower)? {
        let binding = ExportedBinding::MemberOf {
            container,
            member: symbol.to_owned(),
        };
        if !out.contains(&binding) {
            out.push(binding);
        }
    }
    Ok(out)
}

/// The types in `target` that hold a symbol spelled `symbol`. A field or enum
/// value that shares a declaration's exact name is not what an answer about
/// the declaration follows, and `Absent` is not `absent`.
fn containers(
    snapshot: &ReadSnapshot<'_>,
    target: i64,
    symbol: &str,
    lower: &str,
) -> Result<Vec<String>> {
    let mut select = snapshot.connection().prepare_cached(
        "SELECT s.kind, s.sig, p.sig, pv.tok
         FROM sym s JOIN vocab v ON v.id = s.name
         LEFT JOIN sym p ON p.id = s.parent LEFT JOIN vocab pv ON pv.id = p.name
         WHERE s.file = ?1 AND v.tok = ?2",
    )?;
    let rows = select.query_map(rusqlite::params![target, lower], |row| {
        let kind = row.get::<_, Option<i64>>(0)?;
        let sig: Option<String> = row.get(1)?;
        let parent_sig: Option<String> = row.get(2)?;
        let parent: Option<String> = row.get(3)?;
        let member = kind
            .and_then(SymbolKind::from_code)
            .is_some_and(SymbolKind::is_member);
        let exact = display_name(sig.as_deref(), lower) == symbol;
        let container = parent.map(|lower| display_name(parent_sig.as_deref(), &lower));
        Ok((exact, member, container))
    })?;
    let mut found: Vec<(bool, bool, Option<String>)> = rows.collect::<rusqlite::Result<_>>()?;
    if found.iter().any(|(exact, _, _)| *exact) {
        found.retain(|(exact, _, _)| *exact);
    }
    if found.iter().any(|(_, member, _)| !member) {
        found.retain(|(_, member, _)| !member);
    }
    let mut out: Vec<String> = Vec::new();
    for container in found.into_iter().filter_map(|(_, _, container)| container) {
        if !container.is_empty() && container != symbol && !out.contains(&container) {
            out.push(container);
        }
    }
    Ok(out)
}
