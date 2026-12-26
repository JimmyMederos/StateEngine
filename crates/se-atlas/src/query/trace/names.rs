//! The other names a function goes by. An import or a re-export can rename
//! it, and a script's default export is called whatever its importer likes,
//! so its callers need not hold the name it is declared with.
use super::{
    defs::{Def, script},
    resolve::Code,
    text::{byte_before, ident_byte, word_end},
};
use crate::index::{
    Result,
    extract::{Grammar, reexport::ReexportSpec},
};
use std::collections::HashSet;

/// A name `file` gives a function another name for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Alias {
    pub name: String,
    pub file: i64,
    /// Other files can import it under this name too.
    pub passed_on: bool,
}

/// Every `name as other` in one import statement, comments and strings
/// blank, and whether the file passes the other name on.
pub(super) fn renames(
    grammar: Grammar,
    path: &str,
    statement: &str,
    name: &str,
) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for (at, _) in statement.match_indices(name) {
        let other = renamed_to(statement, at + name.len());
        let plain = other.is_empty() || other == "_" || other == name;
        if plain || ident_byte(byte_before(statement, at)) {
            continue;
        }
        let passed_on = match grammar {
            Grammar::Rust => statement.trim_start().starts_with("pub"),
            Grammar::Python => path.ends_with("__init__.py"),
            _ => statement.trim_start().starts_with("export"),
        };
        out.push((other.to_owned(), passed_on));
    }
    out
}

/// The name after `as` at `end`, where the one it replaces ends; or empty.
pub(super) fn renamed_to(statement: &str, end: usize) -> &str {
    let rest = statement.get(end..).unwrap_or("").trim_start();
    let to = rest.strip_prefix("as").unwrap_or("");
    let name = to.trim_start();
    match name.len() < to.len() {
        true => name.get(..word_end(name, 0)).unwrap_or(""),
        false => "",
    }
}

impl Code<'_> {
    /// What the files importing the default export of `def`'s file call it.
    pub(super) fn default_names(&mut self, def: &Def) -> Result<Vec<Alias>> {
        if def.exported & 2 == 0 || !script(def.grammar) {
            return Ok(Vec::new());
        }
        let mut select = self.snapshot.connection().prepare_cached(
            "SELECT file, reexport, reexport_names FROM imp WHERE target_file=?1",
        )?;
        let mut out = Vec::new();
        // Files that offer it as theirs, or in a namespace of theirs.
        let mut open = vec![(def.file, false)];
        let mut seen = HashSet::from([(def.file, false)]);
        while let Some((home, inside)) = open.pop().filter(|_| !self.sources.expired()) {
            let rows = select.query_map([home], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })?;
            let mut next = Vec::new();
            for row in rows {
                let (file, reexport, names) = row?;
                let spec = ReexportSpec::decode(reexport, names.as_deref());
                let default = |(name, _): &&(String, String)| name == "default";
                let locals = spec.import_aliases.iter().filter(default);
                let imported = spec.import_defaults.iter().chain(locals.map(|(_, to)| to));
                let mut add = |name: &str, passed_on| {
                    let name = name.to_owned();
                    out.push(Alias {
                        name,
                        file,
                        passed_on,
                    });
                };
                imported.for_each(|name| add(name, false));
                // `module.default(..)`.
                if inside || !spec.import_namespaces.is_empty() || spec.dynamic_default {
                    add("default", false);
                }
                for (_, to) in spec.bindings.iter().filter(default) {
                    match to.as_str() {
                        "default" => next.push((file, false)),
                        to => add(to, true),
                    }
                }
                next.extend((!spec.namespaces.is_empty()).then_some((file, true)));
            }
            open.extend(next.into_iter().filter(|home| seen.insert(*home)));
        }
        out.retain(|alias| alias.name != def.name);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::renames;
    use crate::index::extract::Grammar;

    #[test]
    fn a_rename_is_passed_on_only_when_the_statement_says_so() {
        let of = |grammar, statement| renames(grammar, "src/b", statement, "load");
        let named = |name: &str, passed_on| vec![(name.to_owned(), passed_on)];
        assert_eq!(
            of(Grammar::Rust, "use a::load as mine;"),
            named("mine", false)
        );
        assert_eq!(
            of(Grammar::Rust, "pub use a::{reload as r, load as fetch};"),
            named("fetch", true)
        );
        assert_eq!(
            of(Grammar::TypeScript, "import { load as mine } from ''"),
            named("mine", false)
        );
        assert_eq!(
            of(Grammar::TypeScript, "export { load as fetch } from ''"),
            named("fetch", true)
        );
        assert_eq!(of(Grammar::Rust, "use a::load as _;"), []);
    }
}
