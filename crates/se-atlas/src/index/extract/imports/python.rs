//! What a Python file imports, and the name each import goes by there.
use super::ImportCollector;
use crate::index::extract::{ImportKind, reexport::ReexportSpec};

pub(super) fn imports(masked: &str, out: &mut ImportCollector) {
    let lines = logical_lines(masked);
    for line in lines.iter().flat_map(|line| line.split(';')) {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                let (module, local) = name_as(item);
                // `a.b.name` is known by what stands right before the name.
                let local = local.rsplit('.').next().unwrap_or(local);
                out.push(module.to_owned(), ImportKind::Import, module_as(local));
            }
        } else if let Some(rest) = line.strip_prefix("from ") {
            let Some((module, names)) = rest.split_once(" import ") else {
                continue;
            };
            let module = module.trim();
            if module == "__future__" {
                continue;
            }
            let relative = module.trim_start_matches('.').is_empty();
            for item in names.trim_matches(['(', ')', ' ']).split(',') {
                let (name, local) = name_as(item);
                if name == "*" && !relative {
                    out.push_plain(module.to_owned(), ImportKind::Import, false);
                } else if !name.is_empty() && name != "*" {
                    // `from . import name` takes a module beside this one, or
                    // a name of the package.
                    let (spelling, mut spec) = match relative {
                        true => (format!("{module}{name}"), module_as(local)),
                        false => (module.to_owned(), ReexportSpec::default()),
                    };
                    let names = (name.to_owned(), local.to_owned());
                    spec.import_aliases.push(names);
                    out.push(spelling, ImportKind::Import, spec);
                }
            }
        }
    }
}

/// The name `from spelling import name` takes the module at `path` by, unless
/// `spelling` names that file itself.
pub(crate) fn submodule<'p>(path: &'p str, spelling: &str) -> Option<&'p str> {
    let module = path.strip_suffix(".py")?;
    let module = module.strip_suffix("/__init__").unwrap_or(module);
    let (package, name) = module.rsplit_once('/')?;
    let spelled = spelling.trim_start_matches('.').replace('.', "/");
    let above = package.strip_suffix(&spelled)?;
    (spelled.is_empty() || above.is_empty() || above.ends_with('/')).then_some(name)
}

/// `name as local`; without the second it is known by its own.
fn name_as(item: &str) -> (&str, &str) {
    let (name, local) = item.split_once(" as ").unwrap_or((item, item));
    (name.trim(), local.trim())
}

fn module_as(local: &str) -> ReexportSpec {
    ReexportSpec {
        import_namespaces: vec![local.to_owned()],
        ..ReexportSpec::default()
    }
}

/// Physical lines joined while brackets are open or a backslash continues.
fn logical_lines(masked: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    for line in masked.lines() {
        let trimmed = line.trim_end();
        depth += trimmed.bytes().fold(0, |sum, b| match b {
            b'(' | b'[' | b'{' => sum + 1,
            b')' | b']' | b'}' => sum - 1,
            _ => sum,
        });
        current.push_str(trimmed.trim_end_matches('\\'));
        current.push(' ');
        if depth <= 0 && !trimmed.ends_with('\\') {
            out.push(std::mem::take(&mut current));
            depth = 0;
        }
    }
    out.push(current);
    out
}
