//! What starts a function when no code in the repository does: the program,
//! a test runner, a framework that registered it, or a trait it implements
//! for someone else.
use super::{
    defs::Def,
    resolve::{Code, MAX_AROUND},
    source::Source,
    text::{word_before, word_end},
};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind},
};
use se_types::code::TraceRole as Role;
use std::rc::Rc;

/// Lines above a declaration read for its attributes.
const MAX_ABOVE: u32 = 24;
const MAX_REASON: usize = 80;

/// Attributes and decorators that change how a function is built, not who
/// calls it.
const NOT_CALLERS: &str = "allow warn deny expect cfg cfg_attr inline must_use doc derive deprecated \
    cold track_caller instrument tracing automatically_derived target_feature async_trait \
    non_exhaustive repr serde property staticmethod classmethod abstractmethod abc overload \
    cached_property lru_cache cache wraps functools contextmanager asynccontextmanager dataclass \
    override final setter getter deleter typing Override Deprecated SuppressWarnings Nullable \
    NonNull Inject recursive_repr singledispatch contextlib types coroutine unique";

impl Code<'_> {
    /// Why `def` may run without any caller found, strongest reason first.
    pub fn role(&mut self, def: &Def) -> Result<Option<Role>> {
        let written = self.marks(def)?;
        if tests(def, &written) {
            return Ok(Some(Role::Test));
        }
        if def.name == "main" && def.owner.is_none() && def.scope.is_none() {
            return Ok(Some(Role::Main));
        }
        let registered = written.into_iter().find(|mark| {
            let end = word_end(mark, 0);
            let name = mark.get(..end).unwrap_or("");
            let last = mark.split('(').next().unwrap_or("");
            let last = last.rsplit(['.', ':']).next().unwrap_or("");
            !name.is_empty()
                && !NOT_CALLERS
                    .split_ascii_whitespace()
                    .any(|known| known == name || known == last)
        });
        if let Some(mark) = registered {
            return Ok(Some(Role::Registered(mark)));
        }
        if let Some(outside) = self.outside_interface(def)? {
            return Ok(Some(Role::Implements(outside)));
        }
        Ok((def.exported != 0).then_some(Role::Exported))
    }

    fn marks(&mut self, def: &Def) -> Result<Vec<String>> {
        let source = self.sources.get(def.file)?;
        let marks = source.as_deref().map(|source| attributes(source, def));
        Ok(marks.unwrap_or_default())
    }

    /// Whether `def` or a declaration around it is test code.
    pub(super) fn in_test(&mut self, mut def: Rc<Def>) -> Result<bool> {
        for _ in 0..MAX_AROUND {
            let marks = self.marks(&def)?;
            match def.parent {
                _ if tests(&def, &marks) => return Ok(true),
                Some(parent) => def = self.defs.get(parent)?,
                None => break,
            }
        }
        Ok(false)
    }

    fn outside_interface(&mut self, def: &Def) -> Result<Option<String>> {
        if def.grammar == Grammar::Python {
            let special = def.owner.is_some()
                && def.name.len() > 4
                && def.name.starts_with("__")
                && def.name.ends_with("__");
            return Ok(special.then(|| "Python's data model".to_owned()));
        }
        let Some(name) = def.owner.as_ref().and_then(|owner| owner.implements()) else {
            return Ok(None);
        };
        let known = self
            .defs
            .named(name)?
            .iter()
            .any(|def| def.kind == SymbolKind::Interface);
        Ok((!known).then(|| name.to_owned()))
    }
}

/// Whether `def` is test code by its file, its module or what is written
/// above it.
fn tests(def: &Def, marks: &[String]) -> bool {
    let module = matches!(def.scope.as_deref(), Some("tests" | "test"));
    def.in_test_file || module || marked_test(def, marks)
}

/// Whether a test runner calls `def` for what is written above it.
fn marked_test(def: &Def, written: &[String]) -> bool {
    let marks = written.iter().any(|mark| {
        let name = mark.split(['(', '[']).next().unwrap_or(mark);
        let mut parts = name.split(['.', ':']);
        parts.any(|part| matches!(part, "test" | "rstest" | "Test" | "test_case"))
    });
    marks || def.kind == SymbolKind::Test
}

/// Whether `line` stands in the test `def`. One is often named after what it
/// calls, and none calls itself.
pub(super) fn inside_test(source: &Source, def: &Def, line: u32) -> bool {
    (def.line..=def.end_line).contains(&line) && marked_test(def, &attributes(source, def))
}

/// The attributes or decorators right above a declaration, brackets and
/// marks dropped, each cut to a line.
fn attributes(source: &Source, def: &Def) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = def.line;
    let lowest = def.line.saturating_sub(MAX_ABOVE).max(1);
    while line > lowest {
        line -= 1;
        let text = source.line(line).trim();
        let mark = match def.grammar {
            Grammar::Rust => text
                .strip_prefix("#[")
                .map(|rest| rest.strip_suffix(']').unwrap_or(rest)),
            _ => text.strip_prefix('@'),
        };
        if let Some(mark) = mark {
            let cut = mark.floor_char_boundary(MAX_REASON);
            out.push(mark[..cut].to_owned());
            continue;
        }
        let comment = text.starts_with("//") || text.starts_with('#') || text.starts_with('*');
        // An attribute's own arguments may run over several lines.
        let inside = text.ends_with([',', '(', ')', ']', '[']) && !text.contains('{');
        if text.is_empty() || !(comment || inside) {
            break;
        }
    }
    out
}

/// Whether a Python file runs code of its own when started as a program.
pub(super) fn runs_as_program(source: &Source) -> bool {
    source.grammar == Grammar::Python
        && source.masked().contains("__name__")
        && source
            .masked()
            .match_indices("__name__")
            .any(|(at, _)| word_before(source.masked(), at).0 == "if")
}
