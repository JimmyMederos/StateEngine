//! Declarations a call can reach, read from the index by name or by id.
use super::text::{byte_at, close_of, generic_end, ident_byte, pieces, skip_ws, word_before};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind, covers::is_test_path, display_name, find_word, flags},
    store::ReadSnapshot,
};
use crate::query::{
    made::{Judge, settled},
    target::MEMBER_KINDS,
};
use rusqlite::{OptionalExtension, Row};
use std::{collections::HashMap, rc::Rc};

/// Declarations of one name judged for a call to it.
const MAX_NAMED: i64 = 4_096;
/// Stored signatures are cut at 120 bytes; one near that may miss its end.
const WHOLE_SIG: usize = 116;

/// The type (or trait, class, interface) a method is declared in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Owner {
    pub name: String,
    pub kind: SymbolKind,
    /// The declaration header, such as `impl Trait for Type` or
    /// `class Child(Base)`.
    pub sig: String,
}

impl Owner {
    /// The trait an `impl Trait for Type` block implements.
    pub fn implements(&self) -> Option<&str> {
        if self.kind != SymbolKind::Impl {
            return None;
        }
        let at = find_word(&self.sig, "for")?;
        let (name, _) = type_head_before(self.sig.get(..at)?);
        (!name.is_empty()).then_some(name)
    }
}

/// The last path segment of the type ending `text`, generics aside.
fn type_head_before(text: &str) -> (&str, usize) {
    let mut end = text.trim_end().len();
    if text[..end].ends_with('>') {
        end = super::text::generic_start(text, end - 1).unwrap_or(end);
    }
    word_before(text, end)
}

/// One declaration with what choosing between same-named ones needs.
#[derive(Clone, Debug)]
pub(super) struct Def {
    pub id: i64,
    pub file: i64,
    pub path: Rc<str>,
    pub grammar: Grammar,
    pub key: Vec<u8>,
    pub name: String,
    pub kind: SymbolKind,
    pub line: u32,
    pub end_line: u32,
    pub sig: String,
    /// `sym.exported`: 1 named export, 2 a JS/TS default export.
    pub exported: i64,
    pub parent: Option<i64>,
    /// The enclosing declaration's name, whatever its kind.
    pub scope: Option<String>,
    pub owner: Option<Owner>,
    pub in_test_file: bool,
}

impl Def {
    /// A function or method, whose body runs when it is called.
    pub fn function(&self) -> bool {
        super::source::runs(self.kind)
    }

    /// Whether a call written `name(` can mean it: a function, a class whose
    /// constructor runs, or a script constant holding a function.
    pub fn callable(&self) -> bool {
        let class = matches!(self.kind, SymbolKind::Class | SymbolKind::Struct);
        let held = matches!(self.kind, SymbolKind::Const | SymbolKind::Variable);
        self.function()
            || (class && !matches!(self.grammar, Grammar::Rust | Grammar::C | Grammar::Go))
            || (held && (script(self.grammar) || self.grammar == Grammar::Python))
    }

    /// Whether code of its own runs under it: a function's body, a class's
    /// or a constant's initial values.
    pub fn runs_code(&self) -> bool {
        self.callable() || matches!(self.kind, SymbolKind::Const | SymbolKind::Variable)
    }

    pub fn is_type(&self) -> bool {
        matches!(
            self.kind,
            SymbolKind::Struct
                | SymbolKind::Enum
                | SymbolKind::Interface
                | SymbolKind::Class
                | SymbolKind::Type
        )
    }

    /// Whether a Rust file does not offer it to the files that hold it.
    pub fn keeps_private(&self) -> bool {
        const LEADS: &[&str] = &[
            "fn ", "async ", "unsafe ", "extern ", "const ", "static ", "struct ", "enum ",
            "trait ", "type ",
        ];
        let sig = self.sig.trim_start();
        self.grammar == Grammar::Rust && LEADS.iter().any(|lead| sig.starts_with(lead))
    }

    /// `Owner::name`, or the plain name of a free function.
    pub fn shown(&self) -> String {
        match &self.owner {
            Some(owner) if matches!(self.grammar, Grammar::Rust | Grammar::Cpp) => {
                format!("{}::{}", owner.name, self.name)
            }
            Some(owner) => format!("{}.{}", owner.name, self.name),
            None => self.name.clone(),
        }
    }

    /// The parameter list as declared, when the stored signature holds all
    /// of it.
    pub fn parameters(&self) -> Option<&str> {
        parameters(&self.sig, &self.name)
    }

    /// Whether only the lower-case form of its name is known: the stored
    /// signature ends before the name does.
    pub fn folded(&self) -> bool {
        cut_short(&self.sig) && find_word(&self.sig, &self.name).is_none()
    }

    /// Whether a value can call it: it has an owner, or takes `self` where a
    /// macro has yet to name the owner.
    pub fn member(&self) -> bool {
        let taken = |list: &str| list.split(',').next().is_some_and(takes_self);
        self.owner.is_some()
            || (self.grammar == Grammar::Rust && self.parameters().is_some_and(taken))
    }

    /// Whether a Rust method takes no `self`, so only a path can call it.
    pub fn associated(&self) -> bool {
        self.grammar == Grammar::Rust
            && self.owner.is_some()
            && opening(&self.sig, &self.name).is_some_and(|open| {
                let first = self.sig[open + 1..].split([',', ')']).next();
                !takes_self(first.unwrap_or(""))
            })
    }

    /// Whether a call passing `count` arguments can mean this declaration.
    /// One whose parameters are not all known accepts any count.
    pub fn accepts(&self, count: usize, through_path: bool) -> bool {
        if !self.function() || self.kind == SymbolKind::Macro {
            return true;
        }
        let Some(list) = self.parameters() else {
            return true;
        };
        let mut params = pieces(list);
        let receiver = params.first().is_some_and(|first| match self.grammar {
            Grammar::Rust => takes_self(first),
            Grammar::Python => {
                self.owner.is_some() && matches!(leading_name(first), "self" | "cls" | "mcs")
            }
            _ => false,
        });
        let rust = self.grammar == Grammar::Rust;
        if receiver && !(through_path && rust) {
            params.remove(0);
        }
        if rust {
            return params.len() == count;
        }
        if overloaded(self.grammar) {
            return self.fits_overload(&params, count);
        }
        if self.grammar != Grammar::Python && !script(self.grammar) {
            return true;
        }
        let open_ended = params
            .iter()
            .any(|param| param.trim().starts_with('*') || param.trim().starts_with("..."));
        open_ended || count <= params.len()
    }

    /// The same where functions are told apart by what they take.
    fn fits_overload(&self, params: &[&str], count: usize) -> bool {
        let most = params.len();
        let open_ended = params.iter().any(|param| {
            let param = param.trim();
            param.contains("...") || param.starts_with("params ") || param.starts_with("vararg ")
        });
        if open_ended {
            return count + 1 >= most;
        }
        // C++ writes default values in the header alone, a C# extension's
        // first parameter is its receiver, and Kotlin takes a last lambda
        // outside the brackets.
        let spared = match self.grammar {
            Grammar::Cpp => most,
            Grammar::CSharp => usize::from(
                params
                    .first()
                    .is_some_and(|p| p.trim().starts_with("this ")),
            ),
            Grammar::Kotlin => 1,
            _ => 0,
        };
        let given = params.iter().filter(|param| param.contains('=')).count();
        count <= most && count + given + spared >= most
    }

    /// Whether its declared parameters are exactly `count`.
    pub fn takes_exactly(&self, count: usize) -> bool {
        self.parameters().is_some_and(|list| {
            let params = pieces(list);
            let none = matches!(params.as_slice(), [only] if only.trim() == "void");
            count == if none { 0 } else { params.len() }
        })
    }
}

/// The declarations of `defs` that `keep` accepts.
pub(super) fn only(defs: &[Rc<Def>], keep: impl Fn(&Def) -> bool) -> Vec<Rc<Def>> {
    defs.iter().filter(|def| keep(def)).cloned().collect()
}

/// Languages that tell functions of one name apart by what they take.
pub(super) fn overloaded(grammar: Grammar) -> bool {
    matches!(
        grammar,
        Grammar::Java | Grammar::CSharp | Grammar::Cpp | Grammar::Kotlin
    )
}

pub(super) fn script(grammar: Grammar) -> bool {
    matches!(grammar, Grammar::TypeScript | Grammar::JavaScript)
}

fn takes_self(param: &str) -> bool {
    let name = param.split(':').next().unwrap_or("");
    find_word(name, "self").is_some()
}

fn leading_name(param: &str) -> &str {
    let param = param.trim();
    param.get(..super::text::word_end(param, 0)).unwrap_or("")
}

/// Where the parameter list of `name` opens in its declaration `text`.
pub(super) fn opening(text: &str, name: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(found) = find_word(text.get(from..)?, name) {
        let end = from + found + name.len();
        let mut at = skip_ws(text, end);
        // `name = async (..) =>`, `name = function (..)`, `name: T = (..) =>`.
        if byte_at(text, at) == b'=' || byte_at(text, at) == b':' {
            at = text[at..].find('(').map(|open| at + open)?;
        }
        if byte_at(text, at) == b'<' {
            at = skip_ws(text, generic_end(text, at)?);
        }
        if byte_at(text, at) == b'(' {
            return Some(at);
        }
        from = end;
    }
    None
}

fn parameters<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    let open = opening(text, name)?;
    text.get(open + 1..close_of(text, open)?)
}

/// The type a declaration's header says it returns, as written. `None` when
/// it names none.
pub(super) fn returned<'t>(grammar: Grammar, header: &'t str, name: &str) -> Option<&'t str> {
    let after = close_of(header, opening(header, name)?)? + 1;
    let rest = header.get(after..)?;
    let trimmed = rest.trim_start();
    let text = match grammar {
        Grammar::Rust | Grammar::Python => trimmed.strip_prefix("->")?,
        Grammar::TypeScript | Grammar::JavaScript | Grammar::Kotlin => trimmed.strip_prefix(':')?,
        Grammar::Go => trimmed,
        _ => return None,
    };
    let end = match grammar {
        Grammar::Rust => cut(text, &["{", ";", " where "]),
        Grammar::Python => cut(text, &[":"]),
        Grammar::Kotlin => cut(text, &["{", "="]),
        Grammar::Go => cut(text, &["{"]),
        _ => cut(text, &["=>", "{", ";"]),
    };
    let text = text[..end].trim();
    (!text.is_empty()).then_some(text)
}

/// The first of `ends` outside brackets, or all of `text`.
fn cut(text: &str, ends: &[&str]) -> usize {
    ends.iter()
        .filter_map(|end| super::text::top_level(text, end))
        .min()
        .unwrap_or(text.len())
}

/// Declarations met so far, each read once.
pub(super) struct Defs<'a> {
    snapshot: &'a ReadSnapshot<'a>,
    by_id: HashMap<i64, Rc<Def>>,
    by_name: HashMap<String, Rc<[Rc<Def>]>>,
    paths: HashMap<i64, (Rc<str>, u32)>,
    judge: Judge,
}

const COLUMNS: &str = "SELECT s.id, s.file, s.key, v.tok, s.sig, s.kind, s.line, s.end_line,
    s.exported, s.parent, pv.tok, p.sig, p.kind, f.path, f.flags, s.accuracy
    FROM sym s JOIN vocab v ON v.id = s.name JOIN files f ON f.id = s.file
    LEFT JOIN sym p ON p.id = s.parent LEFT JOIN vocab pv ON pv.id = p.name";

impl<'a> Defs<'a> {
    pub fn new(snapshot: &'a ReadSnapshot<'a>) -> Self {
        Self {
            snapshot,
            by_id: HashMap::new(),
            by_name: HashMap::new(),
            paths: HashMap::new(),
            judge: Judge::default(),
        }
    }

    pub fn get(&mut self, id: i64) -> Result<Rc<Def>> {
        if let Some(known) = self.by_id.get(&id) {
            return Ok(Rc::clone(known));
        }
        let sql = format!("{COLUMNS} WHERE s.id=?1");
        let def = self
            .snapshot
            .connection()
            .prepare_cached(&sql)?
            .query_row([id], def_row)?;
        Ok(self.keep(def))
    }

    /// Every declaration spelled exactly `name`, by path then line. A name
    /// passed to a macro is one only if the macro declares it.
    pub fn named(&mut self, name: &str) -> Result<Rc<[Rc<Def>]>> {
        if let Some(known) = self.by_name.get(name) {
            return Ok(Rc::clone(known));
        }
        let mut found = Vec::new();
        if let Some(token) = self.snapshot.token_id(&name.to_lowercase())? {
            let sql = format!(
                "{COLUMNS} WHERE s.name=?1 AND COALESCE(s.kind, 0) NOT IN {MEMBER_KINDS}
                 ORDER BY f.path, s.line, s.id LIMIT ?2"
            );
            let mut select = self.snapshot.connection().prepare_cached(&sql)?;
            let rows = select.query_map([token, MAX_NAMED], |row| {
                Ok((def_row(row)?, row.get::<_, Option<i64>>(15)?))
            })?;
            for row in rows {
                let (mut def, accuracy) = row?;
                let place = matches!(
                    def.kind,
                    SymbolKind::Impl | SymbolKind::Module | SymbolKind::Namespace
                );
                let same = def.name == name || def.folded() && def.name == name.to_lowercase();
                if !same || place {
                    continue;
                }
                if def.folded() {
                    name.clone_into(&mut def.name);
                }
                let stored = (def.kind.code(), Some(def.sig.as_str()), accuracy);
                let conn = self.snapshot.connection();
                let made = settled(&mut self.judge, conn, &def.path, stored)?;
                let Some(kind) = made.and_then(SymbolKind::from_code) else {
                    continue;
                };
                def.kind = kind;
                if !kind.is_member() {
                    found.push(def);
                }
            }
        }
        let found: Rc<[Rc<Def>]> = found.into_iter().map(|def| self.keep(def)).collect();
        self.by_name.insert(name.to_owned(), Rc::clone(&found));
        Ok(found)
    }

    /// The declarations nested directly in `parent`, and in every other block
    /// that adds to the same type.
    pub fn members(&mut self, of: &Def) -> Result<Vec<Rc<Def>>> {
        let sql = "(s.parent=?1 OR s.parent IN (
               SELECT o.id FROM sym o WHERE o.name=(SELECT name FROM sym WHERE id=?1) AND o.kind=?2))
             AND COALESCE(s.accuracy, 0) < 16 ORDER BY f.path, s.line, s.id";
        let mut found = self.select(sql, [of.id, SymbolKind::Impl.code()])?;
        found.retain(|def| def.function() && def.grammar == of.grammar);
        Ok(found)
    }

    /// What in a file runs code, in order.
    pub fn code_of(&mut self, file: i64) -> Result<Vec<Rc<Def>>> {
        let sql = "s.file=?1 AND COALESCE(s.accuracy, 0) < 16 ORDER BY s.line, s.id";
        let mut found = self.select(sql, [file])?;
        found.retain(|def| def.runs_code());
        Ok(found)
    }

    fn select(&mut self, wanted: &str, given: impl rusqlite::Params) -> Result<Vec<Rc<Def>>> {
        let sql = format!("{COLUMNS} WHERE {wanted}");
        let mut select = self.snapshot.connection().prepare_cached(&sql)?;
        let rows = select.query_map(given, def_row)?;
        let found: Vec<Def> = rows.collect::<rusqlite::Result<_>>()?;
        Ok(found.into_iter().map(|def| self.keep(def)).collect())
    }

    pub fn file_at(&self, path: &str) -> Result<Option<i64>> {
        Ok(self
            .snapshot
            .connection()
            .prepare_cached("SELECT id FROM files WHERE path=?1")?
            .query_row([path], |row| row.get(0))
            .optional()?)
    }

    pub fn path(&mut self, file: i64) -> Result<Rc<str>> {
        Ok(self.file(file)?.0)
    }

    /// What the index says of how it read the file.
    pub fn flags(&mut self, file: i64) -> Result<u32> {
        Ok(self.file(file)?.1)
    }

    fn file(&mut self, file: i64) -> Result<(Rc<str>, u32)> {
        if let Some((path, flags)) = self.paths.get(&file) {
            return Ok((Rc::clone(path), *flags));
        }
        // An index being built links to files it does not hold yet.
        let (path, flags): (String, Option<u32>) = self
            .snapshot
            .connection()
            .prepare_cached("SELECT path, flags FROM files WHERE id=?1")?
            .query_row([file], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?
            .unwrap_or_default();
        let found: (Rc<str>, u32) = (Rc::from(path), flags.unwrap_or(0));
        self.paths.insert(file, (Rc::clone(&found.0), found.1));
        Ok(found)
    }

    fn keep(&mut self, def: Def) -> Rc<Def> {
        Rc::clone(self.by_id.entry(def.id).or_insert_with(|| Rc::new(def)))
    }
}

/// Whether everything in the file is test code. A Rust file that only holds
/// a test among its code is flagged too, and is not one.
pub(super) fn test_file(bits: Option<u32>, path: &str) -> bool {
    bits.unwrap_or(0) & flags::TEST != 0 && (!path.ends_with(".rs") || is_test_path(path))
}

fn def_row(row: &Row<'_>) -> rusqlite::Result<Def> {
    let (lower, sig): (String, Option<String>) = (row.get(3)?, row.get(4)?);
    let kind = |code: Option<i64>| code.and_then(SymbolKind::from_code);
    let path: String = row.get(13)?;
    let grammar = Grammar::detect(&path).base();
    let name = display_name(sig.as_deref(), &lower);
    let sig = sig.unwrap_or_default();
    let parent_name: Option<String> = row.get(10)?;
    let parent_sig: Option<String> = row.get(11)?;
    let parent_kind = kind(row.get(12)?);
    let scope = parent_name.map(|lower| display_name(parent_sig.as_deref(), &lower));
    let owner = match (&scope, parent_kind) {
        (Some(scope), Some(kind)) if holds_methods(kind) => Some(Owner {
            name: scope.clone(),
            kind,
            sig: parent_sig.unwrap_or_default(),
        }),
        // A C++ namespace holds methods whose class is named before them.
        (Some(_), _) if grammar != Grammar::Cpp => None,
        _ => outside_owner(grammar, &sig, &name),
    };
    Ok(Def {
        id: row.get(0)?,
        file: row.get(1)?,
        key: row.get(2)?,
        kind: kind(row.get(5)?).unwrap_or(SymbolKind::Item),
        line: row.get::<_, Option<u32>>(6)?.unwrap_or(0),
        end_line: row.get::<_, Option<u32>>(7)?.unwrap_or(0),
        exported: row.get::<_, Option<i64>>(8)?.unwrap_or(0),
        parent: row.get(9)?,
        in_test_file: test_file(row.get(14)?, &path),
        path: Rc::from(path),
        grammar,
        name,
        sig,
        scope,
        owner,
    })
}

fn holds_methods(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Class
            | SymbolKind::Struct
            | SymbolKind::Interface
            | SymbolKind::Impl
            | SymbolKind::Enum
            | SymbolKind::Type
    )
}

/// The type a method names outside its block: a Go receiver
/// `func (s *Store) save()` or a C++ `Store::save()`.
fn outside_owner(grammar: Grammar, sig: &str, name: &str) -> Option<Owner> {
    let owner = match grammar {
        Grammar::Go => {
            let receiver = sig.strip_prefix("func")?.trim_start();
            receiver.starts_with('(').then_some(())?;
            let list = receiver.get(1..close_of(receiver, 0)?)?;
            let list = list.split('[').next().unwrap_or(list);
            word_before(list, list.len()).0
        }
        Grammar::Cpp => {
            let at = find_word(sig, name)?;
            word_before(sig, sig[..at].strip_suffix("::")?.len()).0
        }
        _ => return None,
    };
    owner.bytes().next().filter(|b| ident_byte(*b))?;
    Some(Owner {
        name: owner.to_owned(),
        kind: SymbolKind::Struct,
        sig: String::new(),
    })
}

/// Whether the stored signature may be cut before its end.
pub(super) fn cut_short(sig: &str) -> bool {
    sig.len() >= WHOLE_SIG
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_give_their_parameters_and_return_type() {
        for (grammar, header, name, params, back) in [
            (
                Grammar::Rust,
                "pub fn open<T: Into<P>>(root: T, n: usize) -> Result<Self> {",
                "open",
                2,
                Some("Result<Self>"),
            ),
            (Grammar::Rust, "fn run(&self)", "run", 1, None),
            (
                Grammar::Python,
                "async def load(self, key: str = 'a') -> Row:",
                "load",
                2,
                Some("Row"),
            ),
            (
                Grammar::TypeScript,
                "export const save = async (doc: Doc): Promise<Row> =>",
                "save",
                1,
                Some("Promise<Row>"),
            ),
            (
                Grammar::Go,
                "func (s *Store) Save(row Row) (*Row, error) {",
                "Save",
                1,
                Some("(*Row, error)"),
            ),
        ] {
            let list = parameters(header, name).unwrap_or("?");
            assert_eq!(pieces(list).len(), params, "{header}");
            assert_eq!(returned(grammar, header, name), back, "{header}");
        }
    }

    #[test]
    fn a_method_declared_outside_its_type_names_its_owner() {
        let owner = |grammar, sig, name| outside_owner(grammar, sig, name).map(|o| o.name);
        let go = "func (s *Store) Save(row Row) error";
        assert_eq!(owner(Grammar::Go, go, "Save").as_deref(), Some("Store"));
        assert_eq!(owner(Grammar::Go, "func Save(row Row)", "Save"), None);
        let cpp = "void Store::save(int n)";
        assert_eq!(owner(Grammar::Cpp, cpp, "save").as_deref(), Some("Store"));
    }
}
