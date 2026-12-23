//! What the receiver of a member call is, read from the code around it: the
//! enclosing type for `self`, a parameter's or field's written type, the
//! type a constructor or a declared return type gives. Only what is written
//! counts. Anything else is unknown, and the caller treats it as such.
use super::{
    bindings::Binding,
    defs::{Def, cut_short, returned, script},
    imports::Bound,
    patterns::{MAX_ARMS, matched, opener},
    resolve::{Code, last_name, nested},
    site::{Form, How, Site},
    source::Source,
    text::{
        byte_before, generic_start, ident_byte, open_of, pieces, top_level, trim_back, word_before,
        word_end,
    },
    written::{
        OUT, SAME, Value, WRAPS, Written, content, head, head_path, listed, mentions_self, plain,
    },
};
use crate::index::{
    Result,
    extract::{Grammar, SymbolKind},
};
use std::{collections::HashSet, rc::Rc};

/// What stands before the dot of a member use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Receiver {
    /// A value of the type so named in that file.
    Type(TypeName),
    /// The classes above the enclosing one (`super`).
    Bases,
    Module(i64),
    /// A value of the so named type of another Rust crate, which has the
    /// methods a trait here gives it.
    Foreign(String),
    /// A value of a type, or a module, the index does not hold.
    Outside,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TypeName {
    pub name: String,
    pub file: i64,
}

/// Bytes of a function looked through for its generic parameters.
const MAX_HEADER: usize = 2_000;

impl Code<'_> {
    /// What the expression ending at `end` is.
    pub(super) fn receiver(
        &mut self,
        source: &Rc<Source>,
        end: usize,
        fuel: u8,
    ) -> Result<Receiver> {
        Ok(match self.value(source, end, fuel)? {
            Value::Bases => Receiver::Bases,
            Value::Module(file) => Receiver::Module(file),
            Value::Outside => Receiver::Outside,
            Value::Unknown => Receiver::Unknown,
            Value::Written(written) => self.named_type(source, end, written, fuel)?,
        })
    }

    /// The declared type a written one names, aliases followed.
    fn named_type(
        &mut self,
        source: &Rc<Source>,
        at: usize,
        written: Written,
        fuel: u8,
    ) -> Result<Receiver> {
        let Some(path) = head_path(&written.text) else {
            return Ok(Receiver::Unknown);
        };
        let outside = |name: &str| match source.grammar {
            Grammar::Rust => Receiver::Foreign(name.to_owned()),
            _ => Receiver::Outside,
        };
        if self.outside_path(written.file, &path)? {
            return Ok(outside(last_name(&path)));
        }
        let (name, home) = self.type_at(written.file, &path)?;
        let written = Written {
            file: home,
            ..written
        };
        if name == "Self" {
            return Ok(match self.owner_at(source, at)? {
                Some(owner) => Receiver::Type(TypeName {
                    name: owner.name.clone(),
                    file: owner.file,
                }),
                None => Receiver::Unknown,
            });
        }
        // `T: Trait` names the bound's methods.
        let bound = (name.len() <= 2 || source.grammar != Grammar::Rust)
            .then(|| self.bound_of(source, at, &name))
            .flatten();
        let name = bound.unwrap_or(name);
        let here = self.defs.named(&name)?;
        let here = here
            .iter()
            .any(|def| def.file == written.file && def.is_type());
        let imported = match here {
            true => Rc::from([]),
            false => self.bound(written.file, &name)?,
        };
        for bound in imported.iter() {
            match bound {
                Bound::Name { file, name } => {
                    return Ok(Receiver::Type(TypeName {
                        name: name.clone(),
                        file: *file,
                    }));
                }
                Bound::Default { file } => {
                    let found = self.passed_on(*file, "default")?;
                    if let Some(def) = found.first() {
                        return Ok(Receiver::Type(TypeName {
                            name: def.name.clone(),
                            file: def.file,
                        }));
                    }
                }
                Bound::Outside => return Ok(outside(&name)),
                Bound::Module { .. } => {}
            }
        }
        let types = self.types_named(&name, written.file)?;
        let Some(first) = types.first() else {
            // `T` stands for whatever type it is given.
            if is_parameter(&name) {
                return Ok(Receiver::Unknown);
            }
            let namespace =
                script(source.grammar) && self.namespace(written.file, &name)?.is_some();
            return Ok(match namespace {
                true => Receiver::Type(TypeName {
                    name,
                    file: written.file,
                }),
                false => outside(&name),
            });
        };
        if first.kind == SymbolKind::Type
            && fuel > 0
            && let Some((_, meant)) = first.sig.split_once('=')
            && head(meant).is_some_and(|meant| meant != name)
        {
            let written = Written {
                text: meant.to_owned(),
                file: first.file,
            };
            return self.named_type(source, at, written, fuel - 1);
        }
        Ok(Receiver::Type(TypeName {
            name,
            file: written.file,
        }))
    }

    /// Whether the crate, package or module before the type in `path` is one
    /// the index does not hold.
    fn outside_path(&mut self, file: i64, path: &str) -> Result<bool> {
        if let Some((above, _)) = path.rsplit_once("::") {
            let steps: Vec<&str> = above.split("::").filter(|step| !step.is_empty()).collect();
            let rust = Grammar::detect(&self.defs.path(file)?) == Grammar::Rust;
            return Ok(rust
                && self.foreign(file, &steps)?
                && self.module_at(file, &steps)?.is_empty());
        }
        let Some((above, _)) = path.rsplit_once('.') else {
            return Ok(false);
        };
        let first = above.split('.').next().unwrap_or(above);
        Ok(*self.bound(file, first)? == [Bound::Outside])
    }

    /// The first bound of a generic parameter of the enclosing function.
    pub(super) fn bound_of(&self, source: &Source, at: usize, name: &str) -> Option<String> {
        let function = source.enclosing(at)?;
        let (start, end) = source.range(function.line, function.end_line);
        let text = source.masked().get(start..end)?;
        let text = text.get(..text.floor_char_boundary(MAX_HEADER))?;
        let header = text.split(['{', ';']).next()?;
        let mut from = 0;
        while let Some(found) = crate::index::extract::find_word(header.get(from..)?, name) {
            let after = from + found + name.len();
            let rest = header.get(after..)?.trim_start();
            let bound = rest
                .strip_prefix(':')
                .or_else(|| rest.strip_prefix("extends "));
            if let Some(bound) = bound.filter(|bound| !bound.starts_with(':')) {
                let first = bound.split(['+', ',', '>', '=']).next()?;
                let first = last_name(first);
                return (!first.is_empty()).then(|| first.to_owned());
            }
            from = after;
        }
        None
    }

    /// What the expression ending at `end` gives, worked out once: a chain of
    /// calls asks for each of its links again and again.
    pub(super) fn value(&mut self, source: &Rc<Source>, end: usize, fuel: u8) -> Result<Value> {
        let Some(left) = fuel.checked_sub(1) else {
            return Ok(Value::Unknown);
        };
        let key = (source.id, end);
        if let Some((known, had, doubt)) = self.values.get(&key)
            && *had >= left
        {
            self.doubt |= *doubt;
            return Ok(known.clone());
        }
        if self.sources.expired() {
            return Ok(Value::Unknown);
        }
        // An expression that needs itself is not known.
        self.values.insert(key, (Value::Unknown, left, false));
        let before = std::mem::take(&mut self.doubt);
        let value = self.value_at(source, end, left)?;
        self.values.insert(key, (value.clone(), left, self.doubt));
        self.doubt |= before;
        Ok(value)
    }

    fn value_at(&mut self, source: &Rc<Source>, end: usize, fuel: u8) -> Result<Value> {
        let text = source.masked();
        let mut end = trim_back(text, end);
        let mut out = 0u8;
        loop {
            let head = text.get(..end).unwrap_or("");
            if head.ends_with('?') || (head.ends_with('!') && script(source.grammar)) {
                out += u8::from(source.grammar == Grammar::Rust);
                end = trim_back(text, end - 1);
            } else if let Some(rest) = head.strip_suffix(".await") {
                end = trim_back(text, rest.len());
            } else {
                break;
            }
        }
        let mut value = match byte_before(text, end) {
            b')' => self.called(source, end - 1, fuel)?,
            b'}' => match chosen(source, end - 1) {
                Some(end) => content(self.value(source, end, fuel)?),
                None => literal(source, end - 1),
            },
            b'"' | b'\'' | b'`' => Value::Outside,
            b if ident_byte(b) => self.word(source, end, fuel)?,
            _ => Value::Unknown,
        };
        for _ in 0..out {
            value = content(value);
        }
        Ok(value)
    }

    /// What the call closing at `close` gives back.
    fn called(&mut self, source: &Rc<Source>, close: usize, fuel: u8) -> Result<Value> {
        let text = source.masked();
        let Some(open) = open_of(text, close) else {
            return Ok(Value::Unknown);
        };
        let mut end = trim_back(text, open);
        if byte_before(text, end) == b'>'
            && let Some(start) = generic_start(text, end - 1)
        {
            end = start;
            if text.get(..end).is_some_and(|head| head.ends_with("::")) {
                end -= 2;
            }
        }
        let (name, start) = word_before(text, end);
        if name.is_empty() || start == end || matches!(name, "return" | "await" | "in" | "match") {
            // A parenthesised expression, perhaps with a cast in it.
            let inner = text.get(open + 1..close).unwrap_or("");
            if let Some(at) = top_level(inner, " as ") {
                return Ok(Value::Written(Written {
                    text: inner[at + 4..].to_owned(),
                    file: source.id,
                }));
            }
            return self.value(source, close, fuel);
        }
        let before = trim_back(text, start);
        let member = text
            .get(..before)
            .is_some_and(|head| head.ends_with('.') && !head.ends_with(".."));
        if !member && script(source.grammar) && matches!(name, "require" | "import") {
            return self.loaded(source, open + 1, close);
        }
        if member && listed(SAME, name) {
            return self.value(source, before - 1, fuel);
        }
        if member && listed(OUT, name) {
            return Ok(content(self.value(source, before - 1, fuel)?));
        }
        if name == "super" {
            return Ok(Value::Bases);
        }
        let form = if member {
            Form::Member {
                receiver_end: before - 1,
            }
        } else if text.get(..before).is_some_and(|head| head.ends_with("::")) {
            Form::Path
        } else {
            Form::Bare
        };
        let (word, _) = word_before(text, start);
        let how = if form == Form::Bare && word == "new" {
            How::New
        } else {
            let arguments = text.get(open + 1..close).map(|list| pieces(list).len());
            How::Call { arguments }
        };
        let site = Site {
            at: start,
            end,
            form,
            how,
        };
        let reached = self.resolve_within(source, &site, fuel)?;
        let taken = reached.certain || reached.sole;
        if let Some(def) = reached.defs.first().filter(|_| taken) {
            self.doubt |= !reached.certain;
            let def = Rc::clone(def);
            let given = self.returned_by(&def)?;
            return self.filled(source, (open, close), &def, given, fuel);
        }
        if !reached.defs.is_empty() {
            return Ok(Value::Unknown);
        }
        // What another library's value or module gives is another's too.
        if member && matches!(self.receiver(source, before - 1, fuel)?, Receiver::Outside) {
            return Ok(Value::Outside);
        }
        // `Vec::new()` or `new Map()`: a constructor names its type even when
        // no declaration of it is indexed.
        let written = match how {
            How::New => Some(name),
            _ if form == Form::Path => {
                let path = super::site::qualifiers(text, start);
                let last = path.last().copied();
                if source.grammar == Grammar::Rust
                    && let Some(wrapper) = last.filter(|last| listed(WRAPS, last))
                {
                    let held = self.value(source, close, fuel)?;
                    return Ok(match held {
                        // `Arc::clone(&held)` gives what it is given.
                        Value::Written(held) if name == "new" => Value::Written(Written {
                            text: format!("{wrapper}<{}>", held.text),
                            file: held.file,
                        }),
                        other => other,
                    });
                }
                last.filter(|last| last.starts_with(|c: char| c.is_uppercase()))
            }
            _ => None,
        };
        Ok(match written {
            Some(name) => Value::Written(Written {
                text: name.to_owned(),
                file: source.id,
            }),
            None => Value::Unknown,
        })
    }

    /// `given` with the callee's own generic parameter replaced by what the
    /// call passes for it: `fn present<T>(read: Read<T>) -> Result<T>`.
    fn filled(
        &mut self,
        source: &Rc<Source>,
        (open, close): (usize, usize),
        def: &Def,
        given: Value,
        fuel: u8,
    ) -> Result<Value> {
        let Value::Written(written) = given else {
            return Ok(given);
        };
        let Some(generic) = generic_in(def, &written.text) else {
            return Ok(Value::Written(written));
        };
        let Some(list) = def.parameters() else {
            return Ok(Value::Unknown);
        };
        let params = pieces(list);
        let own = usize::from(params.first().is_some_and(|first| first.contains("self")));
        let mut end = open + 1;
        let text = source.masked();
        let passed = pieces(text.get(open + 1..close).unwrap_or(""));
        for (param, passed) in params.iter().skip(own).zip(passed) {
            end += passed.len();
            let taken = param.split_once(':').map_or("", |(_, taken)| taken);
            if crate::index::extract::find_word(taken, &generic).is_some() {
                let mut value = self.value(source, end, fuel)?;
                if head(taken).as_deref() != Some(&generic) {
                    value = content(value);
                }
                let Value::Written(found) = value else {
                    return Ok(value);
                };
                return Ok(Value::Written(Written {
                    text: replace_word(&written.text, &generic, plain(&found.text)),
                    file: found.file,
                }));
            }
            end += 1;
        }
        Ok(Value::Unknown)
    }

    /// The type `def` gives when it is called.
    fn returned_by(&mut self, def: &Rc<Def>) -> Result<Value> {
        let written = |text: &str| {
            Value::Written(Written {
                text: text.to_owned(),
                file: def.file,
            })
        };
        if def.is_type() {
            return Ok(written(&def.name));
        }
        if !def.function() {
            return Ok(Value::Unknown);
        }
        let header = if cut_short(&def.sig) || def.grammar == Grammar::Python {
            let Some(source) = self.sources.get(def.file)? else {
                return Ok(Value::Unknown);
            };
            let start = source.start_of(def.line);
            let (_, end) = source.range(def.line, def.end_line.min(def.line + 60));
            source.masked().get(start..end).unwrap_or("").to_owned()
        } else {
            def.sig.clone()
        };
        let Some(text) = returned(def.grammar, &header, &def.name) else {
            return Ok(Value::Unknown);
        };
        Ok(match (&def.owner, mentions_self(text)) {
            (Some(owner), true) => written(&text.replace("Self", &owner.name)),
            _ => written(text),
        })
    }

    /// A name standing alone, or the field at the end of `a.b.name`.
    fn word(&mut self, source: &Rc<Source>, end: usize, fuel: u8) -> Result<Value> {
        let text = source.masked();
        let (name, start) = word_before(text, end);
        let before = trim_back(text, start);
        let head = text.get(..before).unwrap_or("");
        let member = head.ends_with('.') && !head.ends_with("..");
        // A number, unless it is the field of a tuple struct: `self.0`.
        if name.starts_with(|c: char| c.is_ascii_digit()) && !member {
            return Ok(Value::Outside);
        }
        if member {
            if source.grammar == Grammar::Python
                && let Some(whole) = dotted(text, end)
                && let Some(file) = self.imports_of(source.id)?.and_then(|i| i.module(whole))
            {
                return Ok(Value::Module(file));
            }
            return self.field(source, before - 1, name, fuel);
        }
        if head.ends_with("::") {
            // `Kind::Variant.method()` is a value of `Kind`.
            let path = super::site::qualifiers(text, start);
            let owner = path.last().copied().unwrap_or("");
            return Ok(if owner.starts_with(|c: char| c.is_uppercase()) {
                Value::Written(Written {
                    text: owner.to_owned(),
                    file: source.id,
                })
            } else {
                self.constant(source.id, name)?
            });
        }
        if matches!(name, "self" | "this" | "cls") {
            return Ok(match self.owner_at(source, start)? {
                Some(owner) => Value::Written(Written {
                    text: owner.name.clone(),
                    file: source.id,
                }),
                None => Value::Unknown,
            });
        }
        if name == "super" || name == "base" && source.grammar == Grammar::CSharp {
            return Ok(Value::Bases);
        }
        if let Some(local) = self.local(source, start, name) {
            return self.bound_value(source, &local.binding, fuel);
        }
        self.imported_value(source, start, name)
    }

    /// The module whose name stands in quotes between `from` and `to`:
    /// `require('./name')` or `import('./name')`.
    fn loaded(&mut self, source: &Rc<Source>, from: usize, to: usize) -> Result<Value> {
        let quoted = source.written(from, to).trim();
        let spelling = quoted.trim_matches(['\'', '"', '`']);
        if spelling.len() + 2 != quoted.len() {
            return Ok(Value::Unknown);
        }
        let imports = self.imports_of(source.id)?;
        Ok(
            match imports.and_then(|imports| imports.reached(spelling)) {
                Some(Some(file)) => Value::Module(file),
                Some(None) => Value::Outside,
                None => Value::Unknown,
            },
        )
    }

    fn bound_value(&mut self, source: &Rc<Source>, binding: &Binding, fuel: u8) -> Result<Value> {
        let text = source.masked();
        Ok(match *binding {
            Binding::Typed(start, end) => Value::Written(Written {
                text: text.get(start..end).unwrap_or("").to_owned(),
                file: source.id,
            }),
            Binding::Assigned(end) => self.value(source, end, fuel)?,
            Binding::Held(end) => content(self.value(source, end, fuel)?),
            Binding::Part(index, end) => match self.value(source, end, fuel)? {
                Value::Written(whole) => part_of(&whole, index),
                Value::Outside => Value::Outside,
                _ => Value::Unknown,
            },
            Binding::Taken(path, at) => self.taken_apart(source, path, at, fuel)?,
            Binding::Opaque => Value::Unknown,
        })
    }

    /// A name no function binds: an import, a class, or a file's constant.
    fn imported_value(&mut self, source: &Rc<Source>, at: usize, name: &str) -> Result<Value> {
        let as_type = |name: &str, file| {
            Value::Written(Written {
                text: name.to_owned(),
                file,
            })
        };
        let named = self.defs.named(name)?;
        let here = |def: &&Rc<Def>| def.file == source.id && def.owner.is_none();
        let mut here: Vec<Rc<Def>> = named.iter().filter(here).cloned().collect();
        if script(source.grammar) {
            // A constant of another block is not this one.
            here.retain(|def| def.is_type() || !nested(source, at, &[Rc::clone(def)]).0.is_empty());
        }
        if let Some(def) = here.first() {
            return if def.is_type() {
                Ok(as_type(name, source.id))
            } else {
                self.constant(source.id, name)
            };
        }
        if source.has_inline(name) {
            return Ok(as_type(name, source.id));
        }
        for bound in self.bound(source.id, name)?.iter() {
            let (file, real) = match bound {
                Bound::Module { file } => return Ok(Value::Module(*file)),
                Bound::Outside => return Ok(Value::Outside),
                Bound::Default { file } => (*file, "default"),
                Bound::Name { file, name } => (*file, name.as_str()),
            };
            if script(source.grammar)
                && let Some(module) = self.submodule(file, real)?
            {
                return Ok(Value::Module(module));
            }
            if script(source.grammar)
                && let Some(home) = self.namespace(file, real)?
            {
                return Ok(as_type(real, home));
            }
            let found = self.passed_on(file, real)?;
            if let Some(def) = found.first() {
                return if def.is_type() {
                    Ok(as_type(&def.name, def.file))
                } else {
                    self.constant(def.file, &def.name)
                };
            }
            // `from package import module`.
            if let Some(module) = self.submodule(file, real)? {
                return Ok(Value::Module(module));
            }
        }
        Ok(Value::Unknown)
    }

    /// The module a dotted path written in `file` names: `a.b` as imported,
    /// or a namespace and what it passes on.
    pub(super) fn dotted_module(&mut self, file: i64, path: &str) -> Result<Option<i64>> {
        if let Some(found) = self.imports_of(file)?.and_then(|i| i.module(path)) {
            return Ok(Some(found));
        }
        let mut at = file;
        for (index, step) in path.split('.').enumerate() {
            let bound = self.bound(at, step)?;
            let direct = bound.iter().find_map(|bound| match bound {
                Bound::Module { file } => Some(*file),
                _ => None,
            });
            let passed = bound.iter().find_map(|bound| match bound {
                Bound::Name { file, name } => Some((*file, name.clone())),
                _ => None,
            });
            let next = match (direct, passed) {
                (Some(file), _) => Some(file),
                (None, Some((file, name))) => self.submodule(file, &name)?,
                (None, None) if index > 0 => self.submodule(at, step)?,
                (None, None) => None,
            };
            let Some(next) = next else {
                return Ok(None);
            };
            at = next;
        }
        Ok(Some(at))
    }

    /// The module `package` declares, imports or passes on as `name`. Files
    /// that pass each other's names on are each looked in once.
    pub(super) fn submodule(&mut self, package: i64, name: &str) -> Result<Option<i64>> {
        let mut seen: HashSet<(i64, String)> = HashSet::new();
        let mut open = vec![(package, name.to_owned())];
        while let Some((package, name)) = open.pop() {
            if self.sources.expired() || !seen.insert((package, name.clone())) {
                continue;
            }
            let path = self.defs.path(package)?;
            if let Some(folder) = path.strip_suffix("__init__.py") {
                for path in [
                    format!("{folder}{name}.py"),
                    format!("{folder}{name}/__init__.py"),
                ] {
                    if let Some(file) = self.defs.file_at(&path)? {
                        return Ok(Some(file));
                    }
                }
                continue;
            }
            let Some(imports) = self.imports_of(package)? else {
                continue;
            };
            // `export * as name from`, or a namespace import passed on. What
            // it exports under the name comes before what it imports, and
            // both before what it passes on whole.
            open.extend(
                imports
                    .export_globs
                    .iter()
                    .rev()
                    .map(|from| (*from, name.clone())),
            );
            let mut bound = imports.exported(&name).to_vec();
            bound.extend_from_slice(&self.bound(package, &name)?);
            for bound in bound {
                match bound {
                    Bound::Module { file } => return Ok(Some(file)),
                    Bound::Name { file, name } if file != package => {
                        open.push((file, name));
                        break;
                    }
                    _ => {}
                }
            }
        }
        Ok(None)
    }

    /// The type of a constant or static `name` declared in `file`.
    pub(super) fn constant(&mut self, file: i64, name: &str) -> Result<Value> {
        let named = self.defs.named(name)?;
        let mut here = named.iter().filter(|def| def.file == file);
        let outer = here.clone().find(|def| def.parent.is_none());
        let Some(def) = outer.or_else(|| here.next()) else {
            return Ok(Value::Unknown);
        };
        let written = |text: &str| {
            Value::Written(Written {
                text: text.to_owned(),
                file,
            })
        };
        let after = def
            .sig
            .split_once(name)
            .map_or("", |(_, after)| after.trim_start());
        if let Some(text) = after.strip_prefix(':') {
            let end = top_level(text, "=").unwrap_or(text.len());
            return Ok(written(&text[..end]));
        }
        let value = after.strip_prefix('=').unwrap_or("").trim_start();
        let loads = value.strip_prefix("await ").unwrap_or(value).trim_start();
        if script(def.grammar)
            && let Some((_, quoted)) = loads.split_once('(')
            && matches!(loads.split('(').next(), Some("require" | "import"))
            && let Some(quote) = quoted.chars().next()
            && let Some((spelling, rest)) = quoted.get(1..).and_then(|rest| rest.split_once(quote))
            && rest
                .trim_start_matches(')')
                .trim_matches([';', ' '])
                .is_empty()
        {
            let imports = self.imports_of(file)?;
            return Ok(
                match imports.and_then(|imports| imports.reached(spelling)) {
                    Some(Some(file)) => Value::Module(file),
                    Some(None) => Value::Outside,
                    None => Value::Unknown,
                },
            );
        }
        let made = value.strip_prefix("new ").unwrap_or(value);
        let made_type = made.get(..word_end(made, 0)).unwrap_or("");
        let constructed = value.starts_with("new ")
            || (def.grammar == Grammar::Python
                && made_type.starts_with(|c: char| c.is_uppercase()));
        Ok(if constructed && !made_type.is_empty() {
            written(made_type)
        } else {
            Value::Unknown
        })
    }
}

/// Whether a name nothing declares is spelled as a generic parameter: `T`,
/// `K2`, `TProps`.
fn is_parameter(name: &str) -> bool {
    let mut chars = name.chars();
    let first = chars.next();
    let rest = chars.as_str();
    first.is_some_and(|c| c.is_ascii_uppercase())
        && (rest.chars().all(|c| c.is_ascii_digit())
            || first == Some('T') && rest.starts_with(|c: char| c.is_ascii_uppercase()))
}

/// The generic parameter of `def` its returned type is, or holds.
fn generic_in(def: &Def, returned: &str) -> Option<String> {
    let after = def.sig.split_once(def.name.as_str())?.1;
    let list = after.strip_prefix('<')?;
    let list = list.get(..top_level(list, ">").unwrap_or(list.len()))?;
    pieces(list).into_iter().find_map(|param| {
        let name = param.trim().split([':', ' ', '=']).next()?.to_owned();
        let named = !name.is_empty() && !name.starts_with('\'');
        (named && crate::index::extract::find_word(returned, &name).is_some()).then_some(name)
    })
}

fn replace_word(text: &str, word: &str, with: &str) -> String {
    match crate::index::extract::find_word(text, word) {
        Some(at) => format!("{}{with}{}", &text[..at], &text[at + word.len()..]),
        None => text.to_owned(),
    }
}

/// The dotted names ending at `end`: `a.b.c`.
fn dotted(text: &str, end: usize) -> Option<&str> {
    let mut start = word_before(text, end).1;
    while byte_before(text, start) == b'.' {
        let (word, at) = word_before(text, start - 1);
        if word.is_empty() || at + word.len() != start - 1 {
            return None;
        }
        start = at;
    }
    text.get(start..trim_back(text, end))
}

/// One element of a tuple type.
fn part_of(whole: &Written, index: usize) -> Value {
    let text = whole.text.trim();
    let list = text
        .strip_prefix(['(', '['])
        .and_then(|rest| rest.strip_suffix([')', ']']));
    let parts = pieces(list.unwrap_or(text));
    match parts.get(index) {
        Some(part) if parts.len() > 1 => Value::Written(Written {
            text: part.trim().to_owned(),
            file: whole.file,
        }),
        _ => Value::Unknown,
    }
}

/// Where the value ends that a Rust `match` closing at `close` gives the
/// content of: `match value { Ok(name) => name, Err(..) => .. }`.
fn chosen(source: &Source, close: usize) -> Option<usize> {
    let text = source.masked();
    let open = open_of(text, close).filter(|_| source.grammar == Grammar::Rust)?;
    let end = matched(text, open + 1)?;
    let body = text.get(open..close)?;
    let mut arms = body.match_indices("Ok(").chain(body.match_indices("Some("));
    let holds = arms.any(|(at, variant)| {
        let rest = body.get(at + variant.len()..).unwrap_or("");
        let name = rest.get(..word_end(rest, 0)).unwrap_or("");
        let given = rest.get(name.len()..).unwrap_or("").strip_prefix(')');
        let given = given.and_then(|rest| rest.trim_start().strip_prefix("=>"));
        let given = given.and_then(|rest| rest.trim_start().strip_prefix(name));
        let whole = given
            .is_some_and(|rest| matches!(rest.trim_start().chars().next(), None | Some(',' | '}')));
        // An arm of this `match`, not of one inside it.
        !name.is_empty() && whole && opener(text, open + at, MAX_ARMS) == Some(open)
    });
    holds.then_some(end)
}

/// `Type { .. }` as a value.
fn literal(source: &Source, close: usize) -> Value {
    let text = source.masked();
    let Some(open) = open_of(text, close) else {
        return Value::Unknown;
    };
    let mut end = trim_back(text, open);
    if byte_before(text, end) == b'>'
        && let Some(start) = generic_start(text, end - 1)
    {
        end = start;
    }
    let (name, _) = word_before(text, end);
    if name.starts_with(|c: char| c.is_uppercase()) && !script(source.grammar) {
        return Value::Written(Written {
            text: name.to_owned(),
            file: source.id,
        });
    }
    Value::Unknown
}
