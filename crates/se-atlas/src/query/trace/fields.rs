//! The type of a field: read where its struct or class declares it, or from
//! what a constructor gives it.
use super::{
    bindings::{declares_field, expression_end, typed},
    defs::{Def, script},
    methods::bases,
    patterns::opener,
    resolve::Code,
    source::Source,
    text::{byte_at, byte_before, close_of, ident_byte, pieces, skip_ws, word_before},
    types::Receiver,
    written::{NOTHING, Value, either, listed},
};
use crate::index::{Result, extract::find_word};
use std::rc::Rc;

/// Bytes of a class looked back through for where it opens.
const MAX_BODY: usize = 20_000;

impl Code<'_> {
    /// The field or attribute `name` of the value ending at `base`.
    pub(super) fn field(
        &mut self,
        source: &Rc<Source>,
        base: usize,
        name: &str,
        fuel: u8,
    ) -> Result<Value> {
        let owner = match self.receiver(source, base, fuel)? {
            Receiver::Type(owner) => owner,
            Receiver::Module(file) => {
                let found = self.passed_on(file, name)?;
                if let Some(def) = found.first() {
                    return if def.is_type() {
                        Ok(Value::of(def.name.clone(), def.file))
                    } else {
                        self.constant(def.file, &def.name)
                    };
                }
                return Ok(match self.submodule(file, name)? {
                    Some(module) => Value::Module(module),
                    None => Value::Unknown,
                });
            }
            Receiver::Foreign(_) | Receiver::Outside => return Ok(Value::Outside),
            Receiver::Bases | Receiver::Unknown => return Ok(Value::Unknown),
        };
        let mut wanted: Vec<Rc<Def>> = self.types_named(&owner.name, owner.file)?;
        let mut seen = 0;
        while let Some(def) = wanted.pop().filter(|_| !self.sources.expired()) {
            seen += 1;
            if let Some(value) = self.declared_field(&def, name, fuel)? {
                return Ok(value);
            }
            if seen < 8 {
                for base in bases(&def) {
                    wanted.extend(self.base_types(&def, &base)?);
                }
            }
        }
        Ok(Value::Unknown)
    }

    pub(super) fn declared_field(
        &mut self,
        owner: &Def,
        name: &str,
        fuel: u8,
    ) -> Result<Option<Value>> {
        let Some(source) = self.sources.get(owner.file)? else {
            return Ok(None);
        };
        let (start, end) = source.range(owner.line, owner.end_line);
        let text = source.masked();
        let body = text.get(start..end).unwrap_or("");
        if let Ok(place) = name.parse::<usize>() {
            return Ok(
                unnamed_field(body, &owner.name, place).map(|text| Value::of(text, source.id))
            );
        }
        let key = (owner.id, name.to_owned());
        let given = match self.fields.get(&key) {
            Some(known) => *known,
            None => {
                let given = self.given(&source, (start, end), name);
                self.fields.insert(key, given);
                given
            }
        };
        match given {
            Some(Given::Typed(from, to)) => {
                Ok(Some(Value::of(text.get(from..to).unwrap_or(""), source.id)))
            }
            Some(Given::Assigned(end, sure)) => {
                self.doubt |= !sure;
                Ok(Some(self.value(&source, end, fuel.saturating_sub(1))?))
            }
            None => Ok(None),
        }
    }

    /// Where the body of a type first says what its field `name` is.
    fn given(&self, source: &Source, (start, end): (usize, usize), name: &str) -> Option<Given> {
        let text = source.masked();
        let body = text.get(start..end)?;
        let mut assigned: Option<(usize, &str, bool)> = None;
        let level = start + body.find('{').unwrap_or(0);
        for (found, _) in body.match_indices(name) {
            if self.sources.expired() {
                break;
            }
            let at = start + found;
            let stop = at + name.len();
            if ident_byte(byte_before(text, at)) || ident_byte(byte_at(text, stop)) {
                continue;
            }
            let after_dot = byte_before(text, at) == b'.';
            let own = !after_dot || matches!(word_before(text, at - 1).0, "self" | "this");
            if !own {
                continue;
            }
            if let Some((from, to)) = typed(source.grammar, text, at, stop)
                && (after_dot || declares_field(source.grammar, text, at))
            {
                return Some(Given::Typed(from, to));
            }
            let equals = skip_ws(text, stop);
            let single = byte_at(text, equals) == b'=' && byte_at(text, equals + 1) != b'=';
            // `name = ..` in the class itself, not in one of its methods.
            let field = || script(source.grammar) && opener(text, at, MAX_BODY) == Some(level);
            if single && (after_dot || field()) {
                let end = expression_end(source.grammar, text, equals + 1);
                let value = text.get(equals + 1..end).unwrap_or("").trim();
                assigned = match assigned {
                    known if listed(NOTHING, value) => known,
                    Some((end, first, sure)) => Some((end, first, sure && value == first)),
                    None => Some((end, value, !either(source.grammar, value))),
                };
            }
        }
        assigned.map(|(end, _, sure)| Given::Assigned(end, sure))
    }
}

/// What tells the type of a field.
#[derive(Clone, Copy, Debug)]
pub(super) enum Given {
    /// The bytes of the type written for it.
    Typed(usize, usize),
    /// Where the expression ends that it is given first, and whether it is
    /// never given another.
    Assigned(usize, bool),
}

/// The type of field `place` of a Rust tuple struct.
fn unnamed_field<'t>(body: &'t str, name: &str, place: usize) -> Option<&'t str> {
    let after = find_word(body, name)? + name.len();
    let open = after + body.get(after..)?.find(['(', '{', ';'])?;
    let fields = body.get(open..)?.strip_prefix('(')?;
    let fields = fields.get(..close_of(body, open)?.checked_sub(open + 1)?)?;
    let field = pieces(fields).get(place)?.trim();
    let shown = field.strip_prefix("pub").unwrap_or(field);
    // `pub(crate) Type`, unless the parenthesis opens a tuple.
    let shown = match shown
        .strip_prefix('(')
        .and_then(|rest| rest.split_once(')'))
    {
        Some((_, rest)) if field.len() != shown.len() => rest,
        _ => shown,
    };
    Some(shown.trim())
}
