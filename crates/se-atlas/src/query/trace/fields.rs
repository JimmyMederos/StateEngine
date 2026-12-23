//! The type of a field: read where its struct or class declares it, or from
//! what a constructor gives it.
use super::{
    bindings::{declares_field, expression_end, typed},
    defs::{Def, script},
    resolve::{Code, bases},
    source::Source,
    text::{byte_at, byte_before, close_of, ident_byte, pieces, skip_ws, word_before},
    types::Receiver,
    written::{Value, Written},
};
use crate::index::{Result, extract::find_word};
use std::rc::Rc;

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
                        Ok(Value::Written(Written {
                            text: def.name.clone(),
                            file: def.file,
                        }))
                    } else {
                        self.constant(def.file, &def.name)
                    };
                }
                return Ok(match self.submodule(file, name)? {
                    Some(module) => Value::Module(module),
                    None => Value::Unknown,
                });
            }
            Receiver::Outside => return Ok(Value::Outside),
            Receiver::Bases | Receiver::Unknown => return Ok(Value::Unknown),
        };
        let mut wanted: Vec<Rc<Def>> = self.types_named(&owner.name, owner.file)?;
        let mut seen = 0;
        while let Some(def) = wanted.pop() {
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
            return Ok(unnamed_field(body, &owner.name, place).map(|text| {
                Value::Written(Written {
                    text: text.to_owned(),
                    file: source.id,
                })
            }));
        }
        let mut assigned = None;
        for (found, _) in body.match_indices(name) {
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
                return Ok(Some(Value::Written(Written {
                    text: text.get(from..to).unwrap_or("").to_owned(),
                    file: source.id,
                })));
            }
            let equals = skip_ws(text, stop);
            let single = byte_at(text, equals) == b'=' && byte_at(text, equals + 1) != b'=';
            if single && (after_dot || script(source.grammar)) && assigned.is_none() {
                assigned = Some(expression_end(source.grammar, text, equals + 1));
            }
        }
        match assigned {
            Some(end) => Ok(Some(self.value(&source, end, fuel.saturating_sub(1))?)),
            None => Ok(None),
        }
    }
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
