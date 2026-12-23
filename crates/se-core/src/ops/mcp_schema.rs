//! Compact discovery is an argument-shape guide, not the input validator.
//! Titles, formats and string grammars are omitted and each description keeps
//! its first line, so a model learns what a field means without the full prose.
//! A definition is written where it is used when that is shorter, and a union
//! of plain types as one type list; every accepted shape stays the same.
//! Complete CLI schemas and decoding use the original DTOs.
use schemars::{
    Schema,
    transform::{Transform, transform_subschemas},
};
use serde_json::{Map, Value};

pub(super) fn compact(value: Value) -> se_types::Result<Value> {
    let mut schema = Schema::try_from(value)
        .map_err(|_| se_types::SeError::invalid("MCP schema", "a generated schema object"))?;
    trim(&mut schema);
    inline(&mut schema);
    plain_unions(&mut schema);
    Ok(schema.to_value())
}

const DEFS: &str = "$defs";
const REF: &str = "$ref";

/// Replace each reference by its definition where that takes fewer bytes.
fn inline(schema: &mut Schema) {
    let named = |schema: &Schema| -> Vec<String> {
        let defs = schema.get(DEFS).and_then(Value::as_object);
        defs.map_or_else(Vec::new, |defs| defs.keys().cloned().collect())
    };
    // One pass can leave a definition another one then no longer needs.
    for name in named(schema).into_iter().chain(named(schema)) {
        let Some(body) = schema
            .get(DEFS)
            .and_then(|defs| defs.get(&name))
            .and_then(Value::as_object)
            .cloned()
        else {
            continue;
        };
        let mut uses = Uses {
            pointer: format!("#/{DEFS}/{name}"),
            count: 0,
            bound: false,
        };
        uses.transform(schema);
        let size = Value::Object(body.clone()).to_string().len();
        let reference = REF.len() + uses.pointer.len() + r#"{"":""}"#.len();
        let shared = uses.count * reference + size + name.len() + r#""":,"#.len();
        let recursive = Value::Object(body.clone())
            .to_string()
            .contains(&format!("\"{}\"", uses.pointer));
        if uses.bound || recursive || uses.count * size > shared {
            continue;
        }
        let pointer = uses.pointer;
        Inline { pointer, body }.transform(schema);
        if let Some(object) = schema.as_object_mut()
            && let Some(defs) = object.get_mut(DEFS).and_then(Value::as_object_mut)
        {
            defs.remove(&name);
            if defs.is_empty() {
                object.remove(DEFS);
            }
        }
    }
}

/// How often one definition is referred to, and whether beside constraints
/// that its own could collide with.
struct Uses {
    pointer: String,
    count: usize,
    bound: bool,
}

impl Transform for Uses {
    fn transform(&mut self, schema: &mut Schema) {
        if let Some(object) = schema.as_object()
            && object.get(REF).and_then(Value::as_str) == Some(&self.pointer)
        {
            self.count += 1;
            self.bound |= object
                .keys()
                .any(|key| ![REF, "description", "default"].contains(&key.as_str()));
        }
        transform_subschemas(self, schema);
    }
}

struct Inline {
    pointer: String,
    body: Map<String, Value>,
}

impl Transform for Inline {
    fn transform(&mut self, schema: &mut Schema) {
        if let Some(object) = schema.as_object_mut()
            && object.get(REF).and_then(Value::as_str) == Some(&self.pointer)
        {
            object.remove(REF);
            for (key, value) in &self.body {
                // What the field says about itself comes first.
                if !object.contains_key(key) {
                    object.insert(key.clone(), value.clone());
                }
            }
        }
        transform_subschemas(self, schema);
    }
}

/// `{"anyOf": [{"type": "string"}, {"type": "null"}]}` as one list of types. An
/// optional value is described once, by the field that takes it.
fn plain_unions(schema: &mut Schema) {
    if let Some(object) = schema.as_object_mut()
        && object.contains_key("description")
        && let Some([one, other]) = object
            .get_mut("anyOf")
            .and_then(Value::as_array_mut)
            .map(Vec::as_mut_slice)
        && other.get("type").and_then(Value::as_str) == Some("null")
        && let Some(one) = one.as_object_mut()
    {
        one.remove("description");
    }
    if let Some(object) = schema.as_object_mut()
        && !object.contains_key("type")
        && let Some(variants) = object.get("anyOf").and_then(Value::as_array)
    {
        let kinds: Option<Vec<Value>> = variants
            .iter()
            .map(|variant| {
                let variant = variant.as_object().filter(|variant| variant.len() == 1)?;
                variant.get("type").filter(|kind| kind.is_string()).cloned()
            })
            .collect();
        if let Some(kinds) = kinds.filter(|kinds| !kinds.is_empty()) {
            object.remove("anyOf");
            object.insert("type".into(), Value::Array(kinds));
        }
    }
    transform_subschemas(&mut plain_unions, schema);
}

fn trim(schema: &mut Schema) {
    if let Some(object) = schema.as_object_mut() {
        for key in ["$schema", "title", "format"] {
            object.remove(key);
        }
        if let Some(Value::String(description)) = object.get_mut("description")
            && let Some((first, _)) = description.split_once('\n')
        {
            *description = first.trim_end().to_owned();
        }
        if object.get("default") == Some(&Value::Null) {
            object.remove("default");
        }
        // Models should copy IDs rather than manufacture them. Removing these
        // repeated grammars does not change serde parsers or full CLI schemas.
        if object.get("type").and_then(Value::as_str) == Some("string") {
            for key in ["pattern", "minLength", "maxLength"] {
                object.remove(key);
            }
            if object
                .get("anyOf")
                .and_then(Value::as_array)
                .is_some_and(|variants| {
                    !variants.is_empty()
                        && variants.iter().all(|v| {
                            v.as_object()
                                .is_some_and(|v| v.len() == 1 && v.contains_key("pattern"))
                        })
                })
            {
                object.remove("anyOf");
            }
        }
    }
    // Traverse schema positions, never arbitrary objects: an input property
    // named `format`, `title` or `description` must remain an advertised field.
    transform_subschemas(&mut trim, schema);
}
