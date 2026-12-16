//! Compile an explicit OpenAPI 3.0 subset to a reference-free Draft 4 schema.
use serde_json::{Map, Value};
use std::fmt;

const MAX_SCHEMAS: usize = 4096;
const MAX_SCHEMA_DEPTH: usize = 16;
const MAX_REF_DEPTH: usize = 8;
const MAX_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileError {
    pub pointer: String,
    pub message: &'static str,
}

impl CompileError {
    pub(crate) fn new(pointer: &str, message: &'static str) -> Self {
        Self {
            pointer: pointer.to_owned(),
            message,
        }
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.pointer, self.message)
    }
}

impl std::error::Error for CompileError {}

pub(crate) fn child(pointer: &str, name: &str) -> String {
    format!("{pointer}/{}", name.replace('~', "~0").replace('/', "~1"))
}

pub(crate) fn object<'a>(
    value: &'a Value,
    pointer: &str,
) -> Result<&'a Map<String, Value>, CompileError> {
    value
        .as_object()
        .ok_or_else(|| CompileError::new(pointer, "expected object"))
}

pub(crate) fn keys(
    object: &Map<String, Value>,
    allowed: &[&str],
    pointer: &str,
) -> Result<(), CompileError> {
    for name in object.keys() {
        if !allowed.contains(&name.as_str()) {
            return Err(CompileError::new(
                &child(pointer, name),
                "unsupported field",
            ));
        }
    }
    Ok(())
}

pub(crate) fn string<'a>(
    object: &'a Map<String, Value>,
    name: &str,
    pointer: &str,
) -> Result<&'a str, CompileError> {
    object
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| CompileError::new(&child(pointer, name), "expected string"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    String,
    Integer,
    Boolean,
    Object,
    Array,
}

pub(crate) struct Schema {
    pub(crate) kind: Kind,
    validator: jsonschema::Validator,
}

impl Schema {
    pub(crate) fn valid(&self, value: &Value) -> bool {
        self.validator.is_valid(value)
    }

    pub(crate) fn scalar(&self, text: &str) -> bool {
        let value = match self.kind {
            Kind::String => Value::String(text.to_owned()),
            Kind::Boolean => match text {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                _ => return false,
            },
            Kind::Integer => {
                let Ok(number) = text.parse::<i64>() else {
                    return false;
                };
                if !(-MAX_INTEGER..=MAX_INTEGER).contains(&number) || number.to_string() != text {
                    return false;
                }
                Value::from(number)
            }
            _ => return false,
        };
        self.valid(&value)
    }
}

pub(crate) struct Compiler<'a> {
    document: &'a Value,
    count: usize,
}

impl<'a> Compiler<'a> {
    pub(crate) fn new(document: &'a Value) -> Self {
        Self { document, count: 0 }
    }

    pub(crate) fn compile(&mut self, value: &Value, pointer: &str) -> Result<Schema, CompileError> {
        let (kind, normalized) = self.expand(value, pointer, 0, &mut Vec::new())?;
        let validator = jsonschema::draft4::options()
            .should_validate_formats(true)
            .build(&normalized)
            .map_err(|_| CompileError::new(pointer, "invalid schema constraints"))?;
        Ok(Schema { kind, validator })
    }

    fn expand(
        &mut self,
        value: &Value,
        pointer: &str,
        depth: usize,
        stack: &mut Vec<String>,
    ) -> Result<(Kind, Value), CompileError> {
        self.count += 1;
        if self.count > MAX_SCHEMAS || depth > MAX_SCHEMA_DEPTH {
            return Err(CompileError::new(pointer, "schema complexity limit"));
        }
        let source = object(value, pointer)?;
        if let Some(reference) = source.get("$ref") {
            if source.len() != 1 {
                return Err(CompileError::new(pointer, "reference siblings unsupported"));
            }
            let target = reference
                .as_str()
                .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
                .filter(|name| component_name(name))
                .ok_or_else(|| {
                    CompileError::new(pointer, "only local schema references supported")
                })?;
            let target_pointer = format!("/components/schemas/{target}");
            if stack.len() >= MAX_REF_DEPTH || stack.contains(&target_pointer) {
                return Err(CompileError::new(pointer, "reference cycle or depth limit"));
            }
            let document = self.document;
            let resolved = document
                .pointer(&target_pointer)
                .ok_or_else(|| CompileError::new(pointer, "unresolved schema reference"))?;
            stack.push(target_pointer.clone());
            let expanded = self.expand(resolved, &target_pointer, depth + 1, stack);
            stack.pop();
            return expanded;
        }

        let kind = match string(source, "type", pointer)? {
            "string" => Kind::String,
            "integer" => Kind::Integer,
            "boolean" => Kind::Boolean,
            "object" => Kind::Object,
            "array" => Kind::Array,
            _ => return Err(CompileError::new(pointer, "unsupported schema type")),
        };
        let specific: &[&str] = match kind {
            Kind::String => &["minLength", "maxLength"],
            Kind::Integer => &[
                "minimum",
                "maximum",
                "exclusiveMinimum",
                "exclusiveMaximum",
                "multipleOf",
                "format",
            ],
            Kind::Boolean => &[],
            Kind::Object => &[
                "properties",
                "required",
                "additionalProperties",
                "minProperties",
                "maxProperties",
            ],
            Kind::Array => &["items", "minItems", "maxItems"],
        };
        let common = [
            "type",
            "enum",
            "description",
            "title",
            "example",
            "default",
            "deprecated",
        ];
        for key in source.keys() {
            if !common.contains(&key.as_str()) && !specific.contains(&key.as_str()) {
                return Err(CompileError::new(
                    &child(pointer, key),
                    "unsupported schema keyword",
                ));
            }
        }
        let mut output = source.clone();
        for annotation in ["description", "title", "example", "default", "deprecated"] {
            output.remove(annotation);
        }
        if let Some(values) = source.get("enum") {
            let values = values
                .as_array()
                .filter(|values| !values.is_empty() && values.len() <= 128)
                .ok_or_else(|| CompileError::new(pointer, "invalid enum"))?;
            for (index, value) in values.iter().enumerate() {
                let valid = match kind {
                    Kind::String => value.is_string(),
                    Kind::Integer => value.as_i64().is_some(),
                    Kind::Boolean => value.is_boolean(),
                    _ => false,
                };
                if !valid || values[..index].contains(value) {
                    return Err(CompileError::new(
                        pointer,
                        "invalid or duplicate enum value",
                    ));
                }
            }
        }
        match kind {
            Kind::String => bounds(source, "minLength", "maxLength", 65_536, pointer)?,
            Kind::Integer => integer_bounds(source, &mut output, pointer)?,
            Kind::Boolean => {}
            Kind::Array => {
                bounds(source, "minItems", "maxItems", 1024, pointer)?;
                let item = source
                    .get("items")
                    .ok_or_else(|| CompileError::new(pointer, "array items required"))?;
                let (_, item) = self.expand(item, &child(pointer, "items"), depth + 1, stack)?;
                output.insert("items".into(), item);
            }
            Kind::Object => {
                if source.get("additionalProperties") != Some(&Value::Bool(false)) {
                    return Err(CompileError::new(
                        pointer,
                        "explicit additionalProperties: false required",
                    ));
                }
                let properties = source
                    .get("properties")
                    .ok_or_else(|| CompileError::new(pointer, "explicit properties required"))?;
                let location = child(pointer, "properties");
                let properties = object(properties, &location)?;
                if properties.len() > 256 {
                    return Err(CompileError::new(&location, "property limit"));
                }
                let mut compiled = Map::new();
                for (name, value) in properties {
                    let (_, schema) =
                        self.expand(value, &child(&location, name), depth + 1, stack)?;
                    compiled.insert(name.clone(), schema);
                }
                if let Some(required) = source.get("required") {
                    let names = required
                        .as_array()
                        .filter(|names| !names.is_empty())
                        .ok_or_else(|| CompileError::new(pointer, "invalid required list"))?;
                    for (index, name) in names.iter().enumerate() {
                        if !name
                            .as_str()
                            .is_some_and(|name| properties.contains_key(name))
                            || names[..index].contains(name)
                        {
                            return Err(CompileError::new(
                                pointer,
                                "unknown or duplicate required property",
                            ));
                        }
                    }
                }
                let max = source.get("maxProperties").and_then(Value::as_u64);
                if source.contains_key("maxProperties") && max.is_none() {
                    return Err(CompileError::new(pointer, "invalid maxProperties"));
                }
                let min = source.get("minProperties").map_or(Some(0), Value::as_u64);
                if !min.is_some_and(|min| min <= max.unwrap_or(properties.len() as u64))
                    || max.is_some_and(|max| max > properties.len() as u64)
                {
                    return Err(CompileError::new(pointer, "invalid property bounds"));
                }
                output.insert("properties".into(), Value::Object(compiled));
            }
        }
        Ok((kind, Value::Object(output)))
    }
}

fn component_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn bounds(
    source: &Map<String, Value>,
    lower: &str,
    upper: &str,
    limit: u64,
    pointer: &str,
) -> Result<(), CompileError> {
    let max = source.get(upper).and_then(Value::as_u64);
    let min = source.get(lower).map_or(Some(0), Value::as_u64);
    if !max.is_some_and(|max| max <= limit && min.is_some_and(|min| min <= max)) {
        return Err(CompileError::new(
            pointer,
            "explicit valid upper bound required",
        ));
    }
    Ok(())
}

fn integer_bounds(
    source: &Map<String, Value>,
    output: &mut Map<String, Value>,
    pointer: &str,
) -> Result<(), CompileError> {
    let lower = source.get("minimum").and_then(Value::as_i64);
    let upper = source.get("maximum").and_then(Value::as_i64);
    let (min, max) = lower.zip(upper).ok_or_else(|| {
        CompileError::new(pointer, "explicit integer minimum and maximum required")
    })?;
    if min > max || min < -MAX_INTEGER || max > MAX_INTEGER {
        return Err(CompileError::new(pointer, "invalid integer bounds"));
    }
    for keyword in ["exclusiveMinimum", "exclusiveMaximum"] {
        if source.get(keyword).is_some_and(|value| !value.is_boolean()) {
            return Err(CompileError::new(
                pointer,
                "exclusive bound must be boolean",
            ));
        }
    }
    if source
        .get("multipleOf")
        .is_some_and(|value| !value.as_i64().is_some_and(|n| n > 0))
    {
        return Err(CompileError::new(
            pointer,
            "multipleOf must be positive integer",
        ));
    }
    if let Some(format) = source.get("format") {
        match format.as_str() {
            Some("int32") if min >= i64::from(i32::MIN) && max <= i64::from(i32::MAX) => {}
            Some("int64") => {}
            _ => return Err(CompileError::new(pointer, "unsupported format or range")),
        }
        // The enforced integer range already implements the supported format.
        output.remove("format");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn integer_constraints_are_enforced_by_validator() {
        let doc = json!({});
        let schema = Compiler::new(&doc)
            .compile(&json!({"type":"integer","minimum":1,"maximum":10,"exclusiveMaximum":true,"multipleOf":2,"format":"int32"}), "/schema")
            .unwrap();
        for value in ["2", "8"] {
            assert!(schema.scalar(value));
        }
        for value in ["1", "10", "0", "02", "+2", "2.0", "9223372036854775807"] {
            assert!(!schema.scalar(value), "{value}");
        }
    }

    #[test]
    fn unknown_and_unbounded_schema_constructs_fail() {
        let doc = json!({});
        for schema in [
            json!({"type":"string"}),
            json!({"type":"string","maxLength":5,"maxLenght":3}),
            json!({"type":"string","maxLength":5,"pattern":"a"}),
            json!({"type":"string","maxLength":5,"format":"email"}),
            json!({"type":"string","maxLength":5,"nullable":true}),
            json!({"type":"object","properties":{}}),
            json!({"type":"object","properties":{},"additionalProperties":true}),
            json!({"type":"array","maxItems":2}),
            json!({"type":"number","minimum":0,"maximum":2}),
            json!({"type":"integer","minimum":0,"maximum":4,"exclusiveMaximum":4}),
            json!({"type":"boolean","enum":[true,true]}),
        ] {
            assert!(
                Compiler::new(&doc).compile(&schema, "/schema").is_err(),
                "{schema}"
            );
        }
    }

    #[test]
    fn bounded_local_references_expand_and_cycles_fail() {
        let doc = json!({"components":{"schemas":{
            "Name":{"type":"string","maxLength":3},
            "Cycle":{"$ref":"#/components/schemas/Cycle"}
        }}});
        let mut compiler = Compiler::new(&doc);
        let schema = compiler
            .compile(&json!({"$ref":"#/components/schemas/Name"}), "/schema")
            .unwrap();
        assert!(schema.valid(&json!("abc")));
        assert!(!schema.valid(&json!("abcd")));
        for reference in [
            "#/components/schemas/Cycle",
            "#/components/schemas/Missing",
            "https://example.invalid/schema",
            "../schema.yaml",
        ] {
            assert!(
                compiler
                    .compile(&json!({"$ref":reference}), "/schema")
                    .is_err()
            );
        }
    }

    #[test]
    fn closed_nested_objects_and_arrays_enforce_contract() {
        let doc = json!({});
        let schema = json!({
            "type":"object","additionalProperties":false,"required":["names"],
            "properties":{"names":{"type":"array","maxItems":2,"items":{"type":"string","maxLength":3}}}
        });
        let compiled = Compiler::new(&doc).compile(&schema, "/schema").unwrap();
        assert!(compiled.valid(&json!({"names":["abc"]})));
        for value in [
            json!({}),
            json!({"names":["abcd"]}),
            json!({"names":["a","b","c"]}),
            json!({"names":["a"],"extra":1}),
            json!({"names":[1]}),
        ] {
            assert!(!compiled.valid(&value));
        }
    }
}
