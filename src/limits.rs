//! Upper bounds on request size derived from a normalized request schema
//! (#33): the largest JSON text any valid value can take, and the longest
//! scalar parameter text.
//!
//! The bounds are worst cases for *valid* input, so a conforming client is
//! never cut off:
//! - every string character may be a `\uXXXX\uXXXX` escape (12 bytes);
//! - numbers take at most [`NUMBER`] bytes (the longest shortest-round-trip
//!   double is 24);
//! - pretty-printing is allowed: a newline and up to [`INDENT`] spaces per
//!   nesting level before every element, closing bracket and colon value.
//!
//! The walk visits each node of an already expanded schema once; expansion is
//! bounded by the compiler's schema budget, so the work is bounded too. All
//! arithmetic saturates.
use crate::schema::{TIME_PATTERN, UUID_PATTERN};
use serde_json::Value;

/// Bytes allowed for one JSON number of `type: number`.
const NUMBER: u64 = 32;
/// Indentation bytes allowed per nesting level.
const INDENT: u64 = 8;
/// Leading and trailing whitespace around the whole body.
const SLACK: u64 = 64;
/// Worst-case bytes per string character: a UTF-16 surrogate-pair escape.
const ESCAPED_CHAR: u64 = 12;

/// Largest valid JSON text for `schema`, including whitespace allowance.
pub(crate) fn max_body(schema: &Value) -> u64 {
    value(schema, 0).saturating_add(SLACK)
}

/// Longest text of a scalar parameter value. Parameter values are unreserved
/// ASCII (one byte per character), so no escape allowance applies.
pub(crate) fn max_text(schema: &Value) -> Option<u64> {
    let enum_text = || {
        schema
            .get("enum")?
            .as_array()?
            .iter()
            .map(scalar_len)
            .max()?
    };
    match kind(schema) {
        "string" => enum_text().or_else(|| string_chars(schema)),
        "integer" => enum_text().or_else(|| integer_digits(schema)),
        "boolean" => Some(5),
        _ => None,
    }
}

fn kind(schema: &Value) -> &str {
    match schema.get("type") {
        Some(Value::String(kind)) => kind,
        // `nullable: true` expands to [type, "null"].
        Some(Value::Array(kinds)) => kinds
            .iter()
            .filter_map(Value::as_str)
            .find(|kind| *kind != "null")
            .unwrap_or("null"),
        _ => "",
    }
}

fn nullable(schema: &Value) -> bool {
    schema
        .get("type")
        .and_then(Value::as_array)
        .is_some_and(|kinds| kinds.iter().any(|kind| kind == "null"))
}

fn scalar_len(value: &Value) -> Option<u64> {
    Some(match value {
        Value::String(text) => text.chars().count() as u64,
        Value::Number(number) => number.to_string().len() as u64,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        _ => return None,
    })
}

/// Characters a string schema admits: format lengths are fixed.
fn string_chars(schema: &Value) -> Option<u64> {
    let declared = schema.get("maxLength").and_then(Value::as_u64);
    let format = match schema.get("format").and_then(Value::as_str) {
        Some("date") => Some(10),
        _ => match schema.get("pattern").and_then(Value::as_str) {
            Some(UUID_PATTERN) => Some(36),
            Some(TIME_PATTERN) => Some(8),
            _ => None,
        },
    };
    match (declared, format) {
        (Some(declared), Some(format)) => Some(declared.min(format)),
        (declared, format) => declared.or(format),
    }
}

fn integer_digits(schema: &Value) -> Option<u64> {
    let digits = |key| {
        schema
            .get(key)
            .and_then(Value::as_i64)
            .map(|bound| bound.to_string().len() as u64)
    };
    Some(digits("minimum")?.max(digits("maximum")?))
}

/// Compact worst case for one value at `depth`, plus the whitespace its own
/// children and closing bracket may carry.
fn value(schema: &Value, depth: u64) -> u64 {
    let size = match kind(schema) {
        "string" => {
            let chars = max_text(schema).unwrap_or(u64::MAX);
            chars.saturating_mul(ESCAPED_CHAR).saturating_add(2)
        }
        "integer" => max_text(schema).unwrap_or(u64::MAX),
        "number" => NUMBER,
        "boolean" => 5,
        "array" => {
            let count = schema
                .get("maxItems")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX);
            let item = schema
                .get("items")
                .map_or(u64::MAX, |items| value(items, depth + 1));
            container(count.saturating_mul(element(item, depth)), depth)
        }
        "object" => {
            let mut members: Vec<u64> = schema
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(name, property)| {
                    let key = (name.chars().count() as u64)
                        .saturating_mul(ESCAPED_CHAR)
                        .saturating_add(2);
                    // key, colon and one space, then the value
                    element(
                        key.saturating_add(2)
                            .saturating_add(value(property, depth + 1)),
                        depth,
                    )
                })
                .collect();
            members.sort_unstable_by(|a, b| b.cmp(a));
            let count = schema
                .get("maxProperties")
                .and_then(Value::as_u64)
                .map_or(members.len(), |max| members.len().min(max as usize));
            container(
                members[..count]
                    .iter()
                    .fold(0, |sum, member| sum.saturating_add(*member)),
                depth,
            )
        }
        "null" => 4,
        _ => u64::MAX,
    };
    if nullable(schema) { size.max(4) } else { size }
}

/// One array element or object member: separator, newline and indentation.
fn element(size: u64, depth: u64) -> u64 {
    size.saturating_add(2)
        .saturating_add(INDENT.saturating_mul(depth + 1))
}

/// Brackets, plus the newline and indentation before the closing one.
fn container(members: u64, depth: u64) -> u64 {
    members
        .saturating_add(3)
        .saturating_add(INDENT.saturating_mul(depth))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pretty(value: &Value, indent: usize) -> String {
        // serde_json's pretty printer with an explicit indent width.
        let mut out = Vec::new();
        let spaces = " ".repeat(indent);
        let formatter = serde_json::ser::PrettyFormatter::with_indent(spaces.as_bytes());
        let mut serializer = serde_json::Serializer::with_formatter(&mut out, formatter);
        serde::Serialize::serialize(value, &mut serializer).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Escapes every character as \uXXXX (surrogate pairs for astral ones).
    fn escaped(text: &str) -> String {
        let mut out = String::from("\"");
        for unit in text.encode_utf16() {
            out.push_str(&format!("\\u{unit:04x}"));
        }
        out.push('"');
        out
    }

    #[test]
    fn scalar_text_lengths() {
        assert_eq!(max_text(&json!({"type":"string","maxLength":7})), Some(7));
        assert_eq!(
            max_text(&json!({"type":"string","format":"date"})),
            Some(10)
        );
        assert_eq!(
            max_text(&json!({"type":"string","pattern":UUID_PATTERN})),
            Some(36)
        );
        assert_eq!(
            max_text(&json!({"type":"string","pattern":TIME_PATTERN})),
            Some(8)
        );
        assert_eq!(
            max_text(&json!({"type":"string","maxLength":64,"enum":["dark","light"]})),
            Some(5)
        );
        assert_eq!(
            max_text(&json!({"type":"integer","minimum":-2_147_483_648_i64,"maximum":99})),
            Some(11)
        );
        assert_eq!(max_text(&json!({"type":"integer","enum":[1,250]})), Some(3));
        assert_eq!(max_text(&json!({"type":["boolean","null"]})), Some(5));
        assert_eq!(max_text(&json!({"type":"array"})), None);
    }

    #[test]
    fn worst_case_valid_bodies_fit_their_bound() {
        let schema = json!({
            "type":"object","additionalProperties":false,
            "properties":{
                "name":{"type":"string","maxLength":4},
                "n":{"type":"integer","minimum":-100,"maximum":100},
                "x":{"type":["number","null"],"minimum":-1,"maximum":1},
                "ok":{"type":"boolean"},
                "tags":{"type":"array","maxItems":3,"items":{
                    "type":"object","additionalProperties":false,
                    "properties":{"k":{"type":"string","maxLength":2}}
                }}
            }
        });
        let bound = max_body(&schema);
        let tag = json!({"k":"\u{1F600}\u{1F600}"});
        let value = json!({
            "name":"\u{1F600}\u{1F600}\u{1F600}\u{1F600}",
            "n":-100,
            "x":-0.30000000000000004,
            "ok":false,
            "tags":[tag, tag, tag]
        });
        for indent in [0, 2, 4, 8] {
            let text = pretty(&value, indent);
            assert!(
                (text.len() as u64) <= bound,
                "indent {indent}: {} > {bound}",
                text.len()
            );
        }
        // Fully escaped strings and keys, compact.
        let name = escaped("\u{1F600}\u{1F600}\u{1F600}\u{1F600}");
        let k = escaped("\u{1F600}\u{1F600}");
        let tag = format!("{{{}:{k}}}", escaped("k"));
        let text = format!(
            "{{{}:{name},{}:-100,{}:-0.30000000000000004,{}:false,{}:[{tag},{tag},{tag}]}}",
            escaped("name"),
            escaped("n"),
            escaped("x"),
            escaped("ok"),
            escaped("tags")
        );
        assert!(serde_json::from_str::<Value>(&text).is_ok());
        assert!((text.len() as u64) <= bound, "{} > {bound}", text.len());
        // The bound is far below the fixed 1 MiB limit for a small schema.
        assert!(bound < 4096, "{bound}");
    }

    #[test]
    fn max_properties_counts_only_the_largest_members() {
        let schema = |max: Option<u64>| {
            let mut schema = json!({"type":"object","additionalProperties":false,"properties":{
                "big":{"type":"string","maxLength":100},
                "small":{"type":"boolean"}
            }});
            if let Some(max) = max {
                schema["maxProperties"] = json!(max);
            }
            schema
        };
        let one = max_body(&schema(Some(1)));
        let both = max_body(&schema(None));
        assert!(one < both);
        assert!(one >= 100 * ESCAPED_CHAR);
    }

    #[test]
    fn large_or_unknown_schemas_saturate() {
        let wide = json!({"type":"array","maxItems":1024,"items":{
            "type":"array","maxItems":1024,"items":{"type":"string","maxLength":65536}
        }});
        assert!(max_body(&wide) > 1024 * 1024);
        assert_eq!(max_body(&json!({"type":"array"})), u64::MAX);
        assert_eq!(max_body(&json!({})), u64::MAX);
    }
}
