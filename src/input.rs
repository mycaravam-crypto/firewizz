//! Strict, bounded deserialization for policy documents and JSON requests.
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use serde_saphyr::{MergeKeyPolicy, options};
use std::cell::Cell;
use std::fmt;

pub const MAX_DOCUMENT: usize = 1024 * 1024;
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 32_768;
const MAX_ENTRIES: usize = 1024;
const MAX_STRING: usize = 65_536;
const MAX_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    Size,
    Syntax,
}

struct Strict(Value);

struct Seed<'a> {
    nodes: &'a Cell<usize>,
    depth: usize,
}

impl Seed<'_> {
    fn child(&self) -> Seed<'_> {
        Seed {
            nodes: self.nodes,
            depth: self.depth + 1,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        let count = self.nodes.get() + 1;
        if count > MAX_NODES || self.depth > MAX_DEPTH {
            return Err(de::Error::custom("input complexity limit"));
        }
        self.nodes.set(count);
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON-compatible data")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        if !(-MAX_INTEGER..=MAX_INTEGER).contains(&value) {
            return Err(E::custom("integer outside supported exact range"));
        }
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        let value = i64::try_from(value).map_err(|_| E::custom("integer range"))?;
        self.visit_i64(value)
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        // Fractional and exponent tokens become IEEE-754 doubles, as in the
        // backends Firewizz fronts. Only `type: number` accepts them; Draft 4
        // `integer` rejects every double, including 1.0. YAML .inf/.nan fail.
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        if value.len() > MAX_STRING {
            return Err(E::custom("string limit"));
        }
        Ok(Value::String(value.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(self.child())? {
            if values.len() >= MAX_ENTRIES {
                return Err(de::Error::custom("array limit"));
            }
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<StringKey>()? {
            if values.len() >= MAX_ENTRIES || values.contains_key(&key.0) {
                return Err(de::Error::custom("duplicate key or object limit"));
            }
            let value = map.next_value_seed(self.child())?;
            values.insert(key.0, value);
        }
        Ok(Value::Object(values))
    }
}

struct StringKey(String);

impl<'de> Deserialize<'de> for StringKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl Visitor<'_> for KeyVisitor {
            type Value = StringKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("string object key")
            }

            fn visit_str<E: de::Error>(self, key: &str) -> Result<StringKey, E> {
                if key.len() > 256 {
                    return Err(E::custom("key limit"));
                }
                Ok(StringKey(key.to_owned()))
            }
        }

        deserializer.deserialize_any(KeyVisitor)
    }
}

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Seed {
            nodes: &Cell::new(0),
            depth: 0,
        }
        .deserialize(deserializer)
        .map(Self)
    }
}

pub fn json(bytes: &[u8]) -> Result<Value, InputError> {
    if bytes.len() > MAX_BODY {
        return Err(InputError::Size);
    }
    serde_json::from_slice::<Strict>(bytes)
        .map(|value| value.0)
        .map_err(|_| InputError::Syntax)
}

pub fn document(bytes: &[u8]) -> Result<Value, InputError> {
    if bytes.len() > MAX_DOCUMENT {
        return Err(InputError::Size);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| InputError::Syntax)?;
    if text.starts_with('\u{feff}') {
        return Err(InputError::Syntax);
    }
    if text.trim_start().starts_with(['{', '[']) {
        return json(bytes);
    }
    // YAML is operator input, but still bounded and parsed without includes,
    // implicit YAML 1.1 booleans, merge keys or unsupported tags.
    let settings = options! {
        strict_booleans: true,
        merge_keys: MergeKeyPolicy::Error,
        reject_unsupported_tags: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
        budget: serde_saphyr::budget! {
            max_documents: 1,
            max_nodes: MAX_NODES,
            max_depth: MAX_DEPTH,
            flow_nesting_limit: MAX_DEPTH,
            max_events: 100_000,
            max_total_scalar_bytes: MAX_DOCUMENT,
            max_aliases: 0,
            max_anchors: 0,
            max_inclusion_depth: 0,
        },
    };
    serde_saphyr::from_str_with_options::<Strict>(text, settings)
        .map(|value| value.0)
        .map_err(|_| InputError::Syntax)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_requires_unique_keys_and_exact_integers() {
        assert_eq!(
            super::json(br#"{"a":[1,true,null]}"#),
            Ok(json!({"a":[1,true,null]}))
        );
        for input in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":{"x":1,"x":2}}"#,
            r#"{"a":1,"\u0061":2}"#,
            r#"{"a":1e400}"#,
            r#"{"a":9007199254740992}"#,
            r#"{"a":-9007199254740992}"#,
            r#"{} {}"#,
        ] {
            assert_eq!(
                super::json(input.as_bytes()),
                Err(InputError::Syntax),
                "{input}"
            );
        }
        assert_eq!(
            super::json(br#"{"a":1.0,"b":2.5e-1}"#),
            Ok(json!({"a":1.0,"b":0.25}))
        );
        assert!(super::json(&[0xff]).is_err());
        assert!(super::json(b"\xef\xbb\xbf{}").is_err());
        let depth = format!("{}0{}", "[".repeat(34), "]".repeat(34));
        assert!(super::json(depth.as_bytes()).is_err());
        assert_eq!(
            super::json(&vec![b' '; MAX_BODY + 1]),
            Err(InputError::Size)
        );
    }

    #[test]
    fn yaml_has_strict_keys_and_scalars() {
        assert_eq!(
            document(b"a: [yes, no, true, 010]"),
            Ok(json!({"a":["yes","no",true,"010"]}))
        );
        for input in [
            "a: 1\na: 2",
            "1: a\n'1': b",
            "a: &x {b: 1}\nc: {<<: *x}",
            "a: !custom 1",
            "---\na: 1\n---\nb: 2",
            "a: .inf",
            "a: .nan",
        ] {
            assert!(document(input.as_bytes()).is_err(), "{input}");
        }
    }
}
