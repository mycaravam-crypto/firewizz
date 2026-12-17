//! Safe-string default for JSON body text (#37): no control characters except
//! tab and newline, no text-direction overrides or isolates, no Unicode
//! noncharacters, and NFC-normalized text only.
//!
//! Path, query and cookie values are already limited to unreserved or cookie
//! ASCII octets, and declared header values to visible ASCII, so no character
//! of these classes can appear in them (see the tests in `parameters`).
//!
//! Lone surrogates cannot reach this check: a Rust `str` cannot hold one, and
//! the JSON parser rejects a lone `\uD800`-style escape as invalid JSON.
use serde_json::Value;
use unicode_normalization::is_nfc;

/// Linear in the length of `text`; callers bound the length.
fn safe(text: &str) -> bool {
    text.chars().all(|c| {
        !(c.is_control() && !matches!(c, '\t' | '\n')
            || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
            || noncharacter(c))
    }) && is_nfc(text)
}

fn noncharacter(c: char) -> bool {
    let code = u32::from(c);
    (0xFDD0..=0xFDEF).contains(&code) || code & 0xFFFE == 0xFFFE
}

/// Every string value and object key in a parsed body. Depth and size are
/// already bounded by the strict JSON parser.
pub(crate) fn safe_json(value: &Value) -> bool {
    match value {
        Value::String(text) => safe(text),
        Value::Array(values) => values.iter().all(safe_json),
        Value::Object(map) => map.iter().all(|(key, value)| safe(key) && safe_json(value)),
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ordinary_and_non_ascii_nfc_text_passes() {
        for text in ["", "plain", "Grüße, 東京, Ελλάδα", "emoji 🎉", "a\u{00E9}"] {
            assert!(safe(text), "{text:?}");
        }
    }

    #[test]
    fn tab_and_newline_pass_in_bodies() {
        for text in ["a\tb", "line\nnext"] {
            assert!(safe(text), "{text:?}");
        }
    }

    #[test]
    fn each_unsafe_class_is_rejected() {
        for text in [
            // control characters, C0 and C1
            "nul\u{0}",
            "cr\r",
            "esc\u{1b}[31m",
            "del\u{7f}",
            "c1\u{85}",
            "c1\u{9b}",
            // direction overrides, embeddings and isolates
            "\u{202A}",
            "\u{202B}",
            "\u{202C}",
            "\u{202D}",
            "admin\u{202E}txt.exe",
            "\u{2066}",
            "\u{2067}",
            "\u{2068}",
            "\u{2069}",
            // noncharacters
            "\u{FDD0}",
            "\u{FDEF}",
            "\u{FFFE}",
            "\u{FFFF}",
            "\u{1FFFF}",
            "\u{10FFFE}",
            // not NFC: e + combining acute, Angstrom sign
            "e\u{0301}",
            "\u{212B}",
        ] {
            assert!(!safe(text), "{text:?}");
        }
    }

    #[test]
    fn json_keys_and_nested_strings_are_checked() {
        assert!(safe_json(
            &json!({"name":"Zoë","tags":["a\tb",{"k":"line\nnext"}],"n":1,"b":true,"z":null})
        ));
        assert!(!safe_json(&json!({"name":"x\u{202E}"})));
        assert!(!safe_json(&json!({"e\u{0301}":"key"})));
        assert!(!safe_json(&json!([[[{"deep":"\u{0}"}]]])));
        assert!(!safe_json(&json!("\u{FFFF}")));
    }
}
