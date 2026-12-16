//! Development-only compatibility probe. Not the production policy compiler.
use serde_json::{Value, json};
use serde_saphyr::{MergeKeyPolicy, Options, options};

const SPEC: &str = r#"
openapi: 3.0.3
info:
  title: Probe
  version: "1"
paths:
  /items:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              required: [name]
              properties:
                name:
                  type: string
                  minLength: 1
                  maxLength: 16
      responses:
        "201":
          description: Created
"#;

/// Unknown fields at several levels; used by the typed candidate only.
#[allow(dead_code)]
const UNKNOWN_FIELD_SPEC: &str = "openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  /a:\n    get:\n      responses: {'200': {description: ok}}\n      bogusField: 1\nunknownTop: 3\n";

/// YAML 1.2 core-schema behaviour without 1.1 compatibility extensions.
fn strict_yaml() -> Options {
    options! {
        strict_booleans: true,
        merge_keys: MergeKeyPolicy::Error,
        reject_unsupported_tags: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
    }
}

fn main() {
    let document: Value = serde_saphyr::from_str(SPEC).expect("parse OpenAPI YAML");
    let schema = document
        .pointer("/paths/~1items/post/requestBody/content/application~1json/schema")
        .expect("request schema");
    // Only the shared, explicitly bounded subset is used here. OpenAPI
    // 3.0 nullable, exclusive bounds and other dialect differences need
    // separate policy decisions; this is not a general OAS conversion.
    let validator = jsonschema::draft4::options()
        .should_validate_formats(true)
        .build(schema)
        .expect("compile shared schema subset");
    for (instance, expected) in [
        (json!({"name": "item"}), true),
        (json!({}), false),
        (json!({"name": ""}), false),
        (json!({"name": 1}), false),
        (json!({"name": "item", "extra": true}), false),
    ] {
        assert_eq!(validator.is_valid(&instance), expected);
    }
    assert!(serde_saphyr::from_str::<Value>("a: 1\na: 2\n").is_err());

    // Default scalar resolution follows YAML 1.1 and silently rewrites policy
    // values such as `enum: [yes, no]`; the strict options keep them as text.
    let scalars = "e: [yes, no, on, off, y, n]\nz: 010\nu: 1_000\n";
    let legacy: Value = serde_saphyr::from_str(scalars).expect("default scalars");
    assert_eq!(legacy["e"], json!([true, false, true, false, true, false]));
    let strict: Value =
        serde_saphyr::from_str_with_options(scalars, strict_yaml()).expect("strict scalars");
    assert_eq!(strict["e"], json!(["yes", "no", "on", "off", "y", "n"]));
    assert_eq!(strict["z"], "010");
    assert_eq!(strict["u"], "1_000");
    let merge = "a: &x {k: 1}\nb:\n  <<: *x\n";
    assert!(serde_saphyr::from_str_with_options::<Value>(merge, strict_yaml()).is_err());
    let tagged = "v: !custom 1\n";
    assert!(serde_saphyr::from_str_with_options::<Value>(tagged, strict_yaml()).is_err());

    // The validator ignores unknown keywords (a misspelling fails open) and
    // the OpenAPI-only `nullable` keyword: an explicit keyword allowlist and
    // dialect mapping are compiler responsibilities.
    let typo = jsonschema::draft4::new(&json!({"type": "string", "maxLenght": 3}))
        .expect("unknown keyword compiles");
    assert!(typo.is_valid(&json!("longer than three")));
    let nullable = jsonschema::draft4::new(&json!({"type": "string", "nullable": true}))
        .expect("nullable compiles");
    assert!(!nullable.is_valid(&json!(null)));

    // A JSON Value alone is insufficient: duplicate keys are collapsed.
    let duplicate: Value = serde_json::from_str(r#"{"name":"first","name":"last"}"#)
        .expect("demonstrate default duplicate handling");
    assert_eq!(duplicate["name"], "last");

    // External resolution must remain disabled and references must be
    // restricted by the compiler before constructing a validator.
    let external = json!({"$ref": "https://example.invalid/schema"});
    assert!(jsonschema::draft4::new(&external).is_err());
    println!("Shared subset assertions passed; duplicate JSON keys require a strict input layer.");
}
