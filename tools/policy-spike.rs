//! Development-only compatibility probe. Not the production policy compiler.
use serde_json::{Value, json};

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
