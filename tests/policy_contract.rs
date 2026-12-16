//! Independent contract expectations for the supported OpenAPI profile.
use firewizz::policy::{Decision, Policy, Reason};
use http::{HeaderMap, HeaderValue, Method};
use serde_json::json;

const SPEC: &[u8] = include_bytes!("../examples/openapi.yaml");

fn expect_allowed(decision: Decision<'_>, template: &str, method: Method) {
    match decision {
        Decision::Allow(operation) => {
            assert_eq!(operation.template(), template);
            assert_eq!(operation.method(), &method);
        }
        Decision::Deny { reason, .. } => panic!("expected allow, got {reason:?}"),
    }
}

fn expect_denied(decision: Decision<'_>, expected: Reason) {
    match decision {
        Decision::Deny { reason, .. } => assert_eq!(reason, expected),
        Decision::Allow(_) => panic!("expected rejection {expected:?}"),
    }
}

#[test]
fn route_prefix_method_and_scalar_parameters_are_enforced() {
    let policy = Policy::compile(SPEC).unwrap();
    assert_eq!(policy.operations().count(), 4);
    let mut headers = HeaderMap::new();
    headers.insert("x-tenant", HeaderValue::from_static("alpha"));
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer credential"),
    );
    expect_allowed(
        policy.validate(
            &Method::GET,
            "/api/items/1",
            Some("verbose=true"),
            &headers,
            b"",
        ),
        "/api/items/{id}",
        Method::GET,
    );
    expect_allowed(
        policy.validate(&Method::GET, "/api/items/9999", None, &headers, b""),
        "/api/items/{id}",
        Method::GET,
    );
    for (path, query) in [
        ("/api/items/0", None),
        ("/api/items/10000", None),
        ("/api/items/01", None),
        ("/api/items/1", Some("verbose=TRUE")),
        ("/api/items/1", Some("verbose=true&verbose=false")),
        ("/api/items/1", Some("verbose=true&unknown=1")),
        ("/api/items/1", Some("verbose=%74rue")),
    ] {
        expect_denied(
            policy.validate(&Method::GET, path, query, &headers, b""),
            Reason::InvalidParameter,
        );
    }
    for path in ["/items/1", "/API/items/1", "/api/unknown"] {
        expect_denied(
            policy.validate(&Method::GET, path, None, &headers, b""),
            Reason::UnknownRoute,
        );
    }
    for path in ["/api/items/%31", "/api/items/..", "/api/items/1/"] {
        expect_denied(
            policy.validate(&Method::GET, path, None, &headers, b""),
            Reason::InvalidPath,
        );
    }
    for method in [
        Method::HEAD,
        Method::OPTIONS,
        Method::TRACE,
        Method::CONNECT,
    ] {
        expect_denied(
            policy.validate(&method, "/api/items/1", None, &headers, b""),
            Reason::MethodNotAllowed,
        );
    }
    headers.insert("x-http-method-override", HeaderValue::from_static("DELETE"));
    expect_denied(
        policy.validate(&Method::GET, "/api/items/1", None, &headers, b""),
        Reason::InvalidParameter,
    );
    headers.remove("x-http-method-override");
    headers.append("x-tenant", HeaderValue::from_static("beta"));
    expect_denied(
        policy.validate(&Method::GET, "/api/items/1", None, &headers, b""),
        Reason::InvalidParameter,
    );
    headers.remove("x-tenant");
    expect_denied(
        policy.validate(&Method::GET, "/api/items/1", None, &headers, b""),
        Reason::InvalidParameter,
    );
    expect_allowed(
        policy.validate(&Method::DELETE, "/api/items/1", None, &headers, b""),
        "/api/items/{id}",
        Method::DELETE,
    );
}

#[test]
fn body_validation_distinguishes_invalid_json_from_schema_violations() {
    let policy = Policy::compile(SPEC).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    let validate = |body: &[u8]| policy.validate(&Method::POST, "/api/items", None, &headers, body);
    expect_allowed(
        validate(br#"{"name":"a","quantity":100,"tags":["one","two"]}"#),
        "/api/items",
        Method::POST,
    );
    for body in [
        r#"{"name":"","quantity":1}"#,
        r#"{"name":"a","quantity":0}"#,
        r#"{"name":"a","quantity":101}"#,
        r#"{"name":"a","quantity":"1"}"#,
        r#"{"name":"a"}"#,
        r#"{"name":"a","quantity":1,"extra":true}"#,
        r#"{"name":"a","quantity":1,"tags":["a","b","c","d","e"]}"#,
        r#"{"name":"a","quantity":1,"tags":[null]}"#,
        r#"null"#,
        // Doubles parse as JSON (#24), but Draft 4 integer rejects every one.
        r#"{"name":"a","quantity":1.0}"#,
        r#"{"name":"a","quantity":1e0}"#,
    ] {
        expect_denied(validate(body.as_bytes()), Reason::BodySchemaViolation);
    }
    for body in [
        r#"{"name":"a","quantity":1,"quantity":2}"#,
        r#"{"name":"a","quantity":1e400}"#,
        r#"{"name":"a","quantity":9007199254740992}"#,
        r#"{"name":"a","quantity":1} {}"#,
        r#"{"name": "#,
    ] {
        expect_denied(validate(body.as_bytes()), Reason::InvalidJson);
    }
    expect_denied(validate(b""), Reason::MissingBody);
    expect_denied(
        validate(&vec![b' '; 1024 * 1024 + 1]),
        Reason::RequestTooLarge,
    );
    let good = br#"{"name":"a","quantity":1}"#;
    for media in [
        "application/xml",
        "application/problem+json",
        "application/json; charset=latin1",
        "application/json; charset=utf-8; extra=1",
    ] {
        headers.insert("content-type", HeaderValue::from_str(media).unwrap());
        expect_denied(
            policy.validate(&Method::POST, "/api/items", None, &headers, good),
            Reason::InvalidMediaType,
        );
    }
    headers.insert(
        "content-type",
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    expect_allowed(
        policy.validate(&Method::POST, "/api/items", None, &headers, good),
        "/api/items",
        Method::POST,
    );
    headers.remove("content-type");
    expect_denied(
        policy.validate(&Method::POST, "/api/items", None, &headers, good),
        Reason::InvalidMediaType,
    );
    expect_denied(
        policy.validate(&Method::GET, "/api/health", None, &headers, b"{}"),
        Reason::UnexpectedBody,
    );
}

fn json_policy(schema: serde_json::Value) -> serde_json::Value {
    json!({
        "openapi":"3.0.3",
        "info":{"title":"test","version":"1"},
        "paths":{"/items":{"post":{
            "requestBody":{"required":true,"content":{"application/json":{"schema":schema}}},
            "responses":{"200":{"description":"ok"}}
        }}}
    })
}

#[test]
fn policy_rejects_unsupported_and_ambiguous_contracts_at_startup() {
    let spec = json_policy(json!({"type":"string","maxLength":5}));
    assert!(Policy::compile(&serde_json::to_vec(&spec).unwrap()).is_ok());
    let mut cases = Vec::new();
    let mut changed = spec.clone();
    changed["openapi"] = json!("3.1.0");
    cases.push(changed);
    let mut changed = spec.clone();
    changed["paths"]["/items"]["post"]["typo"] = json!(true);
    cases.push(changed);
    let mut changed = spec.clone();
    changed["servers"] = json!([{"url":"/a"},{"url":"/b"}]);
    cases.push(changed);
    let mut changed = spec.clone();
    changed["servers"] = json!([{"url":"https://example.invalid"}]);
    cases.push(changed);
    let mut changed = spec.clone();
    changed["paths"]["/{id}"] = changed["paths"]["/items"].clone();
    cases.push(changed);
    let mut changed = spec.clone();
    changed["paths"]["/items"]["post"]["requestBody"]["content"]["text/plain"] = json!({});
    cases.push(changed);
    let mut changed = spec.clone();
    let content = &mut changed["paths"]["/items"]["post"]["requestBody"]["content"];
    content["text/json"] = content["application/json"].take();
    content.as_object_mut().unwrap().remove("application/json");
    cases.push(changed);
    let mut changed = spec.clone();
    changed["paths"]["/items"]["trace"] = json!({"responses":{"200":{"description":"ok"}}});
    cases.push(changed);
    let mut changed = spec.clone();
    changed["paths"]["/items"]["post"]["parameters"] = json!([
        {"name":"q","in":"query","style":"deepObject","schema":{"type":"string","maxLength":5}}
    ]);
    cases.push(changed);
    let mut changed = spec.clone();
    changed["security"] = json!([{"missing":[]}]);
    cases.push(changed);
    cases.push(json_policy(json!({"type":"object","properties":{}})));
    cases.push(json_policy(
        json!({"type":"string","maxLength":5,"maxLenght":2}),
    ));
    cases.push(json_policy(
        json!({"$ref":"https://example.invalid/schema"}),
    ));
    for changed in cases {
        assert!(
            Policy::compile(&serde_json::to_vec(&changed).unwrap()).is_err(),
            "{changed}"
        );
    }
    let typo = json_policy(json!({"type":"string","maxLength":5,"maxLenght":2}));
    let error = Policy::compile(&serde_json::to_vec(&typo).unwrap())
        .err()
        .unwrap();
    assert!(error.pointer.ends_with("/maxLenght"));
    assert!(error.pointer.contains("/paths/~1items/"));
}

#[test]
fn security_declarations_are_explicitly_backend_owned() {
    let mut spec = json_policy(json!({"type":"string","maxLength":5}));
    spec["components"] = json!({"securitySchemes":{"bearer":{"type":"http","scheme":"bearer"}}});
    spec["security"] = json!([{"bearer":[]}]);
    let policy = Policy::compile(&serde_json::to_vec(&spec).unwrap()).unwrap();
    assert!(policy.declares_security());
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    expect_allowed(
        policy.validate(&Method::POST, "/items", None, &headers, br#""abc""#),
        "/items",
        Method::POST,
    );
}

const SWASHBUCKLE: &[u8] = include_bytes!("fixtures/swashbuckle-openapi.json");

#[test]
fn swashbuckle_generated_contract_compiles_and_is_enforced() {
    let policy = Policy::compile(SWASHBUCKLE).unwrap();
    assert!(policy.narrows_media_types());
    assert!(!Policy::compile(SPEC).unwrap().narrows_media_types());
    let employee = "/api/employees/3fa85f64-5717-4562-b3fc-2c963f66afa6/contracts";
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    let post = |path: &str, headers: &HeaderMap, body: &str| {
        policy.validate(&Method::POST, path, None, headers, body.as_bytes())
    };
    for body in [
        r#"{"validFrom":"2026-12-16","weeklyHours":37.5}"#,
        r#"{"type":2,"validFrom":"2026-12-16","weeklyHours":40,"dailyStart":"08:00:00","comment":null,"teamIds":["3fa85f64-5717-4562-b3fc-2c963f66afa6"]}"#,
        r#"{"validFrom":"2026-12-16","weeklyHours":0,"dailyStart":null,"teamIds":null}"#,
    ] {
        expect_allowed(
            post(employee, &headers, body),
            "/api/employees/{employeeId}/contracts",
            Method::POST,
        );
    }
    for body in [
        r#"{"validFrom":"2026-02-30","weeklyHours":37.5}"#,
        r#"{"validFrom":"2026-12-16","weeklyHours":60.5}"#,
        r#"{"validFrom":"2026-12-16","weeklyHours":37.5,"type":3}"#,
        r#"{"validFrom":"2026-12-16","weeklyHours":37.5,"dailyStart":"8:00"}"#,
        r#"{"validFrom":"2026-12-16","weeklyHours":37.5,"teamIds":["nope"]}"#,
        r#"{"validFrom":null,"weeklyHours":37.5}"#,
    ] {
        expect_denied(post(employee, &headers, body), Reason::BodySchemaViolation);
    }
    expect_denied(
        post(
            "/api/employees/42/contracts",
            &headers,
            r#"{"validFrom":"2026-12-16","weeklyHours":1}"#,
        ),
        Reason::InvalidParameter,
    );
    for media in ["text/json", "application/problem+json"] {
        headers.insert("content-type", HeaderValue::from_static(media));
        expect_denied(
            post(
                employee,
                &headers,
                r#"{"validFrom":"2026-12-16","weeklyHours":1}"#,
            ),
            Reason::InvalidMediaType,
        );
    }
    let board = |query| {
        policy.validate(
            &Method::GET,
            "/api/planning-board",
            Some(query),
            &HeaderMap::new(),
            b"",
        )
    };
    expect_allowed(
        board("from=2026-12-14&teamId=3fa85f64-5717-4562-b3fc-2c963f66afa6"),
        "/api/planning-board",
        Method::GET,
    );
    for query in ["from=14.12.2026", "teamId=all", "from=2026-12-14T00%3A00"] {
        expect_denied(board(query), Reason::InvalidParameter);
    }
}
