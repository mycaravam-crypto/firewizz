//! Independent contract expectations for the supported OpenAPI profile.
use firewizz::policy::{Decision, MAX_REPORTED_ERRORS, Policy, PolicyError, Reason};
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
    assert_eq!(error.errors().len(), 1);
    let error = &error.errors()[0];
    assert!(error.pointer.ends_with("/maxLenght"));
    assert!(error.pointer.contains("/paths/~1items/"));
}

#[test]
fn body_strings_and_keys_follow_the_safe_string_default() {
    let spec = json_policy(json!({
        "type":"object","additionalProperties":false,
        "properties":{
            "note":{"type":"string","maxLength":64},
            "more":{"type":"string","maxLength":64}
        }
    }));
    let policy = Policy::compile(&serde_json::to_vec(&spec).unwrap()).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    let validate =
        |body: &str| policy.validate(&Method::POST, "/items", None, &headers, body.as_bytes());
    for body in [
        r#"{"note":"Grüße aus Köln, 東京"}"#,
        r#"{"note":"tab\there","more":"line\nnext"}"#,
        r#"{"note":"Zo\u00eb"}"#,
    ] {
        expect_allowed(validate(body), "/items", Method::POST);
    }
    for body in [
        r#"{"note":"nul\u0000"}"#,
        r#"{"note":"cr\r\n"}"#,
        r#"{"note":"\u001b[2J"}"#,
        r#"{"note":"c1\u0085"}"#,
        r#"{"note":"invoice\u202Efdp.exe"}"#,
        r#"{"note":"\u2066isolate\u2069"}"#,
        r#"{"note":"\ufdd0"}"#,
        r#"{"note":"\uffff"}"#,
        r#"{"note":"\ud83f\udfff"}"#,
        r#"{"note":"e\u0301"}"#,
        r#"{"e\u0301":"key"}"#,
        r#"{"k\u0000":"key"}"#,
    ] {
        expect_denied(validate(body), Reason::UnsafeString);
    }
    // A lone surrogate is not text: the strict JSON parser rejects it.
    for body in [r#"{"note":"\ud800"}"#, r#"{"note":"\udc00x"}"#] {
        expect_denied(validate(body), Reason::InvalidJson);
    }
    // The safe-string check runs before the schema, so unsafe text in a
    // property the schema would also reject still reports unsafe_string.
    expect_denied(validate(r#"{"undeclared":"\u202E"}"#), Reason::UnsafeString);
    expect_denied(
        validate(r#"{"undeclared":"x"}"#),
        Reason::BodySchemaViolation,
    );
}

#[test]
fn body_limits_follow_the_schema_and_fall_back_to_the_fixed_maximum() {
    let policy = Policy::compile(SPEC).unwrap();
    let post = policy.body_limit(&Method::POST, "/api/items").unwrap();
    assert!(post.body_limit() < 4096, "{}", post.body_limit());
    assert!(!post.body_limit_is_fixed());
    // No body declared: the fixed limit, so a stray body stays unexpected_body.
    let get = policy.body_limit(&Method::GET, "/api/items/7").unwrap();
    assert_eq!(get.body_limit(), 1024 * 1024);
    assert!(policy.body_limit(&Method::DELETE, "/api/items").is_none());
    assert!(policy.body_limit(&Method::GET, "/unknown").is_none());

    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    let padded = format!(
        r#"{{"name":"a","quantity":1}}{}"#,
        " ".repeat(post.body_limit())
    );
    expect_denied(
        policy.validate(
            &Method::POST,
            "/api/items",
            None,
            &headers,
            padded.as_bytes(),
        ),
        Reason::BodyLimit,
    );

    let wide = json_policy(json!({
        "type":"array","maxItems":1024,
        "items":{"type":"string","maxLength":65536}
    }));
    let policy = Policy::compile(&serde_json::to_vec(&wide).unwrap()).unwrap();
    let post = policy.body_limit(&Method::POST, "/items").unwrap();
    assert_eq!(post.body_limit(), 1024 * 1024);
    assert!(post.body_limit_is_fixed());
}

#[test]
fn security_declarations_require_credentials_but_not_their_validity() {
    let mut spec = json_policy(json!({"type":"string","maxLength":5}));
    spec["components"] = json!({"securitySchemes":{"bearer":{"type":"http","scheme":"bearer"}}});
    spec["security"] = json!([{"bearer":[]}]);
    let policy = Policy::compile(&serde_json::to_vec(&spec).unwrap()).unwrap();
    assert!(policy.declares_security());
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    expect_denied(
        policy.validate(&Method::POST, "/items", None, &headers, br#""abc""#),
        Reason::MissingCredentials,
    );
    // Any well-formed bearer token passes: validity is the backend's call.
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer not-checked"),
    );
    expect_allowed(
        policy.validate(&Method::POST, "/items", None, &headers, br#""abc""#),
        "/items",
        Method::POST,
    );
}

#[test]
fn security_requirements_enforce_credential_presence() {
    let get = |extra: serde_json::Value| {
        let mut operation = json!({"responses":{"200":{"description":"ok"}}});
        operation
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        operation
    };
    let spec = json!({
        "openapi":"3.0.3",
        "info":{"title":"test","version":"1"},
        "components":{"securitySchemes":{
            "session":{"type":"apiKey","in":"cookie","name":"sid"},
            "key":{"type":"apiKey","in":"header","name":"X-Key"},
            "bearer":{"type":"http","scheme":"bearer"}
        }},
        "security":[{"session":[]},{"bearer":[]}],
        "paths":{
            "/a":{"get":get(json!({}))},
            "/c":{"get":get(json!({"security":[]}))},
            "/d":{"get":get(json!({"security":[{"key":[], "session":[]}]}))}
        }
    });
    let policy = Policy::compile(&serde_json::to_vec(&spec).unwrap()).unwrap();
    assert_eq!(policy.declared_cookie_names(), ["sid"]);
    let request = |path: &str, pairs: &[(&'static str, &'static str)]| {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, HeaderValue::from_static(value));
        }
        policy.validate(&Method::GET, path, None, &headers, b"")
    };
    // Root default: session cookie OR bearer token.
    expect_denied(request("/a", &[]), Reason::MissingCredentials);
    expect_denied(
        request("/a", &[("cookie", "other=1")]),
        Reason::MissingCredentials,
    );
    expect_allowed(request("/a", &[("cookie", "sid=abc")]), "/a", Method::GET);
    expect_allowed(
        request("/a", &[("authorization", "Bearer t0k")]),
        "/a",
        Method::GET,
    );
    // An apiKey header outside its operation's schemes is still undeclared.
    expect_denied(
        request("/a", &[("cookie", "sid=abc"), ("x-key", "k")]),
        Reason::InvalidParameter,
    );
    // `security: []` overrides the default.
    expect_allowed(request("/c", &[]), "/c", Method::GET);
    // AND: both the apiKey header and the cookie; the header is admitted.
    expect_denied(request("/d", &[("x-key", "k")]), Reason::MissingCredentials);
    expect_denied(
        request("/d", &[("cookie", "sid=abc")]),
        Reason::MissingCredentials,
    );
    expect_allowed(
        request("/d", &[("x-key", "k"), ("cookie", "sid=abc")]),
        "/d",
        Method::GET,
    );
    let mut headers = HeaderMap::new();
    headers.insert("x-key", HeaderValue::from_bytes(b"k\xe9").unwrap());
    headers.insert("cookie", HeaderValue::from_static("sid=abc"));
    expect_denied(
        policy.validate(&Method::GET, "/d", None, &headers, b""),
        Reason::InvalidParameter,
    );
    let long: &'static str = Box::leak("k".repeat(4097).into_boxed_str());
    expect_denied(
        request("/d", &[("x-key", long), ("cookie", "sid=abc")]),
        Reason::InvalidParameter,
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

fn compile_errors(spec: &serde_json::Value) -> PolicyError {
    Policy::compile(&serde_json::to_vec(spec).unwrap())
        .err()
        .expect("policy must be rejected")
}

fn reported(error: &PolicyError) -> Vec<(String, &'static str)> {
    error
        .errors()
        .iter()
        .map(|error| (error.pointer.clone(), error.message))
        .collect()
}

#[test]
fn every_operation_error_is_reported_in_one_compile() {
    let ok = json!({"responses":{"200":{"description":"ok"}}});
    let spec = json!({
        "openapi":"3.0.3",
        "info":{"title":"test","version":"1"},
        "paths":{
            "/a":{"get":ok, "delete":{"typo":true,"responses":{"204":{"description":"ok"}}}},
            "/b":{"get":{"responses":{}}, "post":{
                "requestBody":{"content":{"application/json":{"schema":{"type":"string","maxLenght":2}}}},
                "responses":{"200":{"description":"ok"}}
            }},
            "/c":{"get":ok},
            "/d":"not an object",
            "/e":{"summary":"no operations"}
        }
    });
    let error = compile_errors(&spec);
    assert_eq!(
        reported(&error),
        [
            ("/paths/~1a/delete/typo".to_owned(), "unsupported field"),
            ("/paths/~1b/get".to_owned(), "nonempty responses required"),
            (
                "/paths/~1b/post/requestBody/content/application~1json/schema/maxLenght".to_owned(),
                "unsupported schema keyword"
            ),
            ("/paths/~1d".to_owned(), "expected object"),
            ("/paths/~1e".to_owned(), "route has no supported operations"),
        ]
    );
    assert_eq!(error.omitted(), 0);
    assert_eq!(
        error.to_string(),
        "/paths/~1a/delete/typo: unsupported field (and 4 more errors)"
    );
}

#[test]
fn reported_errors_are_capped_and_the_rest_counted() {
    let mut paths = serde_json::Map::new();
    for index in 0..MAX_REPORTED_ERRORS + 30 {
        paths.insert(format!("/r{index:03}"), json!({"get":{"responses":{}}}));
    }
    let spec = json!({"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":paths});
    let error = compile_errors(&spec);
    assert_eq!(error.errors().len(), MAX_REPORTED_ERRORS);
    assert_eq!(error.omitted(), 30);
    assert_eq!(error.errors()[0].pointer, "/paths/~1r000/get");
    assert_eq!(
        error.errors()[MAX_REPORTED_ERRORS - 1].pointer,
        format!("/paths/~1r{:03}/get", MAX_REPORTED_ERRORS - 1)
    );
}

#[test]
fn structural_errors_stop_before_operations_are_compiled() {
    let bad = json!({"get":{"responses":{}}});
    let mut spec = json!({
        "openapi":"3.1.0",
        "info":{"title":"t","version":"1"},
        "paths":{"/a":bad, "/b":bad}
    });
    assert_eq!(
        reported(&compile_errors(&spec)),
        [("/openapi".to_owned(), "only OpenAPI 3.0.x supported")]
    );
    spec["openapi"] = json!("3.0.3");
    spec["paths"]["/{x}{y}"] = bad.clone();
    assert_eq!(
        reported(&compile_errors(&spec)),
        [("/paths/~1{x}{y}".to_owned(), "invalid route")]
    );
}

#[test]
fn a_structural_limit_ends_the_report_after_earlier_errors() {
    let mut paths = serde_json::Map::new();
    paths.insert("/a".to_owned(), json!({"get":{"responses":{}}}));
    let ok = json!({"responses":{"200":{"description":"ok"}}});
    // More operations than the policy limit, all after the bad one.
    for index in 0..80 {
        let item: serde_json::Map<_, _> =
            ["get", "head", "post", "put", "patch", "delete", "options"]
                .iter()
                .map(|method| ((*method).to_owned(), ok.clone()))
                .collect();
        paths.insert(format!("/b{index:02}"), item.into());
    }
    let spec = json!({"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":paths});
    assert_eq!(
        reported(&compile_errors(&spec)),
        [
            ("/paths/~1a/get".to_owned(), "nonempty responses required"),
            ("/paths".to_owned(), "operation limit"),
        ]
    );
}

#[test]
fn a_spent_schema_budget_ends_the_report_instead_of_repeating() {
    let properties: serde_json::Map<_, _> = (0..200)
        .map(|index| (format!("p{index}"), json!({"type":"string","maxLength":5})))
        .collect();
    let operation = json!({
        "requestBody":{"content":{"application/json":{"schema":{
            "type":"object","properties":properties,"additionalProperties":false
        }}}},
        "responses":{"200":{"description":"ok"}}
    });
    let mut paths = serde_json::Map::new();
    paths.insert("/a".to_owned(), json!({"get":{"responses":{}}}));
    for index in 0..25 {
        paths.insert(format!("/s{index:02}"), json!({"post":operation}));
    }
    let spec = json!({"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":paths});
    let error = compile_errors(&spec);
    let reported = reported(&error);
    assert_eq!(reported.len(), 2, "{reported:?}");
    assert_eq!(reported[0].0, "/paths/~1a/get");
    assert_eq!(reported[1].1, "schema complexity limit");
    assert_eq!(error.omitted(), 0);
}
