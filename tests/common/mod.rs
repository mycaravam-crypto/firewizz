//! Oracles shared by the stable mutation campaigns (`tests/mutation.rs`) and
//! the coverage-guided fuzz targets (`fuzz/`). They restate the example policy
//! independently of the compiler, so an allowed input can be checked against
//! the specification instead of against Firewizz itself.
#![allow(dead_code)]

use firewizz::policy::{Decision, Policy};
use http::{HeaderMap, HeaderValue};
use serde_json::Value;

pub const SPEC: &[u8] = include_bytes!("../../examples/openapi.yaml");
pub const BODY: &[u8] = br#"{"name":"a","quantity":1,"tags":["a"]}"#;

pub fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    headers
}

pub fn tenant_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-tenant", HeaderValue::from_static("alpha"));
    headers
}

/// The example Item schema, restated independently of the compiler, plus the
/// control and direction-override part of the safe-string default (#37).
pub fn conforming_item(value: &Value) -> bool {
    let Some(item) = value.as_object() else {
        return false;
    };
    let safe = |s: &str| {
        s.chars().all(|c| {
            (c >= ' ' || c == '\t' || c == '\n')
                && !('\u{7f}'..='\u{9f}').contains(&c)
                && !('\u{202a}'..='\u{202e}').contains(&c)
                && !('\u{2066}'..='\u{2069}').contains(&c)
        })
    };
    let text = |value: &Value, max: usize| {
        value
            .as_str()
            .is_some_and(|s| (1..=max).contains(&s.chars().count()) && safe(s))
    };
    item.keys()
        .all(|key| matches!(key.as_str(), "name" | "quantity" | "tags"))
        && item.get("name").is_some_and(|name| text(name, 32))
        && item
            .get("quantity")
            .and_then(Value::as_i64)
            .is_some_and(|quantity| (1..=100).contains(&quantity))
        && item.get("tags").is_none_or(|tags| {
            tags.as_array().is_some_and(|tags| {
                tags.len() <= 4
                    && tags.iter().all(|tag| {
                        tag.as_str()
                            .is_some_and(|s| s.chars().count() <= 16 && safe(s))
                    })
            })
        })
}

/// An allowed `GET /api/items/{id}` has a canonical decimal id from 1 to 9999
/// (no sign, no leading zero) and, optionally, only `verbose=true|false`.
pub fn assert_conforming_item_get(path: &str, query: Option<&str>) {
    let id = path.strip_prefix("/api/items/").expect("route prefix");
    assert!(!id.starts_with('0'), "noncanonical id");
    assert!(id.parse::<u16>().is_ok_and(|id| (1..=9999).contains(&id)));
    assert!(matches!(
        query,
        None | Some("verbose=true" | "verbose=false")
    ));
}

/// A local backend that records every request Firewizz forwards.
pub struct Recorder {
    pub address: std::net::SocketAddr,
    pub seen: std::sync::Arc<std::sync::Mutex<Vec<http::Request<bytes::Bytes>>>>,
}

pub async fn recorder() -> Recorder {
    use http_body_util::BodyExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let records = std::sync::Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let records = std::sync::Arc::clone(&records);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(
                    move |request: http::Request<hyper::body::Incoming>| {
                        let records = std::sync::Arc::clone(&records);
                        async move {
                            let (parts, body) = request.into_parts();
                            let body = body.collect().await?.to_bytes();
                            records
                                .lock()
                                .unwrap()
                                .push(http::Request::from_parts(parts, body));
                            Ok::<_, hyper::Error>(http::Response::new(http_body_util::Full::new(
                                bytes::Bytes::from_static(b"ok"),
                            )))
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    Recorder { address, seen }
}

/// Whatever reaches the backend must re-validate as allowed: Firewizz may
/// rewrite transport headers, but never forward what its policy denies.
pub fn assert_forwarded_allowed(policy: &Policy, request: &http::Request<bytes::Bytes>) {
    let uri = request.uri();
    let decision = policy.validate(
        request.method(),
        uri.path(),
        uri.query(),
        request.headers(),
        request.body(),
    );
    assert!(
        matches!(decision, Decision::Allow(_)),
        "forwarded a request the policy denies: {request:?}"
    );
}
