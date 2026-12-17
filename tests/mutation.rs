//! Reproducible bounded mutation campaign on the stable release toolchain.
//! This is not coverage-guided fuzzing. All inputs are local synthetic fixtures.
//!
//! FIREWIZZ_MUTATION_SECONDS (1-120, default 1) bounds each campaign.
//! FIREWIZZ_MUTATION_SEED (nonzero u64) varies the input sequence; the same
//! seed always generates the same inputs. A failure prints the seed, the
//! iteration and the inputs, so it can be promoted to a regression fixture.
use firewizz::policy::{Decision, Policy};
use http::{HeaderMap, HeaderValue, Method};
use serde_json::Value;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::{Duration, Instant};

const SPEC: &[u8] = include_bytes!("../examples/openapi.yaml");
const BODY: &[u8] = br#"{"name":"a","quantity":1,"tags":["a"]}"#;

/// xorshift64: tiny, deterministic and dependency-free. Never seeded with 0.
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut bytes = seed.to_vec();
        for _ in 0..1 + self.next() % 8 {
            let index = self.next() % (bytes.len() + 1);
            let value = self.next() as u8;
            match self.next() % 3 {
                0 if index < bytes.len() => bytes[index] = value,
                1 if index < bytes.len() => {
                    bytes.remove(index);
                }
                _ => bytes.insert(index, value),
            }
        }
        bytes
    }
}

fn setting(name: &str) -> Option<u64> {
    std::env::var(name)
        .ok()
        .map(|value| value.parse().unwrap_or_else(|_| panic!("{name}: integer")))
}

/// Mutate each fixture once per iteration and run `check` on the results
/// until the deadline. Each target mixes its own constant into the seed.
fn campaign(target: u64, fixtures: &[&[u8]], check: impl Fn(&[Vec<u8>])) {
    let seconds = setting("FIREWIZZ_MUTATION_SECONDS").unwrap_or(1);
    assert!((1..=120).contains(&seconds), "1 to 120 seconds");
    let seed = setting("FIREWIZZ_MUTATION_SEED").unwrap_or(1);
    assert_ne!(seed, 0, "seed must be nonzero");
    let state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ target;
    let mut random = Generator(if state == 0 { target } else { state });
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut count = 0u64;
    while Instant::now() < deadline {
        let inputs: Vec<_> = fixtures.iter().map(|f| random.mutate(f)).collect();
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| check(&inputs))) {
            eprintln!("mutation failure: seed={seed} target={target:#x} iteration={count}");
            for input in &inputs {
                eprintln!("  input: b\"{}\"", input.escape_ascii());
            }
            resume_unwind(panic);
        }
        count += 1;
    }
    assert!(count > 0);
    eprintln!("mutation target={target:#x} seed={seed} iterations={count} seconds={seconds}");
}

fn json_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    headers
}

fn tenant_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-tenant", HeaderValue::from_static("alpha"));
    headers
}

/// The example Item schema, restated independently of the compiler, plus the
/// control and direction-override part of the safe-string default (#37).
fn conforming_item(value: &Value) -> bool {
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

#[test]
#[ignore = "bounded mutation campaign; run explicitly"]
fn policy_documents() {
    assert!(Policy::compile(SPEC).is_ok());
    let (json, tenant) = (json_headers(), tenant_headers());
    campaign(0x1234_5678, &[SPEC], |inputs| {
        // Compiling must never panic; a compiled mutant must stay bounded
        // and must decide requests without panicking either.
        if let Ok(policy) = Policy::compile(&inputs[0]) {
            assert!((1..=512).contains(&policy.operations().count()));
            let _ = policy.validate(&Method::POST, "/api/items", None, &json, BODY);
            let _ = policy.validate(
                &Method::GET,
                "/api/items/7",
                Some("verbose=true"),
                &tenant,
                b"",
            );
        }
    });
}

#[test]
#[ignore = "bounded mutation campaign; run explicitly"]
fn request_bodies() {
    let policy = Policy::compile(SPEC).unwrap();
    let headers = json_headers();
    assert!(matches!(
        policy.validate(&Method::POST, "/api/items", None, &headers, BODY),
        Decision::Allow(_)
    ));
    campaign(0x2345_6789, &[BODY], |inputs| {
        let body = &inputs[0];
        if let Decision::Allow(operation) =
            policy.validate(&Method::POST, "/api/items", None, &headers, body)
        {
            assert_eq!(operation.template(), "/api/items");
            let value: Value = serde_json::from_slice(body).expect("allowed body is JSON");
            assert!(conforming_item(&value), "allowed body violates the schema");
        }
    });
}

#[test]
#[ignore = "bounded mutation campaign; run explicitly"]
fn paths_and_queries() {
    let policy = Policy::compile(SPEC).unwrap();
    let headers = tenant_headers();
    campaign(
        0x3456_789a,
        &[b"/api/items/123", b"verbose=true"],
        |inputs| {
            let (Ok(path), Ok(query)) = (
                std::str::from_utf8(&inputs[0]),
                std::str::from_utf8(&inputs[1]),
            ) else {
                return;
            };
            if let Decision::Allow(operation) =
                policy.validate(&Method::GET, path, Some(query), &headers, b"")
            {
                assert_eq!(operation.template(), "/api/items/{id}");
                // Canonical decimal 1..=9999: no sign, no leading zero.
                let id = path.strip_prefix("/api/items/").expect("route prefix");
                assert!(!id.starts_with('0'), "noncanonical id");
                assert!(id.parse::<u16>().is_ok_and(|id| (1..=9999).contains(&id)));
                assert!(matches!(query, "verbose=true" | "verbose=false"));
            }
        },
    );
}

/// A local backend that records every request Firewizz forwards.
struct Recorder {
    address: std::net::SocketAddr,
    seen: std::sync::Arc<std::sync::Mutex<Vec<http::Request<bytes::Bytes>>>>,
}

async fn recorder() -> Recorder {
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

/// Raw request bytes through the real listener and transport (#5). Whatever
/// reaches the backend must be a request the policy allows, and every
/// exchange must end within a bound: no hang, no smuggled second request.
#[test]
#[ignore = "bounded mutation campaign; run explicitly"]
fn raw_http_requests() {
    use firewizz::config::Mode;
    use firewizz::enforcement::CompiledPolicy;
    use firewizz::proxy::{Proxy, Upstream};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let policy = Policy::compile(SPEC).unwrap();
    let (address, seen, proxy) = runtime.block_on(async {
        let backend = recorder().await;
        let upstream = Upstream::parse(&format!("http://{}", backend.address)).unwrap();
        let compiled = Arc::new(CompiledPolicy::new(Policy::compile(SPEC).unwrap(), [1; 32]));
        let (proxy, events) =
            Proxy::new(upstream, compiled, Mode::Enforce, None, std::io::sink()).unwrap();
        let proxy = Arc::new(proxy);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(Arc::clone(&proxy).serve(listener, std::future::pending()));
        (address, backend.seen, (proxy, events))
    });
    let fixtures: [&[u8]; 3] = [
        b"GET /api/items/7?verbose=true HTTP/1.1\r\nHost: app.example\r\nX-Tenant: alpha\r\n\r\n",
        b"POST /api/items HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\nContent-Length: 38\r\n\r\n{\"name\":\"a\",\"quantity\":1,\"tags\":[\"a\"]}",
        b"POST /api/items HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n19\r\n{\"name\":\"a\",\"quantity\":1}\r\n0\r\n\r\n",
    ];
    campaign(0x4567_89ab, &fixtures, |inputs| {
        runtime.block_on(async {
            for input in inputs {
                let before = seen.lock().unwrap().len();
                let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
                // A half-close ends truncated input at once instead of after
                // the header or body timeout.
                let _ = socket.write_all(input).await;
                let _ = socket.shutdown().await;
                let mut response = Vec::new();
                let read =
                    tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response))
                        .await;
                assert!(read.is_ok(), "exchange did not end within 3 s");
                let seen = seen.lock().unwrap();
                assert!(seen.len() <= before + 1, "more than one request forwarded");
                for request in &seen[before..] {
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
            }
        });
    });
    // The oracle must have seen real traffic, not only rejections.
    let forwarded = seen.lock().unwrap().len();
    eprintln!("raw_http_requests forwarded={forwarded}");
    assert!(forwarded > 0);
    drop(proxy.0);
    drop(runtime);
    let _ = proxy.1.finish(Duration::from_secs(2));
}
