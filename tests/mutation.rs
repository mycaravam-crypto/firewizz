//! Reproducible bounded mutation campaign on the stable release toolchain.
//! This is not coverage-guided fuzzing. All inputs are local synthetic fixtures.
use firewizz::policy::{Decision, Policy};
use firewizz::route::{compile_routes, match_route};
use http::{HeaderMap, HeaderValue, Method};
use std::time::{Duration, Instant};

const SPEC: &[u8] = include_bytes!("../examples/openapi.yaml");
const BODY: &[u8] = br#"{"name":"a","quantity":1,"tags":["a"]}"#;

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

fn campaign(mut run: impl FnMut(&mut Generator), seed: u64) {
    let seconds = std::env::var("FIREWIZZ_MUTATION_SECONDS")
        .ok()
        .map(|value| value.parse::<u64>().expect("integer duration"))
        .unwrap_or(1);
    assert!((1..=120).contains(&seconds));
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut random = Generator(seed);
    let mut count = 0u64;
    while Instant::now() < deadline {
        run(&mut random);
        count += 1;
    }
    assert!(count > 0);
    eprintln!("mutation seed={seed} iterations={count} seconds={seconds}");
}

#[test]
#[ignore = "bounded mutation campaign; run explicitly"]
fn policy_documents() {
    assert!(Policy::compile(SPEC).is_ok());
    campaign(
        |random| {
            let bytes = random.mutate(SPEC);
            if let Ok(policy) = Policy::compile(&bytes) {
                assert!((1..=512).contains(&policy.operations().count()));
            }
        },
        0x1234_5678,
    );
}

#[test]
#[ignore = "bounded mutation campaign; run explicitly"]
fn request_bodies() {
    let policy = Policy::compile(SPEC).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    assert!(matches!(
        policy.validate(&Method::POST, "/api/items", None, &headers, BODY),
        Decision::Allow(_)
    ));
    campaign(
        |random| {
            let bytes = random.mutate(BODY);
            if let Decision::Allow(operation) =
                policy.validate(&Method::POST, "/api/items", None, &headers, &bytes)
            {
                assert_eq!(operation.template(), "/api/items");
                assert!(serde_json::from_slice::<serde_json::Value>(&bytes).is_ok());
            }
        },
        0x2345_6789,
    );
}

#[test]
#[ignore = "bounded mutation campaign; run explicitly"]
fn paths_and_queries() {
    let policy = Policy::compile(SPEC).unwrap();
    let routes = compile_routes(&["/api/items/{id}"]).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-tenant", HeaderValue::from_static("alpha"));
    campaign(
        |random| {
            let path = random.mutate(b"/api/items/123");
            let query = random.mutate(b"verbose=true");
            if let (Ok(path), Ok(query)) =
                (std::str::from_utf8(&path), std::str::from_utf8(&query))
                && let Decision::Allow(operation) =
                    policy.validate(&Method::GET, path, Some(query), &headers, b"")
            {
                assert_eq!(match_route(&routes, path), Ok(Some(0)));
                assert_eq!(operation.template(), "/api/items/{id}");
                assert!(matches!(query, "verbose=true" | "verbose=false"));
            }
        },
        0x3456_789a,
    );
}
