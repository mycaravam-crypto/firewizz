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
