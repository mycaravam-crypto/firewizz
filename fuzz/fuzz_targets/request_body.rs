//! JSON request bodies against the example policy: an allowed body must
//! satisfy the independently restated Item schema.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{SPEC, conforming_item, json_headers};
use firewizz::policy::{Decision, Policy};
use http::{HeaderMap, Method};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use std::sync::LazyLock;

static POLICY: LazyLock<Policy> = LazyLock::new(|| Policy::compile(SPEC).unwrap());
static HEADERS: LazyLock<HeaderMap> = LazyLock::new(json_headers);

fuzz_target!(|body: &[u8]| {
    if let Decision::Allow(operation) =
        POLICY.validate(&Method::POST, "/api/items", None, &HEADERS, body)
    {
        assert_eq!(operation.template(), "/api/items");
        let value: Value = serde_json::from_slice(body).expect("allowed body is JSON");
        assert!(conforming_item(&value), "allowed body violates the schema");
    }
});
