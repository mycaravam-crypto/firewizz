//! Request targets against the example policy. The input is split at the
//! first `?` into path and query; an allowed target must be a canonical item
//! id with, optionally, only `verbose=true|false`.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{SPEC, assert_conforming_item_get, tenant_headers};
use firewizz::policy::{Decision, Policy};
use http::{HeaderMap, Method};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static POLICY: LazyLock<Policy> = LazyLock::new(|| Policy::compile(SPEC).unwrap());
static HEADERS: LazyLock<HeaderMap> = LazyLock::new(tenant_headers);

fuzz_target!(|data: &[u8]| {
    let Ok(target) = std::str::from_utf8(data) else {
        return;
    };
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    if let Decision::Allow(operation) = POLICY.validate(&Method::GET, path, query, &HEADERS, b"") {
        assert_eq!(operation.template(), "/api/items/{id}");
        assert_conforming_item_get(path, query);
    }
});
