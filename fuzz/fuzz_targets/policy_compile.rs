//! Untrusted policy bytes: compiling must never panic, and a compiled policy
//! must stay within the operation limit and decide requests without panicking.
#![no_main]

#[path = "../../tests/common/mod.rs"]
mod common;

use common::{BODY, json_headers, tenant_headers};
use firewizz::policy::Policy;
use http::Method;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(policy) = Policy::compile(data) {
        assert!((1..=512).contains(&policy.operations().count()));
        let _ = policy.validate(&Method::POST, "/api/items", None, &json_headers(), BODY);
        let _ = policy.validate(
            &Method::GET,
            "/api/items/7",
            Some("verbose=true"),
            &tenant_headers(),
            b"",
        );
    }
});
