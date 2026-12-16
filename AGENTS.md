# Engineering instructions

Follow the [Wizz engineering standard](https://github.com/mycaravam-crypto/smartwizz/blob/main/ENGINEERING_STANDARD.md) and the project-specific rules below.

1. Quality over quantity. Implement only current issue acceptance criteria. No speculative scaffolding, generic frameworks, unused configuration or dependencies.
2. One crate, one responsibility per module. Prefer pure functions for policy decisions. Isolate I/O. Extract abstractions only for proven needs.
3. Safe Rust in application code. Use typed decisions and errors where callers branch; avoid panics on external input. Reject unknown configuration fields.
4. Fail closed in enforcement mode. No upstream bytes before complete successful request validation. Invalid policies do not start a listener.
5. Bound input sizes, work, queues, connections and time. No unbounded retries. Measure before optimizing.
6. Never persist payloads, headers, raw URLs, query values, credentials or validation excerpts. Use stable reason codes and policy-defined route templates.
7. Do not hand-roll HTTP parsing or schema semantics. Verify library behavior against the documented supported profile.
8. Add deterministic tests for observable behavior, negative cases and failure paths. Default tests use local fixtures and loopback only.
9. Add dependencies only when needed; review maintenance, license, advisories, transitive features and footprint. Commit the lockfile.
10. Before completion run cargo fmt --check, cargo clippy --all-targets --locked -- -D warnings, cargo test --locked and cargo build --release --locked once the crate exists. Report anything not run or failed.
11. Keep README, PLAN and relevant docs accurate. Do not claim implemented functionality or performance without evidence. Reference the issue for deliberate limitations.

Do not weaken tests or security invariants to make a change pass. Preserve the existing license and required third-party notices.
