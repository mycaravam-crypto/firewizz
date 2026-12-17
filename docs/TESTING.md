# Verification strategy

Tests are part of each increment, not a final cleanup phase.

| Level | Evidence |
|---|---|
| Unit | Deterministic policy compilation, matching, decision and limits tests |
| Contract | Independently authored valid/invalid fixtures for each supported OpenAPI construct; unsupported constructs fail startup |
| Integration | Real loopback listener and recording backend; denied requests send zero bytes; allowed requests preserve semantics |
| Security | Ambiguous/malformed inputs, policy trust boundary, redaction, dependency checks and bounded local fuzzing |
| Resilience | Slow clients, concurrency saturation, upstream outage, logging failure, shutdown and restart/rollback, policy reload (valid, invalid, startup-setting change, in-flight requests, coalesced triggers, shutdown during reload) |
| Performance | Direct vs proxied p50/p95/p99 latency, RPS, peak RSS and stripped binary size |
| Deployment | Non-root container, isolated backend, read-only policy, smoke test |

Do not treat another implementation as the correctness oracle. Derive expected results from the supported specification and documented restrictions. Differential comparison with representative backend frameworks is still useful to find interpretation mismatches; a mismatch is investigated against the specification, not resolved by copying either side. Tests must assert observable decisions and upstream behavior, not merely internal function calls.

## Quality gates

Once the crate exists:
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

Use standard dependency advisory/license tooling with a reviewed exception policy. Run targeted local fuzz tests when parsing and validation are introduced; if the fuzzing tool needs a non-stable toolchain, pin it separately from the release toolchain. Keep regression fixtures for confirmed defects. No default test requires external network services.

## Footprint and release evidence

Measure on documented OS, hardware, compiler, dependency lock, release flags, request sizes, concurrency and warmup. Compare the same backend directly and through Firewizz; record repeatable runs and error rates. Use Powerwizz or equivalent local tooling; do not introduce a bespoke load framework. Latency measurements must use a fixed request rate (open model) so slow responses are not hidden by coordinated omission.

Track binary size, baseline and peak RSS, CPU, throughput and latency distribution. Establish numeric budgets in M5 based on representative measurements, then guard against regressions. Verify aggregate bounded memory at maximum permitted concurrency and body sizes.

Release requires passing M1–M6 acceptance criteria, a reviewed threat model, dependency evidence and documented residual risks. These gates support functional suitability, reliability, performance efficiency, security and maintainability; they do not establish ISO certification.

## Stable mutation campaigns

Run the deterministic-seed, time-bounded mutation tests against synthetic local policy, body and path/query fixtures:

```sh
FIREWIZZ_MUTATION_SECONDS=15 cargo test --release --locked --test mutation -- --ignored --nocapture --test-threads=1
```

The dedicated workflow runs each target for at least 15 seconds of campaign wall time, records the seed and completed iteration count, and has an outer job timeout. Campaign duration is configurable from 1 to 120 seconds per target (`FIREWIZZ_MUTATION_SECONDS`). Pull requests always replay seed 1; set `FIREWIZZ_MUTATION_SEED` (or the workflow's manual `seed` input) to explore a different, equally reproducible input sequence.

Each campaign checks that compiling and validating never panic and that every allowed input really conforms: an allowed body satisfies the example Item schema (restated independently of the compiler), an allowed path has a canonical id from 1 to 9999 and only `verbose=true|false`, and a compiled mutant policy stays within the operation limit and decides requests without panicking. A fourth campaign, `raw_http_requests`, mutates complete request bytes (a GET with query and header, a Content-Length POST and a chunked POST) and sends them through the real listener, transport and policy to a recording loopback backend ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). Every request that reaches the backend must re-validate as allowed under the policy, at most one request may be forwarded per connection, and every exchange must end within 3 seconds. The client half-closes after writing, so truncated input ends at once instead of waiting for a timeout. Most mutants are rejected, so only a small share is forwarded (65 of about 41,600 exchanges in a 5-second run); the campaign fails if none is. It is still not coverage-guided fuzzing. On a failure the test prints the seed, the iteration and the exact inputs. Inputs are generated from committed fixtures and never retrieved from live traffic. These tests are supplemental stable-toolchain mutation checks, not coverage-guided fuzzing; they do not prove absence of parser defects or memory exhaustion. Full HTTP byte coverage, independent backend differential tests and resource measurements remain separate acceptance criteria. Promote any confirmed failure to a deterministic regression fixture before fixing it.
