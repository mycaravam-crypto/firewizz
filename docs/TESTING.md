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

Each campaign checks that compiling and validating never panic and that every allowed input really conforms: an allowed body satisfies the example Item schema (restated independently of the compiler), an allowed path has a canonical id from 1 to 9999 and only `verbose=true|false`, and a compiled mutant policy stays within the operation limit and decides requests without panicking. A fourth campaign, `raw_http_requests`, mutates complete request bytes (a GET with query and header, a Content-Length POST and a chunked POST) and sends them through the real listener, transport and policy to a recording loopback backend ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). Every request that reaches the backend must re-validate as allowed under the policy, at most one request may be forwarded per connection, and every exchange must end within 3 seconds. The client half-closes after writing, so truncated input ends at once instead of waiting for a timeout. Most mutants are rejected, so only a small share is forwarded (65 of about 41,600 exchanges in a 5-second run); the campaign fails if none is. On a failure the test prints the seed, the iteration and the exact inputs. Inputs are generated from committed fixtures and never retrieved from live traffic. These tests are supplemental stable-toolchain mutation checks, not coverage-guided fuzzing; they do not prove absence of parser defects or memory exhaustion. The coverage-guided targets below reuse the same oracles (`tests/common`). Promote any confirmed failure to a deterministic regression fixture before fixing it.

## Coverage-guided fuzzing

`fuzz/` is a separate crate and workspace for [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) 0.13.2 (libFuzzer, AddressSanitizer). It has its own pinned nightly toolchain (`fuzz/rust-toolchain.toml`) and lockfile, so the release build keeps its stable toolchain and dependency set ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). It runs locally only on loopback, with no network access. Its only dependency beyond the main crate's is `libfuzzer-sys` 0.4.13 (MIT OR Apache-2.0, maintained by rust-fuzz; it bundles LLVM's libFuzzer under Apache-2.0 with LLVM exception). Fuzz builds are never shipped, and `cargo deny` checks only the release crate.

| Target | Input | Oracle |
|---|---|---|
| `policy_compile` | Policy document bytes | Compiling never panics; a compiled policy has 1 to 512 operations and decides requests without panicking |
| `request_body` | JSON body for `POST /api/items` of the example policy | An allowed body satisfies the independently restated Item schema and the safe-string default |
| `path_query` | Request target, split at the first `?` | An allowed target is a canonical item id from 1 to 9999 with, optionally, only `verbose=true\|false` |
| `raw_http` | Complete request bytes through the real listener, transport and policy to a recording loopback backend | Every forwarded request re-validates as allowed, at most one is forwarded per connection, and every exchange ends within 3 seconds |

Seeds are committed under `fuzz/corpus/<target>`. Run a target with:

```sh
cargo install --locked cargo-fuzz --version 0.13.2
cd fuzz
cargo fuzz run --release raw_http "$(mktemp -d)" corpus/raw_http -- -max_total_time=60 -rss_limit_mb=2048 -timeout=10
```

The first directory collects new corpus entries, so the committed seeds stay unchanged. The [fuzz workflow](../.github/workflows/fuzz.yml) runs every target for 60 seconds on pull requests that touch source, oracle or fuzz files, and for 20 minutes each night. It also replays any committed `fuzz/regressions/<target>` inputs, and prints failing inputs as escaped bytes. A confirmed failure becomes a regression input under `fuzz/regressions/<target>` and, where it shows a Firewizz defect, a deterministic test in the main crate.

First local run (60 seconds per target, 4 shared CPUs): `policy_compile` 68,000 executions, `request_body` 553,000, `path_query` 881,000 and `raw_http` 46,000. None found a Firewizz defect. One finding was an oracle error: `verbose` is optional in the example policy, so a target without a query is correctly allowed. That input is now a seed. Fuzzing finds defects; it does not prove their absence.

## Differential testing

`tools/differential/run.sh` sends 57 path, query, header and JSON edge cases directly to an ASP.NET Core minimal API that mirrors the example policy, and through Firewizz to the same backend. It fails when Firewizz forwards a request that the backend reads differently from the strict reading Firewizz validates. It needs docker and runs only on loopback. The [differential workflow](../.github/workflows/differential.yml) runs it on pull requests that touch source, the example policy or the harness. Results and the backend assumptions are in [m5-differential-aspnet.md](decisions/m5-differential-aspnet.md).
