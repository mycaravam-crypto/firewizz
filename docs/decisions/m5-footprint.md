# M5: release binary footprint investigation

Status: measured; the build-profile and validator decisions below are open ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). Only the serde-saphyr feature trim is applied.

The stripped release binary grew from 294,720 bytes (M1) to 6,977,264 bytes once the policy compiler (M2) and the served transport (M3) were linked in. This record says where the size goes and what each option would save or cost.

Environment: x86_64-unknown-linux-gnu, rustc 1.100.1, release profile `lto = true`, `codegen-units = 1`, `strip = true`, 4-vCPU Intel Xeon 2.1 GHz cloud VM. Sizes are measured locally; CI on ubuntu-24.04 differs by about 0.02%. Timings are single-run indications on a shared VM, not benchmarks.

## Where the size goes

`cargo bloat --release --crates` on an unstripped build attributes 4.9 MiB of code (.text) as follows (estimates by design):

| Area | Crates | .text |
|---|---|---:|
| JSON Schema validator | jsonschema 1.6 MiB, regex-automata, regex-syntax, fancy-regex, aho-corasick, referencing, num-bigint, fluent-uri, data-encoding, jsonschema-regex, jsonschema-value | ~3.0 MiB |
| Rust standard library | std | 0.84 MiB |
| YAML policy parsing | granit-parser, serde-saphyr, annotate-snippets | ~0.6 MiB |
| Firewizz | firewizz | 0.24 MiB |
| HTTP transport | tokio, hyper, http | ~0.27 MiB |
| Config, JSON, digest | toml, toml-parser, serde_json, sha2 | ~0.17 MiB |

Outside code, the largest sections are unwind tables (.eh_frame and .gcc_except_table, ~0.6 MiB) and read-only data (.rodata 0.57 MiB, mostly Unicode and regex tables).

The validator is the dominant cost, even though the supported profile rejects `pattern` and every string `format`. Its regex engines, Unicode tables and email/UUID format validators are unconditional dependencies; jsonschema already runs with default features disabled, so no feature flag removes them.

## Options measured

| Option | Stripped size | Change | Cost |
|---|---:|---:|---|
| Current (main) | 6,977,264 | — | — |
| serde-saphyr `deserialize` only (applied) | 6,906,536 | −1.0% | None; drops unused serializer and comment retention, 15 fewer lockfile entries |
| `panic = "abort"` | 6,489,880 | −7.0% | A panic would end the whole process, not one connection; this is the open panic-strategy criterion in #3 |
| `opt-level = "s"` | 4,633,648 | −33.6% | Policy validation ~1.25 µs instead of ~0.6 µs per request; policy compile ~0.45 ms instead of ~0.3 ms |
| `opt-level = "z"` | 4,230,976 | −39.4% | Validation ~1.4–1.8 µs per request; compile ~0.6 ms |
| `opt-level = "s"` + `panic = "abort"` | 4,307,984 | −38.3% | Both of the above |

The timings come from a microbenchmark that validates one JSON POST and one GET with a query and header against the example policy. That is the policy cost only, not end-to-end latency; the M5 benchmark must measure the latter (#5) before a build-profile change.

## Validator alternatives (marginal size over a serde_json-only binary)

| Validator | Adds | Notes |
|---|---:|---|
| jsonschema 0.58.6 (current, no default features) | ~3.72 MB | Actively maintained, ~60M downloads |
| jsonschema 0.66.1 (latest) | ~4.47 MB | Larger; an upgrade is a maintenance decision, not a size win |
| boon 0.6.1 | ~2.21 MB | MIT OR Apache-2.0; last release January 2025 |

Switching to boon would save roughly 1.5 MB but trade an actively maintained dependency for one without a release in almost two years. Not recommended.

A purpose-built validator for the profile's small keyword set (`type`, bounds, `enum`, `multipleOf`, `items`, `properties`, `required`, `additionalProperties: false`) would remove most of the ~3 MB. AGENTS.md rule 7 and docs/POLICY.md currently forbid hand-rolling schema semantics, so this needs an explicit project decision, a differential test suite against a maintained validator, and fuzzing.

## Recommendation

1. Keep jsonschema for now; reconsider only with an explicit decision on rule 7.
2. Decide `opt-level = "s"` from the M5 end-to-end benchmark. The policy cost per request stays in the microsecond range, so it is likely acceptable for a network proxy, but that must be measured.
3. Decided in #3: keep unwinding (per-connection isolation, proven by a loopback test) and forgo the 7% that `panic = "abort"` would save.
4. Done: the budget (8,000,000 bytes) and the CI guard are in [m5-budgets.md](m5-budgets.md).

## Reproduce

```sh
cargo install cargo-bloat --locked
CARGO_PROFILE_RELEASE_STRIP=false cargo bloat --release --locked --crates -n 25
CARGO_PROFILE_RELEASE_OPT_LEVEL=s cargo build --release --locked && wc -c < target/release/firewizz
CARGO_PROFILE_RELEASE_PANIC=abort cargo build --release --locked && wc -c < target/release/firewizz
```
