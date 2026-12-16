# M2.1: parser and validator spike

Status: compatibility experiment passed. Raw parsing is preferred; production adoption remains subject to strict profile and dependency checks.

## Candidates

| Candidate | Composition | Reason |
|---|---|---|
| Raw | serde-saphyr 3.1.0, serde_json 1, jsonschema 0.58.6 (default features disabled) | Preserve document structure for explicit supported-key checks |
| Typed | Same plus openapiv3 2.2.0 | Compare typed OpenAPI 3.0 model and additional footprint |

openapiv3 is an Apache-2.0/MIT data model, not an enforcement engine; its documented round-trip behavior is not lossless. oas3 targets 3.1 and is not selected for the initial 3.0 scope. serde-saphyr documents duplicate YAML key rejection and configurable alias limits. jsonschema supports Draft 4 and explicit format validation, but OpenAPI 3.0 is not identical to Draft 4. Review the resolved transitive licenses and maintenance before adoption.

References: [openapiv3](https://docs.rs/crate/openapiv3/2.2.0), [serde-saphyr](https://docs.rs/crate/serde-saphyr/3.1.0), [jsonschema](https://docs.rs/jsonschema/0.58.6/jsonschema/), [oas3](https://docs.rs/oas3/latest/oas3/).

## Run

From the repository on Linux x86-64 with the pinned Rust toolchain installed:

```sh
bash tools/policy-spike.sh
```

The script creates disposable crates, generates their lockfiles, builds optimized binaries and runs assertions. It prints resolved dependency trees, license metadata, exact lockfiles and binary-size deltas against the existing CLI. Registry access is needed for the development experiment; the application must not fetch schemas. Candidate crates are never installed into the production manifest. The probe lockfiles are emitted as evidence, not used as production lockfiles. Before adoption commit the chosen production lockfile and run cargo-deny.

The probe checks a closed JSON object, default YAML 1.1 scalar coercion versus strict YAML options, ignored unknown and OpenAPI-only schema keywords, required fields, string bounds/types, duplicate YAML keys, default JSON duplicate-key collapse and disabled external reference retrieval. Both variants validate the same raw schema; the typed candidate additionally deserializes the OpenAPI document. This comparison measures a narrow experiment, not final application size or complete semantic correctness.

## Results (2026-12-16)

The `Policy spike` workflow runs `bash tools/policy-spike.sh` on every pull request that changes it (Ubuntu 24.04, x86_64-unknown-linux-gnu, pinned rustc 1.100.1, stripped LTO build); its job log contains the resolved lockfiles and licence metadata. Figures below are from [policy spike run 49780697319](https://github.com/mycaravam-crypto/firewizz/actions/runs/49780697319); a local run on the same toolchain was within 1.2 KB. All assertions passed. Dependency counts are unique `cargo tree` entries including the probe crate itself, not a production SBOM; lockfiles are freshly resolved on each run, so sizes can drift slightly.

| Candidate | Composition | Dependency entries | Binary (bytes) | Delta from M1 (294,720) |
|---|---|---|---|---|
| parse-only | serde-saphyr, serde_json | 25 | 1,280,912 | +986,192 |
| raw | + jsonschema (no default features) | 92 | 6,020,672 | +5,725,952 |
| typed | + openapiv3 | 95 | 7,620,520 | +7,325,800 |

Observed behaviour:

- **YAML scalars:** serde-saphyr's defaults resolve `yes`/`no`/`on`/`off`/`y`/`n` to booleans (YAML 1.1), so `enum: [yes, no]` silently becomes `[true, false]`. With `strict_booleans`, `leading_zero_numbers_as_strings`, `allow_numeric_underscores: false`, `merge_keys: Error` and `reject_unsupported_tags` these stay strings and merge keys and custom tags are rejected. Duplicate keys are rejected by default. The compiler must always parse with these strict options.
- **Typed model:** openapiv3 accepts unknown fields at the root and operation level and drops them silently. It adds 1.6 MB without improving strictness, so it fails this gate's "do not silently drop unsupported fields" rule. Prefer raw parsing.
- **Validator:** jsonschema ignores unknown keywords, so a misspelled bound such as `maxLenght` fails open; it also ignores OpenAPI's `nullable`. Draft 4 handles boolean `exclusiveMaximum` as OpenAPI 3.0 does and rejects `1.0` for `type: integer`. jsonschema accounts for roughly 4.7 MB and 67 dependency entries, including a backtracking regex engine (fancy-regex), num-bigint, and email/URI/UUID format support.
- **Licences:** the raw tree includes `borrow-or-share` under MIT-0 (via jsonschema), which the current `deny.toml` allowlist does not permit; `foldhash` (Zlib), `encoding_rs` (BSD-3-Clause component) and `unicode-ident` (Unicode-3.0) are allowed.

Open decision for M2: jsonschema needs a compiler-side keyword allowlist and OpenAPI-to-Draft-4 mapping in any case, and costs about 4.7 MB. The alternative is a purpose-built validator for the narrow, closed profile on top of the parse-only stack (~1 MB). That contradicts the AGENTS.md rule against hand-rolled schema semantics, so it needs an explicit, recorded exception with independent contract fixtures before it is chosen. Measure a regex dependency separately for `pattern` either way.

## Decision gate

Record actual outputs, dependency counts, binary deltas, licenses and maintenance/advisory assessment before choosing a stack. Prefer raw parsing if typed parsing adds footprint without improving strictness. Do not silently drop unsupported fields.

Still required: YAML alias/tag/key-collision checks, strict duplicate JSON parsing, explicit schema keyword allowlist, local-reference restrictions and bounds, route/parameter semantics, numeric and format semantics, config and policy digest. No policy check command or listener until the compiler is ready.
