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

The probe checks a closed JSON object, required fields, string bounds/types, duplicate YAML keys, default JSON duplicate-key collapse and disabled external reference retrieval. Both variants validate the same raw schema; the typed candidate additionally deserializes the OpenAPI document. This comparison measures a narrow experiment, not final application size or complete semantic correctness.

## Decision gate

Record actual outputs, dependency counts, binary deltas, licenses and maintenance/advisory assessment before choosing a stack. Prefer raw parsing if typed parsing adds footprint without improving strictness. Do not silently drop unsupported fields.

Still required: YAML alias/tag/key-collision checks, strict duplicate JSON parsing, explicit schema keyword allowlist, local-reference restrictions and bounds, route/parameter semantics, numeric and format semantics, config and policy digest. No policy check command or listener until the compiler is ready.

## Measured result

[Policy spike run 2](https://github.com/mycaravam-crypto/firewizz/actions/runs/49779131964), Ubuntu 24.04, x86_64-unknown-linux-gnu, pinned Rust 1.100.1, stripped LTO build. Baseline: 294,720 bytes.

| Candidate | Unique dependency tree entries | Binary bytes | Delta from baseline |
|---|---:|---:|---:|
| Typed | 95 | 7,609,424 | 7,314,704 |
| Raw | 92 | 6,010,048 | 5,715,328 |

Both candidates passed the shared assertions. Prefer raw parsing: the typed model adds 1,599,376 bytes without establishing stronger validation of unsupported keys. Counts are the experiment's unique tree entries, not a production SBOM. The job log includes the resolved lockfiles and license metadata. Strict duplicate-key parsing, bounded YAML, exact supported-key checks and production dependency audit remain mandatory before enabling enforcement.
