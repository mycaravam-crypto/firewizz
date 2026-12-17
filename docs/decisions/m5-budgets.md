# M5: measured performance and release budgets

Status: first measurement; budgets set ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). Decides the one-request-per-connection question from [#3](https://github.com/mycaravam-crypto/firewizz/issues/3).

## Method

`tools/benchmark/run.sh 10 1000` on loopback. The backend (`tools/benchmark/backend.go`) is a Go `net/http` server that drains the body and answers `ok`; the policy (`tools/benchmark/openapi.yaml`) has a GET with path and query parameters, a typical JSON POST (51 bytes) and a PUT with a 64 KiB string. Firewizz runs the release build with default limits (32 connections) in enforce mode, events written to a file.

[oha](https://github.com/hatoo/oha) 1.17.0 drives each run for 10 seconds, open loop at a fixed offered rate of 1,000 requests/s with `--latency-correction` (no coordinated omission), at concurrency 1, 8 and 32, plus a closed-loop maximum-rate run at concurrency 32. Every request uses a new connection (`--disable-keepalive`) for both targets, because Firewizz serves one request per connection; "direct" is therefore the backend without keep-alive. Requests still in flight when a run ends are not counted as failures. Peak RSS is the Firewizz process's `VmHWM` after all runs of a scenario.

Environment: commit 0df4376, rustc 1.100.1 (20ddd0171 2026-11-25), Linux 6.18.44-fc-v2771, 4 CPUs, 16087.1 MiB; Intel Xeon 2.1 GHz shared cloud VM; stripped binary: 7175528 bytes; 10s per run; offered rate 1000/s; new connection per request. Load generator, backend and Firewizz share the 4 CPUs, so maximum rates are lower bounds for each component and are indications, not capacity claims.

## Results

| run | req/s | p50 ms | p95 ms | p99 ms | non-200 % |
|---|---:|---:|---:|---:|---:|
| get c1 direct | 1000 | 0.36 | 0.64 | 0.97 | 0 |
| get c1 proxied | 1000 | 0.62 | 1.25 | 2.19 | 0 |
| get c8 direct | 1000 | 0.34 | 0.51 | 0.72 | 0 |
| get c8 proxied | 1000 | 0.63 | 0.86 | 1.38 | 0 |
| get c32 direct | 1000 | 0.35 | 0.53 | 0.87 | 0 |
| get c32 proxied | 1000 | 0.63 | 0.88 | 1.67 | 0 |
| get c32 direct, max rate | 32634 | 0.79 | 2.37 | 3.95 | 0 |
| get c32 proxied, max rate | 12503 | 2.43 | 4.22 | 5.7 | 0.43 |
| get peak RSS (VmHWM) | 14368 KiB | | | | |
| post-typical c1 direct | 1000 | 0.37 | 0.7 | 1.16 | 0 |
| post-typical c1 proxied | 1000 | 0.64 | 1.27 | 1.99 | 0 |
| post-typical c8 direct | 1000 | 0.36 | 0.52 | 0.82 | 0 |
| post-typical c8 proxied | 1000 | 0.65 | 0.89 | 1.27 | 0 |
| post-typical c32 direct | 1000 | 0.36 | 0.53 | 0.78 | 0 |
| post-typical c32 proxied | 1000 | 0.69 | 0.92 | 1.19 | 0 |
| post-typical c32 direct, max rate | 33145 | 0.78 | 2.33 | 3.75 | 0 |
| post-typical c32 proxied, max rate | 13048 | 2.31 | 4.1 | 5.58 | 0.46 |
| post-typical peak RSS (VmHWM) | 13640 KiB | | | | |
| put-64KiB c1 direct | 1000 | 0.41 | 0.75 | 0.96 | 0 |
| put-64KiB c1 proxied | 925 | 385.82 | 727.9 | 746.64 | 0 |
| put-64KiB c8 direct | 1000 | 0.39 | 0.55 | 0.97 | 0 |
| put-64KiB c8 proxied | 1000 | 1.08 | 1.41 | 2.33 | 0 |
| put-64KiB c32 direct | 1000 | 0.39 | 0.61 | 2.08 | 0 |
| put-64KiB c32 proxied | 1000 | 1.07 | 1.39 | 2.61 | 0 |
| put-64KiB c32 direct, max rate | 24555 | 1.01 | 3.33 | 5.17 | 0 |
| put-64KiB c32 proxied, max rate | 4891 | 6.46 | 9.86 | 11.79 | 0.68 |
| put-64KiB peak RSS (VmHWM) | 21176 KiB | | | | |

## Reading

- **Overhead at a fixed rate.** For small and typical requests Firewizz adds about 0.3 ms at p50 and 0.3–1.3 ms at p99. A 64 KiB body adds about 0.7 ms at p50: policy validation of that body takes 0.19 ms (ASCII) to 0.52 ms (non-ASCII, dominated by the NFC check, #37) measured in isolation, and the rest is buffering and the second connection.
- **64 KiB at concurrency 1.** One connection at a time cannot sustain 1,000 requests/s when each takes about 1.1 ms, so the open-loop queue grows (p50 386 ms, 925 requests/s served). This is saturation of the offered load, not a stall: at concurrency 8 the same body is served at 1.08 ms p50.
- **Maximum rate.** About 12,500 small or 4,900 64 KiB requests/s at concurrency 32, against 32,600 and 24,600 direct. 0.4–0.7% of those connections are refused by the 32-connection admission limit (`connection_limit`): a closed-loop client reconnects before the previous connection's permit is released. No event was dropped.
- **Memory.** Peak RSS stays between 14 and 21 MiB, highest with 32 concurrent 64 KiB bodies.

## Decisions

- **One request per connection (#3): kept.** The measured cost is well under a millisecond at realistic rates, and it rules out pipelining and connection-reuse desynchronization by construction (`pipelined_requests_cannot_ride_behind_a_valid_one`). Revisit, with a new measurement, if one instance must serve more than about 10,000 requests/s.
- **Build profile:** unchanged (`opt-level = 3`, unwinding). Validation is not the bottleneck at these rates, so `opt-level = "s"` (−34% size, about twice the validation time, [footprint](m5-footprint.md)) is not worth deciding on size alone; it stays open.

## Budgets

| Budget | Value | Measured | Guard |
|---|---:|---:|---|
| Stripped x86_64 release binary | 8,000,000 bytes | 7,175,464 | CI fails above it (`Record release footprint`) |
| Added p50 latency, 1,000 requests/s, concurrency 8–32, bodies up to 64 KiB | 1 ms | 0.3–0.7 ms | `tools/benchmark/run.sh`, before each release |
| Added p99 latency, same workload | 3 ms | up to 1.3 ms | same |
| Peak RSS under the benchmark | 32 MiB | 21 MiB | same |

Latency and memory budgets apply to this reference environment; rerun both targets on the same host when comparing. A change that exceeds a budget needs a recorded reason here, not a raised number.
