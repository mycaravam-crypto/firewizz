# M5: measured performance and release budgets

Status: second measurement, with maximum-size bodies and slow clients; budgets set ([#5](https://github.com/mycaravam-crypto/firewizz/issues/5)). Decides the one-request-per-connection question from [#3](https://github.com/mycaravam-crypto/firewizz/issues/3).

## Method

`tools/benchmark/run.sh 10 1000` on loopback. The backend (`tools/benchmark/backend.go`) is a Go `net/http` server that drains the body and answers `ok`; the policy (`tools/benchmark/openapi.yaml`) has a GET with path and query parameters, a typical JSON POST (51 bytes), a PUT with a 64 KiB string and a PUT whose body is the largest one the fixed 1 MiB limit admits (16 strings of up to 65,536 characters; exactly 1,048,576 bytes). Firewizz runs the release build with default limits (32 connections) in enforce mode, events written to a file.

[oha](https://github.com/hatoo/oha) 1.17.0 drives each run for 10 seconds, open loop at a fixed offered rate of 1,000 requests/s with `--latency-correction` (no coordinated omission), at concurrency 1, 8 and 32 (100 requests/s for the 1 MiB body), plus a closed-loop maximum-rate run at concurrency 32. A last phase starts a fresh Firewizz process and opens 32 connections (the admission limit) at once, each sending the 1 MiB body in 40 pieces over 4 seconds, inside the 5-second body read timeout (`tools/benchmark/slow_clients.py`). Every request uses a new connection (`--disable-keepalive`) for both targets, because Firewizz serves one request per connection; "direct" is therefore the backend without keep-alive. Requests still in flight when a run ends are not counted as failures. Peak RSS is the Firewizz process's `VmHWM` after all runs of a scenario, and separately for the slow-client process.

Environment: commit 4c81fe3, rustc 1.100.1 (20ddd0171 2026-11-25), Linux 6.18.44-fc-v2771, 4 CPUs, 16087.1 MiB; Intel Xeon 2.1 GHz shared cloud VM; stripped binary: 7175704 bytes; 10s per run; offered rate 1000/s (100/s for 1 MiB); new connection per request. Load generator, backend and Firewizz share the 4 CPUs, so maximum rates are lower bounds for each component and are indications, not capacity claims. The first measurement (commit 0df4376, without the 1 MiB scenario) gave the same small and 64 KiB results within run-to-run noise.

## Results

| run | req/s | p50 ms | p95 ms | p99 ms | non-200 % |
|---|---:|---:|---:|---:|---:|
| get c1 direct | 1000 | 0.38 | 0.72 | 1.06 | 0 |
| get c1 proxied | 1000 | 0.68 | 1.4 | 2.66 | 0 |
| get c8 direct | 1000 | 0.37 | 0.54 | 0.77 | 0 |
| get c8 proxied | 1000 | 0.66 | 0.92 | 1.68 | 0 |
| get c32 direct | 1000 | 0.38 | 0.56 | 0.97 | 0 |
| get c32 proxied | 1000 | 0.66 | 0.94 | 1.62 | 0 |
| get c32 direct, max rate | 30175 | 0.87 | 2.51 | 4.1 | 0 |
| get c32 proxied, max rate | 11939 | 2.53 | 4.52 | 5.91 | 0.43 |
| get peak RSS (VmHWM) | 13116 KiB | | | | |
| post-typical c1 direct | 1000 | 0.38 | 0.72 | 1.15 | 0 |
| post-typical c1 proxied | 1000 | 0.71 | 1.43 | 2.41 | 0 |
| post-typical c8 direct | 1000 | 0.38 | 0.57 | 0.86 | 0 |
| post-typical c8 proxied | 1000 | 0.68 | 0.96 | 1.43 | 0 |
| post-typical c32 direct | 1000 | 0.39 | 0.57 | 0.79 | 0 |
| post-typical c32 proxied | 1000 | 0.7 | 0.97 | 1.31 | 0 |
| post-typical c32 direct, max rate | 32376 | 0.79 | 2.41 | 3.91 | 0 |
| post-typical c32 proxied, max rate | 12934 | 2.33 | 4.2 | 5.61 | 0.4 |
| post-typical peak RSS (VmHWM) | 13168 KiB | | | | |
| put-64KiB c1 direct | 1000 | 0.43 | 0.94 | 2.94 | 0 |
| put-64KiB c1 proxied | 950 | 252.76 | 444.05 | 488.8 | 0 |
| put-64KiB c8 direct | 1000 | 0.4 | 0.59 | 0.9 | 0 |
| put-64KiB c8 proxied | 1000 | 1.17 | 1.51 | 2.25 | 0 |
| put-64KiB c32 direct | 1000 | 0.4 | 0.58 | 0.79 | 0 |
| put-64KiB c32 proxied | 1000 | 1.15 | 1.45 | 1.87 | 0 |
| put-64KiB c32 direct, max rate | 24700 | 1.06 | 3.14 | 4.77 | 0 |
| put-64KiB c32 proxied, max rate | 5040 | 6.26 | 9.62 | 11.49 | 0.6 |
| put-64KiB peak RSS (VmHWM) | 20720 KiB | | | | |
| put-1MiB c1 direct | 100 | 1.1 | 1.37 | 2.01 | 0 |
| put-1MiB c1 proxied | 100 | 6.65 | 7.77 | 9.31 | 0 |
| put-1MiB c8 direct | 100 | 1.14 | 1.57 | 2.27 | 0 |
| put-1MiB c8 proxied | 100 | 6.3 | 7.75 | 8.78 | 0 |
| put-1MiB c32 direct | 100 | 1.1 | 1.41 | 1.94 | 0 |
| put-1MiB c32 proxied | 100 | 6.71 | 8.06 | 9.47 | 0 |
| put-1MiB c32 direct, max rate | 4888 | 5.95 | 13.41 | 18.27 | 0 |
| put-1MiB c32 proxied, max rate | 511 | 62.75 | 88.3 | 100.91 | 0.65 |
| put-1MiB peak RSS (VmHWM) | 94776 KiB | | | | |
| put-1MiB 32 slow clients, 4 s each | statuses {"200": 32} | | | | |
| put-1MiB slow clients peak RSS (VmHWM) | 47212 KiB | | | | |

## Reading

- **Overhead at a fixed rate.** For small and typical requests Firewizz adds about 0.3 ms at p50 and 0.3–1.5 ms at p99. A 64 KiB body adds about 0.75 ms at p50: policy validation of that body takes 0.19 ms (ASCII) to 0.52 ms (non-ASCII, dominated by the NFC check, #37) measured in isolation, and the rest is buffering and the second connection.
- **Maximum-size bodies.** A 1 MiB body adds about 5.5 ms at p50 (6.3–6.7 ms proxied against 1.1 ms direct), almost all of it validation, which grows linearly with the body. At maximum rate Firewizz serves about 510 such requests/s against 4,900 direct.
- **64 KiB at concurrency 1.** One connection at a time cannot sustain 1,000 requests/s when each takes about 1.1 ms, so the open-loop queue grows (p50 253 ms, 950 requests/s served). This is saturation of the offered load, not a stall: at concurrency 8 the same body is served at 1.17 ms p50.
- **Maximum rate.** About 12,000–13,000 small or 5,000 64 KiB requests/s at concurrency 32, against 30,000–32,000 and 24,700 direct. 0.4–0.7% of those connections are refused by the 32-connection admission limit (`connection_limit`): a closed-loop client reconnects before the previous connection's permit is released. No event was dropped.
- **Memory.** Peak RSS is 13 MiB for small requests and 21 MiB with 32 concurrent 64 KiB bodies. With 32 concurrent 1 MiB bodies at maximum rate it is 93 MiB, about 2.5 MiB per connection above the idle process: the buffered body, its parsed JSON value and validation state live at the same time. 32 slow clients holding 1 MiB bodies for 4 seconds each peak at 46 MiB, and all 32 requests succeed. Memory is bounded by the admission limit times the per-request maximum, not by the request rate.

## Decisions

- **One request per connection (#3): kept.** The measured cost is well under a millisecond at realistic rates, and it rules out pipelining and connection-reuse desynchronization by construction (`pipelined_requests_cannot_ride_behind_a_valid_one`). Revisit, with a new measurement, if one instance must serve more than about 10,000 requests/s.
- **Build profile:** unchanged (`opt-level = 3`, unwinding). Validation is not the bottleneck at these rates, so `opt-level = "s"` (−34% size, about twice the validation time, [footprint](m5-footprint.md)) is not worth deciding on size alone; it stays open.

## Budgets

| Budget | Value | Measured | Guard |
|---|---:|---:|---|
| Stripped x86_64 release binary | 8,000,000 bytes | 7,175,464 | CI fails above it (`Record release footprint`) |
| Added p50 latency, 1,000 requests/s, concurrency 8–32, bodies up to 64 KiB | 1 ms | 0.3–0.7 ms | `tools/benchmark/run.sh`, before each release |
| Added p99 latency, same workload | 3 ms | up to 1.3 ms | same |
| Peak RSS under the benchmark, bodies up to 64 KiB | 32 MiB | 21 MiB | same |
| Added p50 latency, 1 MiB body, 100 requests/s, concurrency 1–32 | 10 ms | 5.2–5.6 ms | same |
| Peak RSS, 32 concurrent 1 MiB bodies at maximum rate or from slow clients | 128 MiB | 93 MiB | same |

The 128 MiB memory budget is also the recommended container memory limit ([DOCKER-COMPOSE.md](../DOCKER-COMPOSE.md)), and the Compose smoke test runs under it. Latency and memory budgets apply to this reference environment; rerun both targets on the same host when comparing. A change that exceeds a budget needs a recorded reason here, not a raised number.
