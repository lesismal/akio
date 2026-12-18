# M15-T54: HTTP/1 responses encoded straight into the send queue (`HttpConfig::encode_into_send_queue`, ADR-223)

**Status: measured on `gpu51` under `quiet.sh` (one window, `2026-12-17 18:54:09–19:04:29` local /
`10:54:09–11:04:29` UTC, `196/196` rows, `191` clean, `5` `CONTENDED` excluded, `0`
`CONTENDED_lost`, `0` errors; `/root/m15-t54` cleaned and host verified idle in
`raw/host-after-clean.txt`). See [report.md](report.md) for the numbers and decision (candidate
`0ec9d7d50` not landed, production files reverted to `c2e27e561`; DEV-PLAN row `yes` / `yes`).**

## What is compared

Two questions are measured in one rotating A/B:
1. **ADR-223 `on` vs `off` ceiling on `main`** (`c2e27e561`): whether
   `HttpConfig::encode_into_send_queue` still saves what ADR-223 designed it to save across
   in-process pipelining (`encode_plain` and `Response::encode` + custom header) and live loopback
   `h2load --h1` (`epoll` event loops, `work stealing`, `io_uring`).
2. **Candidate optimization `cur` (`0ec9d7d50`) vs `base` (`c2e27e561`)**: Prototype 2A testing
   single-site `encode` monomorphization in `ConnInner::send_encoded` (`#[inline(never)]
   prepare_tail`, `#[cold] drop_empty_tail`, `#[inline(never)] fill_with_queued`), `#[inline]`
   `ConnInner::ordered_sent` / `ResponseSlot`, exact `plain_hint`, `encode_plain` fast path for
   HTTP/1.1 200 keep-alive `text/plain` / `application/json`, pre-formatted `DateCache::end_line`, and
   checking `c.checked` before `akio_core::timer::firing()`.

- **base** = `c2e27e561` (`c2e27e561e62778cded37bed07403e6cb5004582`, current `main`).
- **cur** = `0ec9d7d50` (candidate Prototype 2A; reverted from `akio-core` / `akio-http` after measurement).

## Harness

Zero harness source difference (`crates/akio-http/examples/encode-sendq-bench.rs` compiled
identically in `base` and `cur`, using only API present at `c2e27e561`):
- `inproc <off|on> 800000 plain`: 16-request pipelined virtual connection (`h1_user_path.rs` loop),
  `GET /pipeline` answering `"ok"` via `Context::text` (`encode_plain`), pinned to CPUs `2-9`.
- `inproc <off|on> 800000 hdr`: same loop on `GET /hdr` answering `Response::text(200, "Hello, World!").header("x-b", "1")` (`Response::encode` / `send_into_queue`), pinned to CPUs `2-9`.
- `server 127.0.0.1:<port> 4 <epoll|ws|uring> <off|on>`: 4-thread server on CPUs `0-3` driven by
  `taskset -c 4-11 h2load -D 2 -t 8 --h1 -c 256` (`-m 16` for pipelined; 1 s warm-up unmeasured):
  - `epoll-ka-{off,on}`: `epoll` event loops, `/plaintext`, no pipelining.
  - `epoll-pipe-{off,on}`: `epoll` event loops, `/plaintext`, 16-deep pipeline (`-m 16`).
  - `ws-pipe-{off,on}`: `work stealing` (`io_threads(4)` on `epoll`), `/plaintext`, `-m 16`.
  - `uring-pipe-{off,on}`: `io_uring` event loops, `/plaintext`, `-m 16`.
  - `epoll-hdr-{off,on}`: `epoll` event loops, `/hdr` (`Response::encode` + header), `-m 16`.

- **Hygiene & runner**: 7 rounds × 7 workloads × 2 modes (`off`/`on`, flipped on even rounds) ×
  2 trees (`base`/`cur`, alternating order) = `196` rows, short per-row processes, ports
  `18200+` below Linux ephemeral range, resumable under `quiet.sh` until `ALLDONE`. Fixed
  `CONTENDED` and `CONTENDED_lost` rules; contended rows stay in `raw/rows.tsv` and are excluded
  from clean medians/ratios (`n` per cell = 6–7 clean rows).

## Reproduce

```sh
bench/results/h1-encode-sendq-2026-12-17/tools/run.sh 7
bench/results/h1-encode-sendq-2026-12-17/tools/run.sh fetch
bench/results/h1-encode-sendq-2026-12-17/tools/run.sh clean
```

Local in-process check:
`cargo clippy -p akio-http --example encode-sendq-bench -- -D warnings` and
`cargo run --release -p akio-http --example encode-sendq-bench -- inproc on 200000 plain`.

## Not measured

TLS / kTLS fallback paths (`send_encoded_apart`, covered by unit tests in
`crates/akio-http/tests/encode_into_queue.rs`); `ResponseSlot` deferred/cross-thread fills;
bodies exceeding `RING_COALESCE` (1 KiB) or `RING_TAIL` (4 KiB); HTTP/2 and HTTP/3; non-loopback
networks; PGO / fat LTO builds; Apple M-series multi-round runs beyond local sanity checks.
