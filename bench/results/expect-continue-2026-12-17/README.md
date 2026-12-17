# M15-T49: `Expect: 100-continue` in the HTTP/1 client; the server's `100 Continue` in its turn (ADR-209, akit A332)

**Status: measured on `gpu51` under `quiet.sh` (one window, `2026-12-17 17:58:20–18:03:18` local,
140/140 rows, 137 clean, 3 `CONTENDED` excluded, 0 `CONTENDED_lost`, 0 errors; `/root/t49` cleaned
and services restored). See [report.md](report.md) for the numbers and decision (no production code
change; DEV-PLAN row `yes` / `yes`).**

## What is compared

ADR-209 (akit A332) consists of two commits: **`915182c53`** (`akio-http`: HTTP/1 client
`ClientOptions::expect_continue_timeout` and `ClientRequest::expect_continue_timeout` holding a
non-empty whole body until `100 Continue` or timeout, skipping the body on an early final
response; server sending `100 Continue` through a response position of its own and deferring it
until after a streaming handler runs on the head) and **`6c62a3566`** (`akio-http`: fix so a
detached or suspended streaming handler still gets `100 Continue`, checking `ctx.status().is_some()`
instead of `ctx.responded()`).

- **base** = `54b9c44ff` (`915182c53^`, the tree right before ADR-209).
- **feat** = `6c62a3566` (the ADR-209 tip, including the detached-handler fix; note that between
  `915182c53` and `6c62a3566` five unrelated commits landed: `akio-tun` `906c07749`+`99669e39d`,
  unused by `akio-http`, and ADR-208 `akio-timer` `2dae28ca4`+`dd5a64f17`+`372fd8a8d`, which
  measured 0.998× on HTTP/1 `baseline`).
- **cur** = the branch tree (main `c50b6bf92` + this harness). None of the three is called `main`.

Later main work is **cur drift, not ADR-209**: HTTP/1 user-space optimizations (ADR-211/215/223),
work-stealing / event-loop improvements, and the rest of main through `c50b6bf92`.

## Harness and the one difference

- **Base-compatible harness** (`crates/akio-http/examples/expect-continue-bench.rs`): uses only
  API present before `915182c53`, so the exact same source compiles in `base`, `feat`, and `cur`:
  - `client-get`: `Client` `GET /plaintext` (64 loops, 2 client + 2 server epoll threads, 2 s
    window after 0.3 s warm-up) — non-Expect fast path.
  - `client-post`: `Client` `POST /echo` with a 1 KiB body, no `Expect` header and no wait set —
    hits the client's whole-body non-empty branch checking `expect_continue_timeout == None`.
  - `client-post-stream`: `Client` `POST /stream` with a 1 KiB body, no `Expect` header, against
    a `Streaming` handler — hits the server's streaming path with `continue_slot = None`.
  - `server-expect-buf`: 32 raw keep-alive TCP clients sending `POST /echo` with
    `Expect: 100-continue` and a 1 KiB body, waiting for `HTTP/1.1 100 Continue\r\n\r\n` before
    sending the body — direct `base`/`feat`/`cur` A/B of raw `Conn::send` (`base`) vs
    response-position slot `100 Continue` (`feat`/`cur`).
- **New-API harness** (`crates/akio-http/examples/expect-continue-feat-bench.rs`): built on
  `feat` and `cur` only because `base` lacks `ClientOptions::expect_continue_timeout` /
  `ClientRequest::expect_continue_timeout` and streaming/detached `100 Continue` handling (**the
  one harness difference**):
  - `expect-buf`: `Client` (`expect_continue_timeout = 5 s`) `POST /echo` with
    `Expect: 100-continue` + 1 KiB body to buffered server (32 loops, 2 s).
  - `expect-stream`: same against a `Streaming` handler reading chunks and replying on
    `BodyEvent::End` (32 loops, 2 s).
  - `expect-detached`: same against a `Streaming` handler calling `ctx.detach()` and replying on
    `BodyEvent::End` (exercises `6c62a3566`'s fix / akit reverse-proxy pattern; 32 loops, 2 s).
  - `expect-reject`: `Client` sending 2,000 requests (16 concurrent loops) of `POST /reject` with
    `Expect: 100-continue` and a 64 KiB body to a `Streaming` handler answering `417` from the
    head alone; verifies 0 body bytes reach the server.

Everything runs in-process over loopback, pinned to CPUs 2-9 (`taskset -c 2-9`, `ulimit -n 65536`);
`cpu-us` is this process's CPU across all threads (`/proc/self/task`) per request.

## Scenarios

| Scenario | Trees | What it exercises | What it does not exercise |
|---|---|---|---|
| `client-get` | base/feat/cur | `Client` + `serve` non-Expect `GET /plaintext` fast path (req/s, CPU-us/req) | `Expect: 100-continue`, request bodies, TLS, HTTP/2 |
| `client-post` | base/feat/cur | `Client` + buffered `serve` non-Expect `POST /echo` 1 KiB (client's `expect_continue_timeout == None` option check) | `Expect: 100-continue` wait, streaming, TLS |
| `client-post-stream` | base/feat/cur | `Client` + `Streaming` handler non-Expect `POST /stream` 1 KiB (server's `continue_slot == None` path) | `Expect: 100-continue`, detached handler |
| `server-expect-buf` | base/feat/cur | 32 raw TCP clients sending `POST /echo` + `Expect: 100-continue` + 1 KiB; direct A/B of raw `Conn::send` (`base`) vs response-position slot (`feat`/`cur`) | pipelined ordering ahead of `100`, akio `Client`, streaming handler |
| `expect-buf` | feat/cur | `Client` (`expect_continue_timeout = 5 s`) + buffered `serve` `Expect: 100-continue` 1 KiB | base (no `expect_continue_timeout`), timeout expiry, redirect |
| `expect-stream` | feat/cur | `Client` + `Streaming` handler `Expect: 100-continue` 1 KiB | base, detached handler (`expect-detached`), early reject |
| `expect-detached` | feat/cur | `Client` + detached `Streaming` handler (`ctx.detach()`, `6c62a3566` fix) `Expect: 100-continue` 1 KiB | base, `915182c53` (timed out before `6c62a3566`), suspended handler |
| `expect-reject` | feat/cur | `Client` + `Streaming` handler answering `417` before body on 64 KiB `POST` (2,000 requests; verifies `server-body-bytes=0`) | base, `307` redirect carrying body once, timeout fallback sending body |

- **Hygiene & runner**: T41/T44/T50/T47 split driver (`run.sh` → `go.sh` → `window.sh` →
  `driver.sh` → `row.sh`): 7 rounds × (4 base/feat/cur + 4 feat/cur) = 140 rows, rotating order,
  short per-row processes, rows appended immediately, up to 2 retries on no-result, `STOP` after
  4 failures, resumable under `quiet.sh` until `ALLDONE`. Fixed `CONTENDED` and `CONTENDED_lost`
  rules; contended rows stay in `raw/rows.tsv` and are excluded from medians/ratios (`n` per cell
  is clean rows).

## Reproduce

```sh
bench/results/expect-continue-2026-12-17/tools/run.sh 7
bench/results/expect-continue-2026-12-17/tools/run.sh fetch
bench/results/expect-continue-2026-12-17/tools/run.sh clean
```

Local: `cargo build --release -p akio-http --example expect-continue-bench --example expect-continue-feat-bench`.

## Not measured

`PHASE_CONTINUE` timeout expiry sending the body anyway (no server `100 Continue`); `307`
redirect carrying the held body to a second target; pipelined responses ordered ahead of
`100 Continue` (covered by `tests/expect_continue.rs`); suspended (`ctx.suspend()`) streaming
handler; TLS / `io_uring` / event-loops scheduling; HTTP/2 (`H2Client` does not wait); streamed
client bodies (`ClientRequest::streamed`); other body sizes, concurrencies or CPUs; any
production change.
