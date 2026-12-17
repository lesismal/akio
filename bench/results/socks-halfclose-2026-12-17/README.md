# M15-T47: `akio-socks`'s tunnels pass a half-close on; early data passed on when the upstream opens (ADR-191 phase 3, akit A312)

**Status: run and reported in [report.md](report.md) (2026-12-17 16:41:28-16:50:47 local /
08:41:28-08:50:47 UTC on `gpu51` under `quiet.sh`, one window): 330/330 rows, 0
failed/zero-rate rows, 0 retries, 37 rows CONTENDED (kept in `raw`, labels kept, excluded from
medians/ratios with clean n per cell), 0 CONTENDED_lost, 293 clean rows, clean n 2-5 per cell,
no rerun. The row is benchmarked **yes**, optimized **yes (checked, no further pass; no
production change)**.** This file is the method and the reproduction.

## What is compared

The ADR-191 phase 3 / A312 commit for `akio-socks`, `akio-http` and `akio-turn` is **`ddeac74cd`**
(`akio-socks, akio-http, akio-turn: tunnels pass a half-close on (A312)`): the HTTP/1 `CONNECT`
tunnel, the SOCKS session and the upstream override `on_eof` and call `Relay::eof`, adding
`ProxyConfig::half_close` / `Socks::half_close` (default `true`), `RawHandler::on_eof` and
`RawConn::shutdown_write_after_send`; early data (up to `HIGH_WATER`) and a meanwhile client EOF
now live in `Slot::early: Mutex<Early>` + `Slot::half_close: bool` and are flushed when the
upstream opens. **base** = `575ab8fe0` (`ddeac74cd^`, the tree right before `ddeac74cd`); **feat**
= `ddeac74cd`; **cur** = the branch tree (main `ec09a8f2e` + this harness). None of the three is
called `main`.

Later main work is **cur drift, not `ddeac74cd`**: M15-T18 (`3f294a06a`, which cached `Arc<Relay>`
on the handler so client reads skip `Slot::conn`), ADR-240 (`15e573621`), and the rest of main
through `ec09a8f2e`.

## Harness (zero source difference across trees)

Both binaries use only API that existed before `ddeac74cd` (`Socks::new`, `ProxyConfig`,
`Destinations::Any`, `connect_proxy_with`, `akio_http::serve`, `Handler::on_eof`), so the exact
same source builds identically in `base`, `feat` and `cur`:

- `crates/akio-socks/examples/socks-halfclose-bench.rs` (default System allocator, zero allocator
  instrumentation overhead):
  - `bulk`: 8 clients upload 256 KiB writes through a 2-thread proxy (`socks` or HTTP `connect`)
    to a sink over loopback (0.5 s warm-up, 2 s measured); reports Gbit/s and process CPU-s per GB
    (`/proc/self/task`).
  - `echo`: 32 clients do 64-byte round trips through a 2-thread proxy (`socks` or HTTP `connect`)
    to a 2-thread epoll echo upstream (0.5 s warm-up, 2 s measured); reports round trips/s and
    process CPU-us per round trip.
  - `halfclose` (run on `feat` and `cur` only; `base` closes the tunnel on client EOF instead of
    forwarding the half-close and early data): 16 client threads complete 2,000 tunnels (`socks` or
    HTTP `connect`) where each client sends its pipelined handshake + 64 bytes of early payload +
    `shutdown(Write)` in one shot before reading the proxy reply, and verifies the exact 64-byte
    reply from an upstream that answers only in `on_eof`; reports tunnels/s and process CPU-us per
    tunnel.
- `crates/akio-socks/examples/socks-halfclose-mem.rs` (installs a `Counting` global allocator;
  kept separate so throughput/latency rows have zero allocator overhead):
  - `mem`: warms 1 tunnel, then opens 2,000 idle tunnels (`socks` or HTTP `connect`, each verified
    with a 4-byte `ping`/`pong`) to the echo upstream; reports process RSS bytes/tunnel
    (`/proc/self/statm`), live heap bytes/tunnel, and allocations/tunnel.

Backends / scheduling (matching `relay-bench` and ADR-191's prior A/Bs):
- `ws`: `Backend::Epoll` with `AKIO_DEFAULT_SCHEDULING=work-stealing`
- `el`: `Backend::Epoll` with `AKIO_DEFAULT_SCHEDULING=event-loops`
- `uring`: `Backend::IoUring(Default::default())`

Everything runs in-process over loopback, pinned to CPUs 2-9 (`taskset -c 2-9`).

## Scenarios

| Scenario | Trees | What it exercises | What it does not exercise |
|---|---|---|---|
| `socks-bulk-{ws,el,uring}` | base/feat/cur | SOCKS5 8-client 256 KiB upload through 2-thread proxy on work stealing, event loops and io_uring; Gbit/s and process CPU-s/GB | half-close/early data (`halfclose` rows), UDP associate, sockmap splice, TLS |
| `socks-echo-{ws,el,uring}` | base/feat/cur | SOCKS5 32-client 64 B round trips on work stealing, event loops and io_uring; round trips/s and process CPU-us/rt | half-close/early data, UDP associate, sockmap splice |
| `connect-bulk-{ws,el,uring}` | base/feat/cur | HTTP/1.1 `CONNECT` (`akio_http::serve(connect_proxy_with)`) 8-client 256 KiB upload on work stealing, event loops and io_uring; Gbit/s and CPU-s/GB | HTTP/2 or HTTP/3 `CONNECT`, half-close/early data, TLS |
| `connect-echo-{ws,el,uring}` | base/feat/cur | HTTP/1.1 `CONNECT` 32-client 64 B round trips on work stealing, event loops and io_uring; round trips/s and CPU-us/rt | HTTP/2 or HTTP/3 `CONNECT`, half-close/early data |
| `socks-mem-{ws,el,uring}` | base/feat/cur | 2,000 idle SOCKS5 tunnels on work stealing, event loops and io_uring; RSS bytes/tunnel, live heap bytes/tunnel (`Slot::early` + `half_close`), allocs/tunnel | early-data buffer growth under backpressure, active transfer peak RSS |
| `connect-mem-{ws,el,uring}` | base/feat/cur | 2,000 idle HTTP `CONNECT` tunnels on work stealing, event loops and io_uring; RSS bytes/tunnel, live heap bytes/tunnel, allocs/tunnel | HTTP/2 or HTTP/3 `CONNECT`, active transfer peak RSS |
| `socks-halfclose-{ws,el,uring}` | feat/cur | 2,000 SOCKS5 tunnels with pipelined handshake + 64 B early payload + `shutdown(Write)` before reply, answered by an `on_eof` upstream; tunnels/s and CPU-us/tunnel | base (closes on EOF), upstream-first half-close, `half_close = false`, early-data overrun past `HIGH_WATER` |
| `connect-halfclose-{ws,el,uring}` | feat/cur | 2,000 HTTP `CONNECT` tunnels with pipelined request + 64 B early payload + `shutdown(Write)` before reply, answered by an `on_eof` upstream; tunnels/s and CPU-us/tunnel | base (closes on EOF), upstream-first half-close, `half_close = false`, early-data overrun |

- **Hygiene & runner**: T41/T44/T50 split driver (`run.sh` → `go.sh` → `window.sh` → `driver.sh` →
  `row.sh`): 5 rounds × (18 base/feat/cur + 6 feat/cur) = 330 rows, rotating order, short per-row
  processes, rows appended immediately, up to 2 retries on no-result, `STOP` after 4 failures,
  resumable, `quiet.sh` windows until `ALLDONE`. Per-row hygiene records `quiet.state`, `fit-llm`,
  `qwen4`, `strata` CPU, `other` CPU, `CONTENDED` (fixed rule: `fit-llm` active, or `qwen4` active
  and `strata > 20 ms/s`, or `other > 50 ms/s`) and `CONTENDED_lost` (`quiet.state` missing or
  `fit-llm` active). `CONTENDED`/`CONTENDED_lost` rows stay in `raw/rows.tsv` and are excluded
  from medians and ratios (`n` per cell is clean rows).

## Reproduce

```sh
bench/results/socks-halfclose-2026-12-17/tools/run.sh 5
bench/results/socks-halfclose-2026-12-17/tools/run.sh fetch
bench/results/socks-halfclose-2026-12-17/tools/run.sh clean
```

Local: `cargo build --release -p akio-socks --example socks-halfclose-bench --example socks-halfclose-mem`.

## Not measured

Upstream-first half-close; `ProxyConfig::half_close = false`; early data exceeding `HIGH_WATER`
(client cut-off); SOCKS `BIND` and UDP associate; HTTP/2 and HTTP/3 `CONNECT`; `akio-turn`'s TCP
relay `close_after_send` (RFC 6062); `akio-http` client tunnels (`RState::Tunnel`); `sockmap`
splicing; TLS; non-loopback networks / large BDP links; other thread counts or CPUs; any
production change.
