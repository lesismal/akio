# M15-T54: HTTP/1 responses encoded straight into the send queue (`HttpConfig::encode_into_send_queue`, ADR-223)

**Decision: candidate Prototype 2A (`0ec9d7d50`) is NOT landed (`crates/akio-core/src/conn.rs`,
`crates/akio-http/src/context.rs`, and `crates/akio-http/src/message.rs` reverted cleanly to
`main` `c2e27e561`); `DEV-PLAN` row becomes `yes` / `yes` (checked, no further pass).**

Turning `encode_into_send_queue` on in `main` (`c2e27e561`, `base`) already captures the available
gain in userspace (`188.2 → 173.7 ns/req`, `1.084×` / paired `1.081×`, CPU `0.188 → 0.174 µs/req`,
`-7.8%` on `inproc-plain`) and translates directly to pipelined socket `h2load` (`io_uring`
`5.942M → 6.101M req/s`, `1.027×` / paired `1.027×`, CPU `-2.5%`; `work stealing` `1.018×` /
paired `1.024×`, CPU `-2.7%`; `epoll` `/plaintext` `1.014×` / paired `1.018×`; `epoll` `/hdr`
`1.015×` / paired `1.028×`), while single-request `epoll` keep-alive stays unchanged (`1.001×`,
one answer per empty queue already skips coalescing). Prototype 2A moved live socket `h2load` by
`-0.5%` to `+1.6%` (`0.995×–1.016×`; `io_uring` `on` `1.005×`, `work stealing` `on` `1.012×`,
`epoll` `on` `1.016×`), improved `inproc-plain` (`+3.0%` `off`, `+1.3%` `on`), **but regressed
`inproc-hdr-off` (`0.963×`, paired `0.971×`, `272.6 → 283.1 ns/req`, CPU `+3.9%`)** — not a clean,
zero-regression win.

## What was measured and how

- **Trees**:
  - **base** = `c2e27e561` (`c2e27e561e62778cded37bed07403e6cb5004582`, `main`).
  - **cur** = `0ec9d7d50` (Prototype 2A candidate, evaluated against `base` and reverted in
    production crates).
- **Host & environment**: `gpu51` (`AMD Ryzen 7 7800X3D 8-Core Processor`, 16 threads,
  `Linux 7.0.0-44-generic`, `h2load nghttp2/1.59.0`). One `quiet.sh` window (`2026-12-17
  18:54:09–19:04:29` local / `10:54:09–11:04:29` UTC). Server processes pinned to CPUs `0-3` (4
  I/O or work-stealing threads), `h2load` pinned to CPUs `4-11` (`8` threads, `256` connections),
  in-process scenarios pinned to CPUs `2-9`.
- **Workload & harness**: identical `crates/akio-http/examples/encode-sendq-bench.rs` in both
  trees (`encode-sendq-bench-base` and `encode-sendq-bench-cur`). Each `inproc` row runs `80,000`
  warm-up + `800,000` measured rounds × depth `16` = `12,800,000` pipelined requests. Each socket
  row runs `1 s` warm-up (`16` conns) + `2 s` timed `h2load --h1 -c 256` (`-m 16` for pipelined).
- **Schedule & hygiene**: `7` rounds × `7` workloads × `2` modes (`off`/`on`, flipped on even rounds)
  × `2` trees (`base`/`cur`, alternating order) = `196/196` rows completed (`ALLDONE=yes`,
  `STOP=no`, `0` failed, `2` retries (`AddrInUse`, both succeeded on attempt 2), `0` errors). `5`
  `CONTENDED` rows excluded from clean
  medians (`191` clean rows, `n = 6–7` per cell); `0` `CONTENDED_lost` (`quiet.state` present
  `196/196`, `fit-llm.service` active `0/196`, `qwen4.service` active `196/196`, clean `other`
  `0.0–39.4 ms/s`, clean `strata` `0.0–4.9 ms/s`).
- **Post-run host state** (`raw/host-after-clean.txt`): `/root/m15-t54` removed (`No such file
  or directory`), no benchmark processes running, `/` `49G` free.

## Part 1: `encode_into_send_queue` `on` vs `off` on `main` (`base`, clean rows)

| Workload | n (off/on) | off req/s | on req/s | on/off (medians) | on/off same-round (min-max) | off → on ns/req | CPU us/req off → on |
|---|---:|---:|---:|---:|---|---|---|
| In-proc 16-req pipeline (`encode_plain`) | 7/7 | 5,312,137 (5,259,896-5,334,019) | 5,755,901 (5,143,499-5,789,223) | 1.084 | 1.081 (0.964-1.101) | 188.2 → 173.7 | 0.188 → 0.174 |
| In-proc 16-req pipeline (`Response::encode` + header) | 7/7 | 3,668,536 (3,433,656-3,695,256) | 3,661,543 (3,500,079-3,893,801) | 0.998 | 1.051 (0.950-1.128) | 272.6 → 273.1 | 0.273 → 0.273 |
| Loopback epoll keep-alive (`-c 256`, `/plaintext`) | 6/7 | 501,807 (494,616-507,308) | 502,276 (481,336-512,639) | 1.001 | 1.009 (0.954-1.018) | 1,992.8 → 1,990.9 | 7.438 → 7.436 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/plaintext`) | 6/7 | 4,975,556 (4,910,432-5,056,592) | 5,042,784 (4,946,016-5,199,256) | 1.014 | 1.018 (0.984-1.059) | 200.9 → 198.3 | 0.788 → 0.775 |
| Loopback work-stealing pipelined (`-c 256 -m 16`, `/plaintext`) | 6/7 | 4,980,984 (4,910,664-5,086,760) | 5,071,456 (4,926,864-5,211,816) | 1.018 | 1.024 (0.993-1.031) | 200.8 → 197.2 | 0.786 → 0.765 |
| Loopback io_uring pipelined (`-c 256 -m 16`, `/plaintext`) | 7/7 | 5,942,290 (5,876,454-5,954,462) | 6,101,327 (5,985,964-6,115,536) | 1.027 | 1.027 (1.006-1.041) | 168.3 → 163.9 | 0.673 → 0.656 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/hdr`) | 7/6 | 4,417,224 (4,240,192-4,504,280) | 4,484,216 (4,420,832-4,593,888) | 1.015 | 1.028 (0.994-1.056) | 226.4 → 223.0 | 0.893 → 0.873 |

- **`inproc-plain` matches ADR-223's mechanism directly**: encoding straight into the queue's 4 KiB
  `RING_TAIL` buffer saves `akio_buf::get`, `akio_buf::put`, and the per-response coalescing copy
  for responses 2..N in a pipeline read, dropping per-request userspace cost by `14.5 ns/req`
  (`188.2 → 173.7 ns`, CPU `-7.8%`).
- **Loopback `h2load --h1` pipelined shows the expected 1.5–3% uplift**: with kernel TCP and
  loop/syscall CPU (`0.66–0.89 µs/req` vs `0.17–0.27 µs/req` in-process), saving `~15 ns/req`
  yields `1.027×` on `io_uring` (`-2.5%` CPU, matching ADR-223's `1.027×`), `1.018×` / paired
  `1.024×` on `work stealing` (`-2.7%` CPU), `1.014×` / paired `1.018×` on `epoll` `/plaintext`,
  and `1.015×` / paired `1.028×` on `epoll` `/hdr`.
- **`inproc-hdr` bimodal clock jitter on `base`**: `base` `inproc-hdr-off` (`3.43M–3.70M`) and
  `inproc-hdr-on` (`3.50M–3.89M`) showed bimodal single-thread boost swings across rounds (`off`
  vs `on` median `0.998`, same-round `1.051`), whereas loopback `epoll-hdr` showed a steady `1.015×`
  (`1.028×` paired, `-2.3%` CPU).

## Part 2: Candidate Prototype 2A (`cur` `0ec9d7d50`) vs `base` (`c2e27e561`, clean rows)

| Scenario | n (base/cur) | base req/s | cur req/s | cur/base (medians) | cur/base same-round (min-max) | base → cur ns/req | CPU us/req base / cur |
|---|---:|---:|---:|---:|---|---|---|
| In-proc 16-req pipeline (`encode_plain`) (off) | 7/7 | 5,312,137 (5,259,896-5,334,019) | 5,473,319 (5,108,088-5,484,640) | 1.030 | 1.029 (0.963-1.041) | 188.2 → 182.7 | 0.188 / 0.183 |
| In-proc 16-req pipeline (`encode_plain`) (on) | 7/7 | 5,755,901 (5,143,499-5,789,223) | 5,829,707 (5,792,003-5,863,063) | 1.013 | 1.013 (1.006-1.129) | 173.7 → 171.5 | 0.174 / 0.172 |
| In-proc 16-req pipeline (`Response::encode` + header) (off) | 7/7 | 3,668,536 (3,433,656-3,695,256) | 3,532,371 (3,432,795-3,562,151) | 0.963 | 0.971 (0.949-1.032) | 272.6 → 283.1 | 0.273 / 0.283 |
| In-proc 16-req pipeline (`Response::encode` + header) (on) | 7/7 | 3,661,543 (3,500,079-3,893,801) | 3,751,168 (3,651,978-3,758,616) | 1.024 | 1.025 (0.940-1.067) | 273.1 → 266.6 | 0.273 / 0.267 |
| Loopback epoll keep-alive (`-c 256`, `/plaintext`) (off) | 6/7 | 501,807 (494,616-507,308) | 501,694 (496,066-507,804) | 1.000 | 1.006 (0.978-1.022) | 1,992.8 → 1,993.2 | 7.438 / 7.405 |
| Loopback epoll keep-alive (`-c 256`, `/plaintext`) (on) | 7/7 | 502,276 (481,336-512,639) | 503,922 (492,576-516,524) | 1.003 | 1.008 (0.981-1.047) | 1,990.9 → 1,984.4 | 7.436 / 7.425 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/plaintext`) (off) | 6/6 | 4,975,556 (4,910,432-5,056,592) | 5,016,084 (4,892,432-5,039,824) | 1.008 | 1.001 (0.989-1.026) | 200.9 → 199.4 | 0.788 / 0.780 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/plaintext`) (on) | 7/7 | 5,042,784 (4,946,016-5,199,256) | 5,125,112 (5,022,840-5,155,456) | 1.016 | 1.014 (0.970-1.042) | 198.3 → 195.1 | 0.775 / 0.758 |
| Loopback work-stealing pipelined (`-c 256 -m 16`, `/plaintext`) (off) | 6/7 | 4,980,984 (4,910,664-5,086,760) | 4,962,272 (4,808,960-5,164,104) | 0.996 | 1.007 (0.972-1.016) | 200.8 → 201.5 | 0.786 / 0.778 |
| Loopback work-stealing pipelined (`-c 256 -m 16`, `/plaintext`) (on) | 7/7 | 5,071,456 (4,926,864-5,211,816) | 5,133,080 (4,918,136-5,269,888) | 1.012 | 1.006 (0.972-1.021) | 197.2 → 194.8 | 0.765 / 0.758 |
| Loopback io_uring pipelined (`-c 256 -m 16`, `/plaintext`) (off) | 7/7 | 5,942,290 (5,876,454-5,954,462) | 5,982,288 (5,915,742-6,010,096) | 1.007 | 1.008 (0.995-1.012) | 168.3 → 167.2 | 0.673 / 0.668 |
| Loopback io_uring pipelined (`-c 256 -m 16`, `/plaintext`) (on) | 7/7 | 6,101,327 (5,985,964-6,115,536) | 6,131,206 (6,065,146-6,161,122) | 1.005 | 1.005 (0.996-1.013) | 163.9 → 163.1 | 0.656 / 0.654 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/hdr`) (off) | 7/7 | 4,417,224 (4,240,192-4,504,280) | 4,394,512 (4,204,408-4,440,536) | 0.995 | 0.992 (0.973-1.019) | 226.4 → 227.6 | 0.893 / 0.891 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/hdr`) (on) | 6/7 | 4,484,216 (4,420,832-4,593,888) | 4,513,080 (4,462,120-4,576,376) | 1.006 | 1.001 (0.996-1.018) | 223.0 → 221.6 | 0.873 / 0.874 |

## Why candidate Prototype 2A was rejected and `encode_into_send_queue` is at its floor

1. **Candidate `cur` failed the zero-regression bar**: live loopback `h2load` shifted by only
   `0.995×–1.016×` (`io_uring` `on` `1.005×`, `work stealing` `on` `1.012×`, `epoll` `on` `1.016×`),
   and marking `ResponseSlot::{fill, fill_with, fill_close, drop}` `#[inline]` alongside moving
   `send_encoded` helpers regressed `inproc-hdr-off` (`0.963×`, paired `0.971×`, `272.6 → 283.1
   ns/req`).
2. **Structural floor under `#![forbid(unsafe_code)]` and public API contracts**:
   - `encode_into_send_queue` saves one pooled buffer get/put and coalescing copy (~`14.5 ns/req`
     in-process on `main`), already leaving socket `h2load` gains at `~1.5–2.7%` and `epoll`
     keep-alive unchanged (`1.001×`).
   - Inside `ConnInner::send_encoded`, acquiring `WriteState::lock()`, checking cork/TLS/kernel_tx/datagram/`ring_inflight`/sendable,
     verifying `v.capacity() - v.len() >= hint`, encoding into `tail`, updating `w.add_queued(n)`,
     and calling `ordered_sent` are mandatory for concurrent `ConnHandle::send`/`close` ordering and
     ADR-223 fallback semantics. Hoisting the lock across `Service::call` deadlocks re-entrant
     sends/closes, and staging without locking risks response reordering or copying anyway.

## Hygiene and contention (`raw/summary.md` includes all 196 rows)

| Scenario | rows (base/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED (base/cur) | CONTENDED_lost (base/cur) | errors |
|---|---:|---:|---:|---:|---:|---:|---|---|---:|
| In-proc 16-req pipeline (`encode_plain`) (off) | 7/7 | 0.0-19.4 | 0.0-3.8 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| In-proc 16-req pipeline (`encode_plain`) (on) | 7/7 | 4.1-12.4 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| In-proc 16-req pipeline (`Response::encode` + header) (off) | 7/7 | 0.0-14.6 | 0.0-2.5 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| In-proc 16-req pipeline (`Response::encode` + header) (on) | 7/7 | 0.0-15.5 | 0.0-2.7 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| Loopback epoll keep-alive (`-c 256`, `/plaintext`) (off) | 7/7 | 0.0-19.7 | 0.0-22873.3 | 14/14 | 0/14 | 14/14 | 1/0 | 0/0 | 0 |
| Loopback epoll keep-alive (`-c 256`, `/plaintext`) (on) | 7/7 | 0.0-24.7 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/plaintext`) (off) | 7/7 | 0.0-319.3 | 0.0-4.9 | 14/14 | 0/14 | 14/14 | 1/1 | 0/0 | 0 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/plaintext`) (on) | 7/7 | 0.0-14.8 | 0.0-4.9 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| Loopback work-stealing pipelined (`-c 256 -m 16`, `/plaintext`) (off) | 7/7 | 0.0-19.7 | 0.0-22811.4 | 14/14 | 0/14 | 14/14 | 1/0 | 0/0 | 0 |
| Loopback work-stealing pipelined (`-c 256 -m 16`, `/plaintext`) (on) | 7/7 | 0.0-24.6 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| Loopback io_uring pipelined (`-c 256 -m 16`, `/plaintext`) (off) | 7/7 | 0.0-19.7 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| Loopback io_uring pipelined (`-c 256 -m 16`, `/plaintext`) (on) | 7/7 | 0.0-14.8 | 0.0-4.9 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/hdr`) (off) | 7/7 | 0.0-39.4 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | 0/0 | 0/0 | 0 |
| Loopback epoll pipelined (`-c 256 -m 16`, `/hdr`) (on) | 7/7 | 0.0-19.7 | 0.0-22834.6 | 14/14 | 0/14 | 14/14 | 1/0 | 0/0 | 0 |

Excluded `CONTENDED` rows (5 of 196; kept in `raw/rows.tsv`):
- Round 1 `base` `epoll-pipe-off`: `other=319.3 ms/s`, `strata=0.0 ms/s` (`5,061,688 req/s`).
- Round 1 `cur` `epoll-pipe-off`: `other=98.4 ms/s`, `strata=0.0 ms/s` (`5,098,144 req/s`).
- Round 1 `base` `ws-pipe-off`: `strata=22,811.4 ms/s`, `other=9.8 ms/s` (`5,049,960 req/s`).
- Round 4 `base` `epoll-ka-off`: `strata=22,873.3 ms/s`, `other=19.7 ms/s` (`491,816 req/s`).
- Round 4 `base` `epoll-hdr-on`: `strata=22,834.6 ms/s`, `other=0.0 ms/s` (`4,506,656 req/s`).

## Not measured

TLS / kTLS fallback paths (`send_encoded_apart`, unit-tested in `encode_into_queue.rs`);
cross-thread or deferred `ResponseSlot` fills; large responses past `RING_COALESCE` (1 KiB) or
`RING_TAIL` (4 KiB); HTTP/2 and HTTP/3; non-loopback networks; PGO / fat LTO builds; multi-round
Apple M-series stability beyond local smoke tests.
