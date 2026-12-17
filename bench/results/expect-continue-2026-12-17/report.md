# M15-T49: `Expect: 100-continue` in the HTTP/1 client; the server's `100 Continue` in its turn (ADR-209, akit A332)

**Decision: no production code change; DEV-PLAN row `yes` / `yes` (checked, no next round).**
ADR-209 (`915182c53` + `6c62a3566`) adds no measurable cost to the server's `100 Continue` path
(`server-expect-buf` `feat/base` `1.000`, CPU `25.69` vs `25.69 µs/req`) or to non-`Expect`
requests (`client-get` `0.990`, paired `0.998`; `client-post` `0.993`, paired `0.994`;
`client-post-stream` `0.983`, paired `0.982`, all crossing `1.000`, with `cur` CPU equal to or
below `base` on all three: `-0.75%`, `-0.64%`, `-0.04%`). On the new ADR-209 client+server paths,
streaming (`154,934 req/s`, `25.16 µs/req`) and detached streaming (`154,696 req/s`,
`25.27 µs/req`) match buffered `100 Continue` (`154,998 req/s`, `25.13 µs/req`) within `0.2%`,
and early `417` rejection (`42,517 req/s`, fresh connection per reject) skips all `65,536 B` of
body (`server-body-bytes=0` on all `14/14` rows).

## What was measured and how

- **Commits** (landed SHAs; none called `main`):
  - **base** = `54b9c44ff` (`54b9c44ff2f206c2df264cae37ceb52505c17bfd`, `915182c53^`, immediately before ADR-209).
  - **feat** = `6c62a3566` (`6c62a356657581d4228bd86b0125635cbdc51623`, ADR-209 tip including `915182c53` and `6c62a3566`'s detached-streaming fix; five unrelated commits sit between `915182c53` and `6c62a3566`: `akio-tun` `906c07749`+`99669e39d`, unused by `akio-http`, and ADR-208 `akio-timer` `2dae28ca4`+`dd5a64f17`+`372fd8a8d`, which measured `0.998×` on HTTP/1 `baseline`).
  - **cur** = branch tree `67e07105d` (`c50b6bf92` + M15-T49 harness; no library code changes vs `c50b6bf92`).
- **Host & environment**: `gpu51` (AMD Ryzen 7 7800X3D 8-core / 16-thread, Linux `7.0.0-44-generic`,
  `rustc 1.100.0 (0ef1bc386 2026-11-09)`). Single `quiet.sh` window (`2026-12-17 17:58:20–18:03:18`
  local / `09:58:20–10:03:18` UTC), pinned with `taskset -c 2-9`, `ulimit -n 65536`, 2 client + 2
  server epoll threads, loopback TCP.
- **Harnesses (and the one difference)**:
  - `crates/akio-http/examples/expect-continue-bench.rs` compiled identically into `base`, `feat`,
    and `cur` (4 scenarios: `client-get`, `client-post`, `client-post-stream`, `server-expect-buf`).
  - `crates/akio-http/examples/expect-continue-feat-bench.rs` compiled identically into `feat` and
    `cur` only (**the one harness difference**, because `base` lacks
    `ClientOptions::expect_continue_timeout` / `ClientRequest::expect_continue_timeout` and
    streaming/detached `100 Continue` support; 4 scenarios: `expect-buf`, `expect-stream`,
    `expect-detached`, `expect-reject`).
- **Schedule & hygiene**: 7 rounds × (4 `base`/`feat`/`cur` + 4 `feat`/`cur`) = `140` rows,
  rotating scenario and tree order each round, `2 s` measured window after `0.3 s` warm-up
  (`expect-reject`: `2,000` requests at `16` concurrency, fresh TCP connection per `417`).
  `140/140` rows completed (`ALLDONE=yes`, `STOP=no`, `0` failed, `0` retries, `0` errors).
  `3` `CONTENDED` rows excluded from medians (`137` clean, `n = 6–7` per cell); `0`
  `CONTENDED_lost` rows (`quiet.state` present `140/140`, `fit-llm.service` active `0/140`,
  `qwen4.service` active `140/140`).
- **Post-run host state** (`raw/host-after-clean.txt`): `/root/t49` removed (`t49=absent`),
  `quiet=absent`, `fit-llm.service` / `qwen4.service` / `gnome-remote-desktop.service` all
  `active`, `/` `48 GiB` free.

## Part 1: Same-run A/B (`base` vs `feat` vs `cur`)

| Scenario | n (base/feat/cur) | base | feat | cur | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/req base / feat / cur |
|---|---:|---:|---:|---:|---:|---|---:|---|---|
| Client GET /plaintext, no Expect (req/s) | 7/6/7 | 297,792 (291,716-301,373) | 294,925 (292,287-297,086) | 295,129 (290,551-314,239) | 0.990 | 0.998 (0.970-1.010) | 0.991 | 0.996 (0.988-1.043) | 12.76 / 12.75 / 12.67 |
| Client POST /echo 1 KiB, no Expect (req/s) | 7/7/7 | 275,922 (273,003-278,863) | 273,988 (268,950-288,324) | 273,593 (271,413-279,960) | 0.993 | 0.994 (0.970-1.048) | 0.992 | 1.002 (0.976-1.018) | 13.37 / 13.45 / 13.29 |
| Client POST /stream 1 KiB, no Expect (req/s) | 7/7/7 | 275,558 (272,074-285,856) | 270,763 (267,911-277,074) | 272,412 (267,344-288,010) | 0.983 | 0.982 (0.937-1.006) | 0.989 | 0.984 (0.952-1.053) | 13.44 / 13.61 / 13.43 |
| Raw client POST /echo 1 KiB + Expect: 100-continue (req/s) | 7/7/7 | 170,339 (169,943-172,651) | 170,406 (168,183-171,424) | 173,770 (172,426-175,130) | 1.000 | 0.996 (0.986-1.008) | 1.020 | 1.019 (1.011-1.023) | 25.69 / 25.69 / 25.24 |

- **Server `100 Continue` in its turn (`server-expect-buf`)**: `feat` (`170,406 req/s`,
  `25.69 µs/req`) is indistinguishable from `base` (`170,339 req/s`, `25.69 µs/req`): `feat/base`
  ratio of medians `1.000`, same-round paired median `0.996 (0.986–1.008)`, CPU delta
  `+0.00 µs/req` (`+0.00%`). Routing `100 Continue` through its own response position slot adds
  zero measurable cost over `base`'s direct `Conn::send`. `cur` (`173,770 req/s`, `25.24 µs/req`)
  is faster in all 7 rounds (`cur/base` `1.020`, paired `1.019`, `1.011–1.023`, CPU `-1.77%`) from
  intervening `akio-http`/runtime work between `6c62a3566` and `c50b6bf92` (cur drift, not ADR-209).
- **Non-`Expect` client & server fast paths (`client-get`, `client-post`, `client-post-stream`)**:
  - `client-get`: `feat/base` `0.990` (paired `0.998`, `0.970–1.010`, 3 rounds > `1.0` / 3 < `1.0`),
    CPU `12.76` vs `12.75 µs/req` (`-0.07%`); `cur` `12.67 µs/req` (`-0.75%`).
  - `client-post`: `feat/base` `0.993` (paired `0.994`, `0.970–1.048`), CPU `13.37` vs
    `13.45 µs/req` (`+0.57%`); `cur` `13.29 µs/req` (`-0.64%`), paired `1.002`.
  - `client-post-stream`: `feat/base` `0.983` (paired `0.982`, `0.937–1.006`), CPU `13.44` vs
    `13.61 µs/req` (`+1.26%`, `+0.17 µs/req`). Ranges overlap and rounds cross `1.000` (rounds
    1–2 are `1.004` and `1.006`, round 5 `0.996`, while rounds 3–4 had high `base` runs
    `285.9k`/`282.5k` giving `0.937`/`0.949`). On `cur`, CPU is `13.43 µs/req` (`-0.04%` vs
    `base`'s `13.44 µs/req`) with `cur/base` `0.989` (paired `0.984`, `0.952–1.053`), confirming no
    sustained regression from the `continue_slot == None` check — the `-1.7%` median gap on `feat`
    sits inside the ±2–5% multi-connection loopback jitter.

## Part 2: New ADR-209 API paths (`feat` vs `cur`)

| Scenario (new API; feat/cur only) | n (feat/cur) | feat | cur | cur/feat ratio of medians | cur/feat same-round median (min-max) | CPU us/req feat / cur |
|---|---:|---:|---:|---:|---|---|
| Client + buffered server Expect: 100-continue 1 KiB (req/s) | 7/6 | 155,899 (153,098-156,878) | 154,998 (153,071-158,514) | 0.994 | 1.001 (0.981-1.010) | 25.12 / 25.13 |
| Client + Streaming handler Expect: 100-continue 1 KiB (req/s) | 7/7 | 155,062 (151,836-157,504) | 154,934 (153,263-159,836) | 0.999 | 0.996 (0.984-1.040) | 25.24 / 25.16 |
| Client + detached Streaming Expect: 100-continue 1 KiB (req/s) | 7/7 | 155,067 (153,374-155,696) | 154,696 (153,772-155,596) | 0.998 | 1.000 (0.991-1.005) | 25.27 / 25.27 |
| Client + Streaming early 417 reject, 64 KiB skipped (req/s) | 7/6 | 42,908 (42,290-43,132) | 42,517 (41,324-42,835) | 0.991 | 0.989 (0.963-1.008) | 60.00 / 65.00 |

- **Buffered vs streaming vs detached `100 Continue`**: all three paths run at essentially the
  same speed and CPU on both `feat` and `cur`:
  - `expect-buf`: `155,899` / `154,998 req/s` (`25.12` / `25.13 µs/req`, `cur/feat` `0.994`, paired `1.001`).
  - `expect-stream`: `155,062` / `154,934 req/s` (`25.24` / `25.16 µs/req`, `cur/feat` `0.999`, paired `0.996`) — deferring `100 Continue` until after the streaming handler runs on the head adds `< 0.1%` difference vs buffered.
  - `expect-detached`: `155,067` / `154,696 req/s` (`25.27` / `25.27 µs/req`, `cur/feat` `0.998`, paired `1.000`) — `6c62a3566`'s detached-handler path (`ctx.detach()` before reading the body, `akit` reverse-proxy pattern) stays within `0.2%` (`+0.14 µs/req` on `cur`) of buffered `expect-buf`.
  - Relative to `client-post` without `Expect` (`273.6k req/s`, `13.29 µs/req` on `cur`), the
    `Expect: 100-continue` round-trip runs at `~155k req/s` (`~25.2 µs/req`) — the expected cost of
    the extra `100 Continue` TCP round-trip (`write` head → `read` `100` → `write` body → `read` `200`).
- **Early `417` rejection (`expect-reject`)**: `42,908 req/s` (`feat`) vs `42,517 req/s` (`cur`,
  `cur/feat` `0.991`, paired `0.989`, `0.963–1.008`). Every single row (`14/14`) verified
  `server-body-bytes=0` — all `65,536 B × 2,000 = 128 MiB` of rejected request body per run were
  skipped, and each rejection cleanly closed and reopened the TCP connection per RFC 9110 §10.1.1
  (accounting for the ~42.5k req/s rate). Because `2,000` requests complete in ~47 ms, Linux
  `getrusage` ticks (~10 ms = `5.00 µs/req`) quantize per-row CPU into `5 µs/req` steps
  (`55–70 µs/req`), so the `60.00` vs `65.00 µs/req` median difference is one `getrusage` tick.

## Hygiene and contention

| Scenario | rows (base/feat/cur) | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows (base/feat/cur) | CONTENDED_lost rows (base/feat/cur) | errors |
|---|---|---:|---:|---:|---:|---:|---|---|---:|
| Client GET /plaintext, no Expect (req/s) | 7/7/7 | 0.0-13.0 | 0.0-16902.4 | 21/21 | 0/21 | 21/21 | 0/1/0 | 0/0/0 | 0 |
| Client POST /echo 1 KiB, no Expect (req/s) | 7/7/7 | 0.0-21.7 | 0.0-4.3 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| Client POST /stream 1 KiB, no Expect (req/s) | 7/7/7 | 0.0-17.4 | 0.0-4.3 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| Raw client POST /echo 1 KiB + Expect: 100-continue (req/s) | 7/7/7 | 0.0-30.4 | 0.0-4.3 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 | 0 |
| Client + buffered server Expect: 100-continue 1 KiB (req/s) | -/7/7 | 0.0-17.4 | -16892.4-16892.4 | 14/14 | 0/14 | 14/14 | -/0/1 | -/0/0 | 0 |
| Client + Streaming handler Expect: 100-continue 1 KiB (req/s) | -/7/7 | 0.0-13.0 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |
| Client + detached Streaming Expect: 100-continue 1 KiB (req/s) | -/7/7 | 0.0-26.0 | 0.0-4.3 | 14/14 | 0/14 | 14/14 | -/0/0 | -/0/0 | 0 |
| Client + Streaming early 417 reject, 64 KiB skipped (req/s) | -/7/7 | 0.0-188.7 | 0.0-0.0 | 14/14 | 0/14 | 14/14 | -/0/1 | -/0/0 | 0 |

Excluded `CONTENDED` rows (3 of 140; kept in `raw/rows.tsv`):
- Round 3 `cur` `expect-buf`: `strata=16892.4 ms/s`, `other=4.3 ms/s` (`150,720 req/s`). Right before
  it, round 3 `feat` `expect-buf` observed `strata=-16892.4 ms/s`, `other=0.0 ms/s` (`155,644 req/s`)
  due to a `strata` PID exiting/restarting across the `/proc` snapshot; excluding that `feat` row as
  well would move the `feat` `expect-buf` median from `155,899` to `155,952 req/s` (`+0.03%`).
- Round 4 `cur` `expect-reject`: `other=188.7 ms/s`, `strata=0.0 ms/s` (`41,306 req/s`).
- Round 7 `feat` `client-get`: `strata=16902.4 ms/s`, `other=8.7 ms/s` (`294,852 req/s`).

## Not measured

`PHASE_CONTINUE` timeout expiry sending the body anyway (when the server never sends
`100 Continue`); `307` redirect carrying the held body to a second target; pipelined responses
ordered ahead of `100 Continue` (covered by `crates/akio-http/tests/expect_continue.rs`); suspended
(`ctx.suspend()`) streaming handlers; TLS, `io_uring`, or event-loops scheduling; HTTP/2
(`H2Client` does not wait); streamed client bodies (`ClientRequest::streamed`); other body sizes,
concurrencies, thread counts, or CPUs; real networks; any production code change.
