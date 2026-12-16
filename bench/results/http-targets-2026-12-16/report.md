# M15-T42: HTTP/1 request targets in absolute form; `:path` form checks (ADR-177, akit A200)

**Reported window (the second): 2026-12-16 18:38:24-18:44:57 local (10:38:24-10:44:57 UTC) on
the benchmark host (`gpu51`, `192.168.1.3`), one `quiet.sh` window; base `fdd95418c` (the tree
before A200), feat `59800be97` (A200, in main), cur = the branch tree (main `b2ed2d876` + this
harness; runner commit `7e15b8db2`).** 126 of 126 rows, no failed or zero-rate row, no retry;
6 rows CONTENDED by the fixed rule, none CONTENDED_lost. A trial window (18:28-18:35) is kept
locally in `/tmp/t42-first-window-raw` and is **not** pooled (see the end).

## What was measured

- 6 scenarios × 3 trees × 7 rounds, one run per (scenario, tree) per round, scenario and tree
  order rotating, CPUs per scenario, 2 s loads, warm-up unmeasured, one quiet window:
  - **h1-keepalive**: `http-target-server` (`GET /plaintext`, 4 epoll I/O threads, CPUs 0-3) +
    `h2load -D 2 -t 8 --h1 -c 256` (CPUs 4-11);
  - **h1-pipelined**: the same with `-m 16` (16 requests in flight per connection);
  - **h2c**: the same server + `h2load -D 2 -t 8 -c 64 -m 16` (HTTP/2 prior knowledge);
  - **h3**: `quic-bench h3 2 64` (HTTP/3 `GET /`, one connection, server and client in one
    process; CPUs 2-9);
  - **h1-absolute**: `abs-form-bench absolute 2 32 epoll 2` (in-process fallback-only server,
    blocking clients; `GET http://a.example/plaintext HTTP/1.1` with `Host: a.example`; CPUs 2-9);
  - **h1-origin-control**: the same harness in `origin` mode (the control for the absolute row:
    same server, clients and fallback, only the target differs).
- **Which scenarios exercise A200**: `h1-absolute` is the parse path A200 adds work to (the
  target split and one `Box<str>` allocation); `h1-keepalive`, `h1-pipelined` and
  `h1-origin-control` are HTTP/1.1 origin-form requests (the head parser's one-byte test on the
  target and the 16-byte `Request`; no change expected); `h2c` and `h3` are origin-form `:path`
  requests (the one-byte check in the HTTP/2 and HTTP/3 request heads; no change expected).
  `cur`/base differences on any row are later work, not A200.
- **A200 is the only commit touching the absolute-form request-target parse** (the scope is that
  parse, not every `absolute_form` string): the parse function is A200's; `git log -S'fn
  absolute_form'` returns only `59800be97`. The later `absolute_form` hits are test names —
  `90d702c38` adds the client proxy test `http_through_a_proxy_uses_the_absolute_form`
  (`crates/only-http/tests/client_features.rs`), and this task's own `437880d6d` names the
  routing test `absolute_form_targets_are_routed_by_their_path` in its README — so no later
  commit changes the parse.
- Same harness source in every tree it runs on: the branch's `http-target-server.rs` and
  `abs-form-bench.rs` copied into base and feat; the base tree's `quic-bench.rs` (identical in
  base and feat) copied into cur; `h2load` nghttp2/1.59.0 for the h1/h2c rows. `http-bench` was
  not used because the base tree's version (`RoundsConfig`) no longer builds on cur while the
  current version's newer API does not exist at base.
- **Hygiene**: each row records the host, commit, 1-minute load, `quiet.state` and the
  `fit-llm`/`qwen4` states before and after, the strata CPU (ms/s), every other process's CPU
  (ms/s; includes the strata processes as in T40), CONTENDED (fixed rule: fit-llm active, or
  qwen4 active and strata over 2% of a core, or another process over 50 ms/s) and
  CONTENDED_lost (quiet.state missing before/after or fit-llm active before/after). The
  per-row numbers and the raw rows are in `raw/rows.tsv`; the medians and the hygiene table are
  in `raw/summary.md`.
- **Runner**: short per-row processes (`tools/row.sh`) under a resumable split driver
  (`tools/go.sh` with `setsid nohup`, `window.sh`, `driver.sh`), rows appended to
  `raw/rows.tsv` at once, a no-rate row retried up to twice (then `raw/failed.txt`; four
  failures stop the driver), rows already on disk skipped on a resume, a `quiet.sh` window
  (normally one) reopened until `ALLDONE`. No conntrack wait: persistent connections (at most
  256 clients), not connection churn.

## Result

`raw/rows.tsv` (126 rows); the tables below are `raw/summary.md`.

| Scenario | base req/s | feat req/s | cur req/s | feat/base ratio of medians | feat/base same-round median (min-max) | cur/base ratio of medians | cur/base same-round median (min-max) | CPU us/req base / feat / cur |
|---|---:|---:|---:|---:|---|---:|---|---:|---|
| HTTP/1.1 keep-alive (origin) | 543,295 (539,236-559,522) | 542,038 (539,788-547,220) | 501,928 (495,730-508,298) | 0.998 | 0.997 (0.965-1.014) | 0.924 | 0.923 (0.894-0.942) | 7.37 / 7.37 / 7.47 |
| HTTP/1.1 pipelined 16 (origin) | 4,039,392 (4,021,944-4,084,792) | 4,042,216 (3,996,336-4,104,032) | 4,991,240 (4,880,176-5,012,736) | 1.001 | 1.002 (0.989-1.008) | 1.236 | 1.234 (1.208-1.246) | 0.99 / 0.99 / 0.79 |
| h2c (HTTP/2 cleartext) | 3,108,856 (3,082,752-3,127,056) | 3,093,176 (3,083,824-3,104,480) | 2,875,288 (2,797,136-2,885,280) | 0.995 | 0.996 (0.988-1.003) | 0.925 | 0.923 (0.905-0.936) | 1.29 / 1.29 / 1.38 |
| HTTP/3 | 704,399 (668,173-718,346) | 720,405 (683,499-729,744) | 832,368 (807,289-844,572) | 1.023 | 1.012 (0.968-1.092) | 1.182 | 1.191 (1.158-1.208) | -- / -- / -- |
| HTTP/1.1 absolute form | 344,522 (342,890-345,879) | 335,635 (334,478-337,431) | 342,471 (339,819-343,696) | 0.974 | 0.974 (0.971-0.984) | 0.994 | 0.993 (0.984-1.001) | 12.82 / 13.01 / 12.93 |
| HTTP/1.1 origin (in-process control) | 345,289 (343,349-359,462) | 347,007 (344,055-356,842) | 349,751 (344,689-358,445) | 1.005 | 0.998 (0.987-1.027) | 1.013 | 1.005 (0.992-1.018) | 12.77 / 12.84 / 12.72 |

req/s medians (min-max); the ratio of the medians and the median (min-max) of the same-round
ratios. CPU us/req is the server's CPU per request for h1-keepalive / h1-pipelined / h2c
(`/proc/<server pid>/stat` over the timed load / h2load's total requests) and the in-process
benchmark's CPU per request (both ends) for h1-absolute / h1-origin-control; HTTP/3 prints no
CPU.

- **The origin-form rows show no measurable cost of A200**: keep-alive feat/base 0.998 (same
  round 0.997, 0.965-1.014), pipelined 1.001 (1.002, 0.989-1.008), origin control 1.005
  (0.998, 0.987-1.027); the server CPU per request is equal (7.37/7.37, 0.99/0.99 us/req). The
  one-byte test on the target and the 16-byte `Request` are below the measurement here.
- **The `:path` rows also show no clear cost**: h2c 0.995 (0.996, 0.988-1.003), CPU 1.29/1.29;
  HTTP/3 1.023 by the ratio of medians but 1.012 (0.968-1.092) by the same-round median, the
  ranges overlap (datagrams per request base/feat/cur: 0.09/0.09/0.06 out, 0.09/0.09/0.07 in).
  The one-byte `:path` check is
  below the measurement.
- **The absolute form is the one row with a measured cost**: 0.974 by the ratio of medians and
  0.974 (0.971-0.984) by the same-round median — all seven rounds below 1 — and the in-process
  CPU per request 12.82 → 13.01 us (+1.5%). That is the target split and the one allocation the
  row's note named; the origin control on the same harness is 1.005/0.998 (CPU 12.77 → 12.84),
  so the ~2.6% belongs to the absolute target, not to the harness. Absolute-form requests are
  rare; the cost is accepted and named, no production change.
- **cur/base drift (later work, not A200)**: keep-alive 0.924, pipelined 1.236, h2c 0.925,
  HTTP/3 1.182, origin control 1.013, absolute form 0.994, with the server CPU per request
  7.47 vs 7.37 (keep-alive), 0.79 vs 0.99 (pipelined), 1.38 vs 1.29 (h2c) us/req. Mixed
  direction; the later changes to the same files (ADR-215, ADR-242, …) are the likely source,
  and none touches the absolute-form request-target parse (above). None of it is attributed to
  A200.
- **Decision**: produced no win and no cost on the origin-form and `:path` rows; the absolute
  form costs 2.6% (throughput) / 1.5% (CPU), as the note expected. No production change, no
  optimisation; the row is benchmarked **yes**, optimized **yes (checked, no further pass)**.

## Hygiene and window

| Scenario | rows base / feat / cur | other ms/s (min-max) | strata ms/s (min-max) | quiet present | fit-llm active | qwen4 active | CONTENDED rows base / feat / cur | CONTENDED_lost rows base / feat / cur |
|---|---|---:|---:|---:|---:|---:|---|---|
| HTTP/1.1 keep-alive (origin) | 7/7/7 | 0.0-594.9 | -15796.5-4.9 | 21/21 | 0/21 | 21/21 | 1/0/0 | 0/0/0 |
| HTTP/1.1 pipelined 16 (origin) | 7/7/7 | 0.0-374.0 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/1/1 | 0/0/0 |
| h2c (HTTP/2 cleartext) | 7/7/7 | 0.0-19.8 | 0.0-5.0 | 21/21 | 0/21 | 21/21 | 0/0/0 | 0/0/0 |
| HTTP/3 | 7/7/7 | 0.0-536.8 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 0/0/1 | 0/0/0 |
| HTTP/1.1 absolute form | 7/7/7 | 0.0-419.2 | 0.0-0.0 | 21/21 | 0/21 | 21/21 | 1/0/0 | 0/0/0 |
| HTTP/1.1 origin (in-process control) | 7/7/7 | 0.0-71.9 | -12814.4-4.0 | 21/21 | 0/21 | 21/21 | 0/0/1 | 0/0/0 |

- 126 rows, all 7 rounds for every (scenario, tree); no failed/zero-rate row, no retry; every
  `quiet.state` present before and after, fit-llm inactive before and after, qwen4 active before
  and after. qwen4's strata helpers were idle except for two rows where the process set changed:
  round 2 cur h1-origin-control (strata -12814.4 ms/s, other 12.0, CONTENDED no) and round 4
  base h1-keepalive (strata -15796.5, other 594.9, CONTENDED yes) — the negative is the
  accumulated CPU of strata processes that exited/restarted (the external qwen4 campaign's
  helpers), not negative CPU; the fixed rule uses the positive strata branch.
- **6 CONTENDED rows** (other ms/s; the row's req/s): round 1 cur h1-origin-control 71.9
  (358,445); round 2 feat h1-pipelined 374.0 (3,996,336); round 2 base h1-absolute 419.2
  (344,161); round 3 cur h3 536.8 (817,661); round 3 cur h1-pipelined 345.0 (4,964,392); round
  4 base h1-keepalive 594.9 (539,235.5). Rows stay, labels kept; the medians are unchanged in
  direction (the two lows, feat pipelined and base keep-alive, are the low ends of their ranges;
  the one high, cur origin-control, is the high end). The task's external campaign/helpers were
  not stopped or fought.
- Load 3.86-5.64 (the benchmark's own load; no conntrack wait); other 0.0-594.9 ms/s; strata
  0.0-5.0 ms/s except the two set changes. No row lost.
- Host: gpu51 was handed over clean (lead: load 0.00 at 18:25; the trial window's before.txt at
  18:28:03 shows load 0.04, fit-llm/qwen4 active, two strata processes, df 50G). The reported
  window's own `before.txt` was lost when the first version of the fetch mirrored `raw` with
  `--delete` (it is written locally, not on the host); `run.sh` now excludes
  `before.txt`/`after.txt` from the delete. After the window, 18:45:03: df 49G free (458G, 386G
  used), load 3.46, fit-llm active, qwen4 active, conntrack 2,034; `quiet.state` gone;
  quiet.sh restored fit-llm and gnome-remote-desktop (its pre-existing
  `fitconf-control-plane` container start error remains). 6 users logged in. After the clean,
  18:47:31: `/root/t42` absent, df 50G free, load 0.30, fit-llm/qwen4/gnome-remote-desktop
  active, `quiet.state` absent, no benchmark process (pgrep full command), conntrack 22, no
  holder of `/root/bench.lock` (`raw/host-after-clean.txt`).

## The trial window (not pooled)

The first window (18:28-18:35) reached 125/126 rows and is kept locally in
`/tmp/t42-first-window-raw` only. Its round 5 cur h1-keepalive failed all three attempts:
`http-target-server-cur` exited `AddrInUse` on port 18242 — an h2load ephemeral client port
(host range 1024-65535) collided with the chosen server port. Its per-row strata sum read 0.0
because a greedy `^.*/` strip in the awk removed the pid from `/proc/<pid>/comm` (fixed:
`sub(/\/comm$/, …)` before stripping, verified on the host; `strata-vision`/`strata-host` are
idle). One trial row (round 2 cur h1-pipelined, 4,941,048 req/s) was CONTENDED (other 631.2
ms/s) and would have been kept; its quiet/fit/qwen states were the same. Fixes: the benchmark
server's ports are now below the ephemeral range (base 200, root; 1024-65535 is the host's
ephemeral range), a retry uses a nearby port, and the reported window was run fresh. The trial's
125 rows are not pooled with the reported window.

## Not measured

TLS (HTTP/2 over ALPN, HTTPS), h2c upgrade (prior knowledge only), large bodies and streamed
responses, other payload lengths and header sizes, other connection/stream counts, I/O threads
and loads, backends other than epoll (io_uring, work stealing), other CPUs and OSes, real
networks, malformed targets and the 400 / stream-reset paths (tests cover behaviour, not a
benchmark), an absolute-form target on HTTP/2 or HTTP/3 (the form is refused there),
`Request::raw_target` and the access log's cost, the 16-byte `Request` growth as memory (the
throughput and CPU of the request path are measured instead), and any production change.

## Reproduce

See [README.md](README.md); locally
`cargo run --release -p akio-http --example abs-form-bench -- absolute 2 32 epoll 2` and
`cargo run --release -p akio-http --example http-target-server -- 127.0.0.1:8080 4 epoll`.

`raw/`: `rows.tsv`, `summary.md`, `driver.log`, `row.log`, `run.log`, `after.txt`,
`host-after-clean.txt`, `env.txt`, and the per-row `load-…`, `server-…`, `warm-…`, `h3-…`,
`h1-absolute-…`, `h1-origin-control-…` logs; there is no `failed.txt` (no row failed) and no
`before.txt` (lost to the fetch `--delete`, see above).
