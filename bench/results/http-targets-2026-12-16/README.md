# HTTP/1 request targets in absolute form; `:path` form checks (M15-T42)

**Run 2026-12-16 on the benchmark host (`gpu51`, `192.168.1.3`) under `quiet.sh`, one quiet
window (10:38:24-10:44:57Z); results and the decision are in [report.md](report.md).** This
file is the method and the reproduction. The reported window is the second; a trial window
(125/126) is kept locally and not pooled (see the report).

## What is compared

The DEV-PLAN row (section 4): **HTTP/1 request targets in absolute form; `:path` form checks**
(akio-http, akio-h3, ADR-177, akit A200). Its left note: "Same-run A/B against main, alternating
rounds: HTTP/1.1 pipelined and keep-alive plaintext (origin form: one byte test per target, 16
bytes more per `Request`), h2c and HTTP/3 requests (one byte test on `:path`). No change
expected; absolute-form requests (a split and one allocation) are rare."

The feature is on main: A200 is commit `59800be97` (2026-11-26), its parent `fdd95418c`. Later
changes touch the same files, so the A/B is:

- **base**: `fdd95418c`, the tree before A200 (an HTTP/1 target in absolute form was kept as it
  was; HTTP/2 and HTTP/3 accepted any `:path`).
- **feat**: `59800be97`, A200: an HTTP/1 target in absolute form is taken by its path and
  query, its authority becoming `Host` (`Request::raw_target` keeps the target as sent); HTTP/2
  and HTTP/3 require `:path` in origin form (or `*` for OPTIONS).
- **cur**: the branch tree (main + this harness), to see later drift. None of the three is
  called main.

**A200 is the only commit touching the absolute-form request-target parse** (the scope is that
parse, not every `absolute_form` string): the parse function is A200's; `git log -S'fn
absolute_form'` returns only `59800be97`. The later `absolute_form` hits are test names —
`90d702c38` adds the client proxy test `http_through_a_proxy_uses_the_absolute_form`
(`crates/only-http/tests/client_features.rs`), and this task's own `437880d6d` names the
routing test `absolute_form_targets_are_routed_by_their_path` in its README. The `cur`/base
differences are later work on other parts of the same files, not a change to this parse.

Harness sources, the same file in every tree it runs on:

- `crates/akio-http/examples/http-target-server.rs` (new in the branch, copied into base and
  feat): a minimal HTTP server for `GET /plaintext` (`Hello, World!`) over HTTP/1.1 and HTTP/2
  (prior knowledge / h2c), 4 epoll I/O threads. It uses only API that existed before A200, so
  the same file builds on all three. `http-bench` was not used because the base tree's version
  (`RoundsConfig`) no longer builds on cur and the current version's newer API does not exist at
  base.
- `crates/akio-http/examples/abs-form-bench.rs` (new in the branch, copied into base and
  feat): an in-process HTTP/1.1 server whose router has no routes and a fallback that answers
  every request 200 `Hello, World!`, with `conns` blocking clients each keeping one connection
  and sending one request at a time — `origin` sends `GET /plaintext HTTP/1.1` and `absolute`
  sends `GET http://a.example/plaintext HTTP/1.1` with `Host: a.example`. The fallback answers
  the same handler and response whatever target the request carried, so base (the target kept
  as the path) and feat (the target rewritten to its path, `Host` replaced) do the same work
  after the parse; the difference measured is the parse path. It prints requests per second and
  the process's CPU per request (both ends, `/proc/self/stat` in the timed window).
- `crates/akio-h3/examples/quic-bench.rs` (the base tree's version, identical in base and
  feat, copied into cur): `quic-bench h3 SECS CONC`, HTTP/3 `GET /` requests, `CONC` in flight
  on one connection, server and client in one process; prints requests per second and the
  datagrams per request.
- `h2load` (nghttp2, the host's tool): `--h1` for HTTP/1.1, prior knowledge for h2c; the same
  load generator for all trees.

Scenarios, one run per (scenario, tree) per round, the scenario and tree orders rotating by
round, CPUs pinned, one `quiet.sh` window, 7 rounds:

- **h1-keepalive**: `http-target-server` (`127.0.0.1:<port> 4 epoll`, CPUs 0-3) with
  `h2load -D 2 -t 8 --h1 -c 256` on CPUs 4-11; server CPU per request from the server's
  `/proc/<pid>/stat` over the timed load, divided by h2load's total requests.
- **h1-pipelined**: the same server with `h2load -D 2 -t 8 --h1 -c 256 -m 16` (16 requests in
  flight per connection).
- **h2c**: the same server with `h2load -D 2 -t 8 -c 64 -m 16` (HTTP/2 prior knowledge, 16
  streams per connection).
- **h3**: `quic-bench h3 2 64` on CPUs 2-9; requests per second and datagrams per request.
- **h1-absolute**: `abs-form-bench absolute 2 32 epoll 2` on CPUs 2-9; requests per second and
  process CPU per request (both ends).
- **h1-origin-control**: the same harness in `origin` mode — the control for the absolute row
  (same server, clients and fallback; only the request target differs).
- **Which scenarios exercise A200**: `h1-keepalive`, `h1-pipelined` and `h1-origin-control` are
  HTTP/1.1 origin-form requests — the head parser's one-byte test on the target and the 16-byte
  `Request` growth (no change expected); `h2c` and `h3` are origin-form `:path` requests — the
  one-byte check in the HTTP/2 and HTTP/3 request heads (no change expected); `h1-absolute` is
  the rare absolute-form request — the split and one allocation, the one path A200 adds work
  to. A cur/base difference on any row is later drift, not attributed to A200.
- The h2load rows run a 1 s warm-up (unmeasured) after the server starts (0.7 s wait) and then
  the 2 s timed load, with a fresh server per row; the in-process harnesses warm up 500 ms
  (`abs-form-bench`) or one request (`quic-bench h3`) first.
- **Hygiene**: each row records the host, the commit, the 1-minute load, the `quiet.state`
  presence and the `fit-llm` and `qwen4` service states **before and after the row**, the
  strata processes' CPU (ms/s), every other process's CPU (ms/s: every process alive across
  the row except the benchmark/load processes and the harness shell, so it includes the
  strata processes as in T40), whether the row is CONTENDED by the fixed rule (`fit-llm`
  active, or `qwen4` active and strata over 2% of a core (20 ms/s), or another process over
  50 ms/s), and whether it is CONTENDED_lost (the quiet window was not held: `quiet.state`
  missing before or after, or `fit-llm` active before or after). Rows stay, labels kept; no
  row is dropped.
- **Runner**: a resumable split driver (`tools/go.sh` under `setsid nohup`, `window.sh`,
  `driver.sh`, `row.sh`): each row is its own short process, printed on stdout and appended
  to `raw/rows.tsv` at once; a row with no rate or with errors is retried up to twice (3
  attempts) and, if it still fails, recorded in `raw/failed.txt` (4 failed rows stop the
  driver, `raw/STOP`); rows already in `rows.tsv` are skipped on a resume. `go.sh` opens a
  `quiet.sh run` window (normally one) and restarts the driver/window until `ALLDONE`
  (`raw/ALLDONE`), so a killed row, driver or window resumes from the rows on disk. The
  per-row logs are `raw/load-<scenario>-<tree>-<round>.log` (h2load), `raw/server-…`,
  `raw/warm-…`, `raw/h3-…` / `raw/h1-absolute-…` / `raw/h1-origin-control-…` (in-process),
  `raw/row.log`, `raw/driver.log`, `raw/run.log`. The benchmark server takes its port below
  the host's ephemeral port range (base 200, root; the range is 1024-65535), and a retry
  uses a nearby port: a first window had one row fail with `AddrInUse` when an h2load
  ephemeral port collided with the chosen server port (18242); that window was not used.
- **Metric**: medians and min-max over the rounds; the ratio of the medians (median of one
  side over the median of the other) and the median (min-max) of the same-round ratios, both
  labelled; CPU per request (server CPU for the h1/h2c h2load rows, process CPU both ends for
  the in-process h1 rows) and datagrams per request for HTTP/3.
- **Conntrack**: these scenarios keep a few persistent connections (256 h2load clients at
  most), not connection churn, so the conntrack wait of the connection-churn benchmarks is not
  needed; each row's hygiene is the load and CPU rule.
- The absolute-form A/B is a parse-path measurement: on base the request's `Host` is the
  field's and its target is the absolute URI; on feat the target is the path and `Host` the
  target's authority. The functional behaviour (routing by the target's path, `Host` replaced,
  malformed targets refused, HTTP/2/HTTP/3 `:path` checked) is covered by the existing tests
  (`absolute_form_targets_are_routed_by_their_path`, `malformed_requests_are_reset`,
  `request_heads`, the `http1_request` fuzz invariant), not by this harness.

## Reproduce

One command, from the working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t42`), in one `quiet.sh run` window:

```sh
bench/results/http-targets-2026-12-16/tools/run.sh 7
bench/results/http-targets-2026-12-16/tools/run.sh clean
```

It extracts base and feat from git (`git archive`), syncs both and the worktree, builds
`http-target-server` and `abs-form-bench` and `quic-bench` for the three trees (the same
source in each), launches the runner detached on the host (`setsid nohup bash go.sh`), polls
it until `ALLDONE`/`STOP` (resuming/relaunching it if it dies and the rows are not all in),
fetches `raw/rows.tsv`, `raw/failed.txt`, `raw/driver.log` / `raw/row.log` / `raw/run.log`,
the load/server/harness logs, `raw/before.txt` / `raw/after.txt` / `raw/env.txt`, and writes
the medians tables (`tools/medians.py`) to `raw/summary.md`. `run.sh fetch` fetches without
setting up or launching; `run.sh clean` removes `/root/t42`. Locally
(akio only): `cargo run --release -p akio-http --example abs-form-bench -- absolute 2 32 epoll 2`
and `cargo run --release -p akio-http --example http-target-server -- 127.0.0.1:8080 4 epoll`.

`quiet.sh` stops `fit-llm.service` and `gnome-remote-desktop` only: `qwen4.service` and its
`strata*` processes (the external LLM campaign) are not stopped. `row.sh` records per row the
load, `quiet.state` and the `fit-llm` and `qwen4` states before and after, the strata
processes' CPU and every other process's CPU; a row is marked CONTENDED when `fit-llm` is
active, or `qwen4` is active and the strata processes used more than 2% of a core, or another
process used more than 50 ms a second, and CONTENDED_lost when `quiet.state` was missing
before or after or `fit-llm` was active before or after. The host build is kept at `$DIR` for
a rerun until `run.sh clean`.

Numbers go into docs/BENCHMARKS.md and the DEV-PLAN row only from that host under `quiet.sh`
(docs/rules.md rule 17), never from a macOS or loaded host.

## Files

- `tools/run.sh`: extracts base/feat, syncs, builds on the host, launches and polls the
  resumable runner, fetches the raw data, writes the medians; `fetch` and `clean` subcommands.
- `tools/on-host-build.sh`: builds the three harnesses for base, feat and cur from the one
  source each.
- `tools/row.sh`: one row as its own short process (the measurement, the load/quiet/CPU
  hygiene and the `rows.tsv` line).
- `tools/driver.sh`: the resumable row walk (skips rows in `rows.tsv`, retries a no-rate row
  up to twice, `STOP` after four failed rows, `ALLDONE`).
- `tools/window.sh`: restarts the driver until `ALLDONE`/`STOP`.
- `tools/go.sh`: opens `quiet.sh run` windows until `ALLDONE`/`STOP` (detached with
  `setsid nohup` by `run.sh`).
- `tools/medians.py`: the tables.
- `raw/`: the window's data and logs (added by the run).

## What the row needs

The row is now **benchmarked: yes**, **optimized: yes (checked, no further pass)**; the
same-run A/B, the absolute-form targets, the `:path` checks and the rare absolute-form path in
its left are measured. The numbers, the window hygiene, the decision and the not-measured list
are in [report.md](report.md); the DEV-PLAN row, BENCHMARKS and CHANGELOG carry the summary.

## Not measured

TLS (HTTP/2 over ALPN, HTTPS), h2c upgrade (prior knowledge only), large bodies and streamed
responses, other payload lengths and header sizes, other connection/stream counts, I/O threads
and loads, backends other than epoll (io_uring, work stealing), other CPUs and OSes, real
networks, malformed targets and the 400 / stream-reset paths (the tests cover the behaviour,
not a benchmark), an absolute-form target on HTTP/2 or HTTP/3 (the form is refused there),
`Request::raw_target` and the access log's cost, the 16-byte `Request` growth as memory (the
throughput and CPU of the request path are measured instead), and any production change (this
row is a measurement of A200 as it is).
