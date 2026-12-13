# HTTP/1 client against hyper and reqwest (M15-T12)

Measured 2026-12-10 on the benchmark host under `quiet.sh run`, one job in one window
(`2026-12-09T17:52:39Z`–`17:55:45Z` by the host clock): AMD Ryzen 7 7800X3D (8 cores / 16
threads), Linux 7.0.0-44-generic, 61 GiB. Load average 2.42 1.80 1.36 at the window start (the
tail of the build that ran under the shared bench lock just before it; the benchmark's own 4 server
and 2 client threads keep it near 2.5 during the window) and 2.55 2.16 1.59 at its end.
`quiet.sh`'s `wait_quiet` confirmed less than 15% of all CPUs busy before every run; `fit-llm` was
stopped for the window (it crash-loops since the host moved networks, see Provenance) and
`gnome-remote-desktop` was stopped by `quiet.sh`. Server on CPUs 0-3 (4 I/O threads), the client
pinned to CPUs 4-7 and 12-15 (8-11, the SMT siblings of the server cores, stay idle), as in the
campaign. 5 rounds of 5 s per case, the client order rotated by round, a fresh `http-bench` server
per run, medians; `±` is half the min–max spread of the rounds.

## What is compared

The HTTP/1.1 client alone. The server is the same akio `http-bench` (`GET /plaintext`,
`Hello, World!`) in another process for all three clients:

- `akio`: `Client` from `akio-http` (`crates/akio-http/examples/client-bench.rs`), 2 client I/O
  threads.
- `hyper`: `hyper_util::client::legacy::Client` with `TokioExecutor` (hyper 1.13.1, hyper-util
  0.1.21), 2 tokio worker threads.
- `reqwest`: reqwest 0.13.5's default `Client` (its own connection pool, no redirects), 2 tokio
  worker threads.

Each client runs 64 (or 8) keep-alive request loops; a loop sends its next request only once the
previous response's body has been read, so one request is in flight per loop. One warm-up request
precedes the timed window. Requests counted: `200` responses whose body was read to the end. CPU
per request: the client process's user + system time (`getrusage`) divided by its completed
requests, so the server's cost is not charged to the client.

The references are as their defaults ship: hyper's pooled client with its default pool, reqwest's
default `Client`. akio sends one request field (`User-Agent: akio-http`) that hyper's client does
not; reqwest sends `Accept: */*`. The comparison is therefore, if anything, conservative for akio
against hyper.

## Results

64 request loops (requests/s and client CPU per request):

| Client | req/s | CPU per request | req/s relative to akio | CPU relative to akio |
|---|---:|---:|---:|---:|
| akio `Client` | **306,078** (±0.8%) | **6.52 µs** (±0.7%) | 1.00 | 1.00 |
| hyper (pooled) | 257,000 (±0.5%) | 7.71 µs (±0.5%) | 0.84 | 1.18 |
| reqwest (default) | 186,426 (±0.8%) | 10.64 µs (±0.6%) | 0.61 | 1.63 |

8 request loops:

| Client | req/s | CPU per request | req/s relative to akio | CPU relative to akio |
|---|---:|---:|---:|---:|
| akio `Client` | **282,674** (±1.4%) | **7.07 µs** (±1.4%) | 1.00 | 1.00 |
| hyper (pooled) | 254,182 (±0.5%) | 7.85 µs (±0.5%) | 0.90 | 1.11 |
| reqwest (default) | 180,329 (±0.8%) | 11.01 µs (±0.8%) | 0.64 | 1.56 |

Per round, req/s / ns of client CPU per request (the medians above):

64 loops:

| Round | akio | hyper | reqwest |
|---|---:|---:|---:|
| 1 | 304,495 / 6,560 | 257,924 / 7,673 | 184,761 / 10,705 |
| 2 | 305,039 / 6,554 | 255,133 / 7,753 | 185,521 / 10,695 |
| 3 | 309,187 / 6,468 | 256,418 / 7,723 | 186,426 / 10,640 |
| 4 | 306,078 / 6,524 | 257,000 / 7,708 | 186,980 / 10,612 |
| 5 | 306,469 / 6,523 | 257,225 / 7,702 | 187,734 / 10,585 |

8 loops:

| Round | akio | hyper | reqwest |
|---|---:|---:|---:|
| 1 | 282,723 / 7,072 | 254,590 / 7,831 | 180,887 / 10,971 |
| 2 | 277,669 / 7,202 | 252,116 / 7,904 | 178,358 / 11,127 |
| 3 | 280,679 / 7,123 | 254,649 / 7,832 | 180,340 / 11,008 |
| 4 | 282,674 / 7,073 | 253,106 / 7,875 | 177,994 / 11,143 |
| 5 | 285,424 / 7,006 | 254,182 / 7,851 | 180,329 / 11,007 |

## Reading the numbers

- **The client is CPU-bound in every column.** `req/s × CPU per request` is 1.98–2.00 CPU-seconds
  per wall second with 2 client threads, i.e. both threads run flat out. The requests/s ranking is
  therefore a ranking of CPU per request: akio 6.52 µs against hyper's 7.71 and reqwest's 10.64 at
  64 loops.
- **akio's client is ahead of both references at the same thread count:** 1.19× hyper's pooled
  client and 1.64× reqwest's requests/s at 64 loops; 1.11× and 1.57× at 8 loops. It spends 0.85×
  hyper's and 0.61× reqwest's CPU per request at 64 loops (0.90× and 0.64× at 8).
- **hyper is between the two:** 1.38× reqwest's requests at 0.72× its CPU per request at 64 loops
  (1.41× at 0.71× at 8). reqwest's own layers are where that gap is; the client is the same
  hyper underneath.
- **The server is not the limit:** all three hit the same 4-thread `http-bench`, whose keep-alive
  HTTP/1.1 capacity in the campaign is 729k req/s with h2load; 306k is well below it.
- **Not measured:** TLS, pipelined client requests, streamed request bodies, the h2 client, latency
  percentiles. The in-process `client-bench` mode (its own server on the same threads) is also not
  part of this comparison.

## Provenance and raw data

- Measured binary sources: `client-bench` and `http-client-ref` as committed in `5264bab0` and
  `1fc349c6` (unchanged since). The runner scripts are exactly the ones in this repository: the
  window logged its then-HEAD `971ac1e2`, which was squashed into the commit that adds this report
  before hand-off, with no change to any crate or script (only this report and the raw files were
  added after the measurement).
- Four windows were run; only the last is used. The first ran 64 client threads instead of 2 (a
  runner argument bug). The second appended its rows to the first window's TSV. The third had the
  intended 2 threads and the campaign pinning but `fit-llm` was still crash-looping through it (the
  host moved networks; its config still binds `192.168.100.51:2421`, and `quiet.sh` does not stop a
  unit in systemd's auto-restart state), so the host was not fully quiet. As a cross-check, that
  third window gave 305,629 / 258,117 / 184,828 req/s at 64 loops and 276,894 / 255,798 / 176,011 at
  8, and 6.54 / 7.64 / 10.72 µs and 7.22 / 7.80 / 11.27 µs of CPU per request: within 2.4% of the
  figures above in every cell. The numbers above come from the window in which `fit-llm` was
  stopped inside `quiet.sh run`.
- Raw: `raw/raw-64.tsv`, `raw/raw-8.tsv` (rows `suite, case, client, round, value`), the per-round
  lines and the load average before each run in `raw/run-64.log` and `raw/run-8.log`,
  `raw/run.log` (the whole window, including the host, commit and the `fit-llm` state) and
  `raw/env.txt` (host, CPUs, load, commit). The three discarded windows' raw files were not kept;
  their numbers above are quoted from the third window's logs only as a cross-check and are not
  used in the tables.
- The one command that produced it, from the working machine, is
  `bench/results/http1-client-2026-12-10/tools/run.sh 5 5`; see the README in this directory for
  the host, build and cleanup. The numbers are summarized in the "HTTP/1 client against hyper and
  reqwest" section of [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md).
