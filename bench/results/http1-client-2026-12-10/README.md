# HTTP/1 client against hyper and reqwest (M15-T12)

**Status: method and harness only — no figures yet.** The Linux benchmark host was unreachable on
2026-12-10 (`ssh gpu51` times out; the host sits on a stopped Tailscale network, and
`docs/rules.md` rule 17 excludes macOS, Docker Desktop and a loaded host), so no measurement has
been taken. This file records what will be measured, how, and where the numbers go once the host
is back; `tools/bench/client-ref.sh` and the `http-client-ref` harness are the reproducible part.

## What is measured

The **HTTP/1.1 client**, not the server. All three clients drive one `akio-epoll` `http-bench`
server (`/plaintext`, `Hello, World!`) in another process, with the same request loops:

- `akio`: `Client` from `akio-http` (`crates/akio-http/examples/client-bench.rs`).
- `hyper`: hyper 1's pooled `hyper_util::client::legacy::Client` (`TokioExecutor`).
- `reqwest`: reqwest 0.13's default `Client` (its own pool, no redirects).

Per run: `CONC` request loops, one request in flight each, each loop sending its next request only
after the previous response's body has been read (keep-alive reuse); `GET /plaintext`; one warm-up
request before the timer; `SECS` seconds; client threads = `threads`.

Recorded per run, and in the results table beside every number:

- requests/s (completed `200` responses over the run window);
- client CPU per request (the client process's user + system time from `getrusage`, divided by the
  completed requests), so server cost is not charged to the client;
- failures (a run with any failure is marked `FAILED`, not read as a rate);
- host (`uname -sr`, CPU count), commit (`git rev-parse --short HEAD`), load average
  (`/proc/loadavg`).

Two concurrency levels are planned: `CONC=64` (throughput) and `CONC=8` (the per-request cost with
less queueing). The reference crate versions are pinned in
`tools/bench-ref/http-client-ref/Cargo.lock` and are stated with the numbers.

## Method

- Server: `http-bench 0.0.0.0:<port> 4 epoll` (4 I/O threads), a fresh server per run, pinned to
  `$SRV_CPUS` (default `0-3`).
- Client: pinned to `$CLI_CPUS` (default `4-11`), 2 threads, 64 loops; the client order is rotated
  every round so a burst of noise does not land on one client only.
- Rounds: 5 rounds of 5 s, medians; only on the quiet Linux host, under `quiet.sh run`, waiting
  for a quiet host (`lib.sh`'s `wait_quiet`).

## Reproduce

One command, from this working machine to the benchmark host (192.168.1.3, `root`, key
`~/.ssh/id_ed25519_llm51`; `DIR=/root/t12`), does everything in a single `quiet.sh run` window:

```sh
bench/results/http1-client-2026-12-10/tools/run.sh 5 5
bench/results/http1-client-2026-12-10/tools/run.sh clean   # frees the host build (32G free there)
```

It syncs the worktree, builds `client-bench`, `http-bench` and `http-client-ref` into one target
dir under the bench lock, runs both cases (`CONC=64` and `CONC=8`, 5 rounds of 5 s each), fetches
`raw/raw-64.tsv`, `raw/raw-8.tsv`, `raw/run.log` and `raw/env.txt` (host, CPUs, load average,
commit), and writes the median table to `raw/summary.md`. A `FAILED` row means a client failed or
the window was dirty: run it again. Locally the same pieces run with

```sh
export CARGO_TARGET_DIR=/tmp/t
tools/bench/build.sh
OUT=/tmp/raw-64.tsv tools/bench/client-ref.sh 5 64 2
```

`client-ref.sh` writes `HTTP/1 client` (requests/s) and `HTTP/1 client CPU` (ns/request) rows; the
log holds each round's raw output line and load average. Then write the numbers into
[docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md) and the DEV-PLAN section 4 row for the HTTP/1
client (the row is `partial` / `partial` until then, with "No reference comparison (hyper client,
reqwest)" as its left note).

## What the row needs

The DEV-PLAN row (`akio-http client`, ADR-059) currently says benchmarked **partial** (only the
`client-bench` A/B, 270k req/s, and the 2026-11-26 timeout A/B) and optimized **partial**, with
"No reference comparison (hyper client, reqwest)" left. The comparison above supplies the missing
reference figures; the row can then say **yes** for benchmarked with the table cited, and
**optimized** either as measured (if akio's client is at or above the references, with the figures
that show it) or with the gap the comparison finds and the change that closes it, re-measured the
same way.
