# M15-T01: the io_uring event loop, profiled and A/B-tested

2026-12-08, the benchmark host (Ryzen 7 7800X3D, 16 threads, Linux 7.0.0-44, perf 7.0), akio `ffe106d9`
(main). Every run takes `/root/bench.lock` exclusively; `fit-llm` was already stopped, the only
other load was the idle kind cluster (about 4% of one CPU). Servers: `bench-server tcp … 4 uring
echo` and `http-bench … 4 uring` (4 io_uring loops, ring sends of ADR-106, multishot accept and
recv, provided buffers, `COOP_TASKRUN | SINGLE_ISSUER | DEFER_TASKRUN`), pinned to CPUs 0-3; load
on CPUs 4-11 (`echo-bench` with 8 threads, `h2load --h1 -t 8`).

## Where a request's cycles go ([tools/prof.sh](tools/prof.sh), [tools/breakdown.sh](tools/breakdown.sh))

`perf record -g -C 0-3` for 6 s in the middle of a 15 s run, then `perf stat` for 3 s. Shares of
the server CPUs' cycles ([raw/prof/breakdown.tsv](raw/prof/breakdown.tsv), symbols in
`raw/prof/*.top`):

| | TCP echo 64 B x 256 | HTTP/1.1 plaintext x 256 | pipelined 16 x 256 |
|---|---:|---:|---:|
| req/s | 691k | 601k | 5.56M |
| cycles per request (user / kernel) | 27.7k (1.3k / 26.4k) | 32.4k (3.3k / 29.1k) | 3.5k (1.5k / 2.0k) |
| kernel io_uring paths (submit, send/recv ops, CQEs, buffer select, wait) | 6.8% | 5.6% | 3.2% |
| loop code in user space (`akio_uring::reactor`) | 1.7% | 1.5% | 0.9% |
| clock reads (vDSO) | 0.5% | 0.4% | 0.3% |
| **the loop, all of it** | **8.9%** (≈2.5k cycles) | **7.5%** (≈2.4k) | **4.4%** (≈150) |
| connection write path and buffers (`akio_core::conn`, `akio_buf`) | 2.0% | 2.7% | 6.4% |
| HTTP (parse, route, respond) | – | 5.7% | 36.3% |
| netfilter on loopback (`nft_*`, conntrack) | 14.9% | 14.2% | 8.0% |
| SRSO return thunks (`srso_*`) | 4.8% | 4.7% | 2.8% |
| rest of the kernel (TCP/IP over loopback, scheduler) | 68.9% | 65.1% | 41.9% |

System calls and ring operations per request ([tools/sys.sh](tools/sys.sh), `perf stat -p` on the
server over 5 s, [raw/sys](raw/sys)):

| | TCP echo 64 B x 256 | plaintext x 256 | pipelined 16 x 256 |
|---|---:|---:|---:|
| requests per `io_uring_enter` | 7.4 | 41 | 638 |
| submissions per request | 0.98 (the send) | 0.98 (the send) | 0.062 (one send per 16) |
| completions per request | 1.96 (recv + send) | 1.96 | 0.13 |
| other system calls | none | none (5 futex) | none (50 futex) |
| context switches per second, 4 loops | 5,300 | 11 | 13 |

What this says:

- **The loop is near its floor.** Per request it does what the design requires and nothing more:
  one multishot-recv completion, one ring send and its completion, and a share of an
  `io_uring_enter` that is already batched (7 to 638 requests per enter). No other system call
  runs per request. All of the loop's work together is 7.5-8.9% of a request on echo and
  keep-alive HTTP/1, 4.4% pipelined; the user-space half of it is 1-2%.
- **The cost is outside the loop.** Loopback TCP is 65-69% of the cycles, netfilter rules on the
  host's loopback another 14-15% (the host runs Docker and a kind cluster; their nftables chains
  are walked for every packet), the SRSO mitigation's return thunks 5%. None of it depends on
  the backend: same-run comparisons between servers are fair, absolute numbers are lower than on
  a host without those rules.
- **The clock** is read once per callback by the slow-callback detector (on by default, a rule),
  and twice or three times per loop iteration: 0.3-0.5% in all. Removing iteration reads would
  save under 0.05%; the per-callback read stays with the detector.
- **Pipelined HTTP/1** spends 36% in HTTP code and 6% in the write path: the user-space cost
  there is the HTTP/1 hot path (M13-T15 to T19), not the loop.

## Candidate tried: registered ring descriptor ([tools/ab.sh](tools/ab.sh))

`IORING_REGISTER_RING_FDS` once per loop thread and `IORING_ENTER_REGISTERED_RING` on every
enter: it skips the descriptor lookup and reference count of each `io_uring_enter` (what liburing
does by default). It is the only loop-side saving the profile leaves that is not a redesign. A
same-run A/B: `main` against the patch, 6 rounds of 10 s with the order alternated every round, a
fresh server per run, after a 1 s warm-up ([raw/ab/ab.tsv](raw/ab/ab.tsv)):

| | main req/s (median) | patch req/s | patch / main | rounds | server CPU per request, patch / main |
|---|---:|---:|---:|---|---:|
| TCP echo 64 B x 64 | 678,094 | 674,455 | 0.995 | 0.979 1.010 1.002 0.990 1.010 0.951 | 0.999 |
| TCP echo 64 B x 256 | 706,452 | 702,930 | 0.995 | 0.988 0.974 0.999 1.006 0.988 1.001 | 0.999 |
| HTTP/1.1 plaintext x 256 | 608,232 | 610,127 | 1.003 | 1.002 1.004 0.998 1.006 1.007 1.006 | 0.997 |
| pipelined 16 x 256 | 5,617,454 | 5,623,334 | 1.001 | 0.996 0.999 1.000 1.003 1.007 0.997 | 0.999 |

**Not adopted.** Echo moves within its round-to-round spread (2-4% here); plaintext gains 0.3%
in five rounds of six, the size the profile predicts (an enter per 41 requests), well under the
3% bar for new `unsafe` in the binding. Same answer as the 2026-11-16 evaluation
(BENCHMARKS, "io_uring features evaluation": 0.964-1.000). The patch is not kept.

## Not tried, and why

- **`IORING_SETUP_NO_SQARRAY`** (6.6): saves the kernel one read of an index the loop never
  changes after setup, an L1 hit; nothing to measure.
- **Registered files, `SEND_ZC`, `MSG_RING` wake-ups**: measured 2026-11-16, not adopted; nothing in
  this profile changes those answers (registered files would save the `fget` of each send, about
  0.2%, and direct descriptors have no normal fd for the direct-write path).
- **Fewer slot lookups per completion** (`on_recv`, `submit_send` and `refresh` each look the
  connection up): `hashbrown` lookups are 0.04% of the cycles.
- **Skipping the send completion** (`IOSQE_CQE_SKIP_SUCCESS`): the completion is what frees the
  queued bytes; without it the loop cannot know when the kernel is done reading them.

## Left

The io_uring loop has no saving left that a same-run A/B can show on these workloads. What
remains is in the kernel's TCP path and the host's netfilter rules (benchmark hygiene, not
akio), and in HTTP/1 user code for pipelined requests (the HTTP/1 rows of DEV-PLAN section 4).
